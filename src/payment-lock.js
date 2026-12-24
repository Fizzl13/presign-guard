// One signed payment pays one answer. A payment that is being sent or worked for right now, or that already paid for an
// answer, is not sent again, whichever request, process or service comes with it. Without this it would rest on whoever
// settles it: a chain takes a payment once, but a facilitator that is asked twice may say "settled" twice, about that one
// transaction.
//
// A payment that ended without an answer is free again: it may still go through the next time it is sent, and then it pays
// for that request. (Whether it moved money all the same, and an answer is owed for it, is what src/payment-retry.js finds
// out for a payment with an id.)
//
// In memory, and with a store (src/answer-store.js) for every process and service that shares it. A store that doesn't
// answer stops nobody for long: then this process decides alone. Except with `strict`: then nothing is given without the
// store's word. That is for a payment that was made before the request (Tempo, src/mpp-pay.cjs): there this is all there is.
import crypto from "node:crypto";
import { AsyncLocalStorage } from "node:async_hooks";
import { xdr } from "@stellar/stellar-sdk";

const sha = (s) => crypto.createHash('sha256').update(Buffer.isBuffer(s) ? s : String(s)).digest('hex');

// What makes a payment payload unique (the decoded PAYMENT-SIGNATURE / X-PAYMENT, or MCP's _meta["x402/payment"]),
// or null when it can't be read (the paywall refuses those). Read per network from the part that is signed or on chain,
// never from what a sender can add or rewrite around it: with another field, another spelling or a rewritten wrapper it
// is still the same payment. network: the one it settles on, when that is known; else the one the payload names. EVM: the
// payer and the authorization's nonce; Solana: the message (the fee payer's empty signature slot isn't signed yet);
// Algorand: the payer's own transaction in the group; Stellar: the nonce in the signed authorization; XRPL: the signed
// blob; Concordium: the sender and nonce of the signed transaction, or the hash and ticket of one already sent. Anything
// else: the whole payload. AMBIGUOUS: more than one candidate, where which one counts is the facilitator's choice; no
// client sends that, and such a payment is refused.
const AMBIGUOUS = 'ambiguous';
const bytes = (b64) => { const b = Buffer.from(String(b64), 'base64'); return b.length ? b : null; };
function solanaMessage(b64) {
  const b = bytes(b64);
  if (!b) return null;
  let n = 0, at = 0;
  for (let shift = 0; at < 3; shift += 7) { const x = b[at++]; if (x === undefined) return null; n |= (x & 0x7f) << shift; if (!(x & 0x80)) break; }
  const message = b.subarray(at + 64 * n);
  return n && message.length ? message : null;
}
// The one signed authorization in a Stellar payment: who signs it and its nonce. Clients send exactly one; a second one
// could be added by anyone, so those are refused. null: not readable (the facilitator refuses it).
// Version 17 of the library has fields where 16 has functions: get reads both, as presign-guard still has 16.
const get = (from, ...names) => names.reduce((o, name) => (typeof o[name] === 'function' ? o[name]() : o[name]), from);
function stellarNonce(b64) {
  try {
    const auth = get(xdr.TransactionEnvelope.fromXDR(String(b64), 'base64'), 'v1', 'tx', 'operations').flatMap((o) => get(o, 'body', 'invokeHostFunctionOp', 'auth'));
    if (auth.length > 1) return AMBIGUOUS;
    const c = get(auth[0], 'credentials', 'value');
    const signer = get(c, 'addressCredentials') ?? c;
    return `${get(signer, 'address').toXDR('hex')}:${get(signer, 'nonce')}`;
  } catch { return null; }
}
// Concordium: the transaction as our facilitator reads it, an object or the JSON of one, by sender and nonce.
function concordiumPart(payload) {
  const forms = [payload.submittedTransaction, payload.signedTransaction, payload.transaction].filter((v) => v !== undefined && v !== null);
  if (forms.length !== 1) return AMBIGUOUS;
  if (payload.submittedTransaction) {
    // Its hash is public. The ticket isn't, and only one fits: so nobody else can keep the payment busy.
    const { hash, ticket } = payload.submittedTransaction;
    return /^[0-9a-f]{64}$/i.test(hash) ? `tx:${hash.toLowerCase()}:${sha(typeof ticket === 'string' ? ticket : '')}` : AMBIGUOUS;
  }
  try {
    const { sender, nonce } = (typeof forms[0] === 'string' ? JSON.parse(forms[0]) : forms[0]).header;
    return typeof sender === 'string' && sender ? `${sender}:${BigInt(nonce)}` : AMBIGUOUS;
  } catch { return AMBIGUOUS; }
}
function signedPart(network, payload) {
  const family = network.split(':')[0];
  if (family === 'solana' && typeof payload.transaction === 'string') return `tx:${sha(solanaMessage(payload.transaction) ?? bytes(payload.transaction) ?? payload.transaction)}`;
  if (family === 'stellar' && typeof payload.transaction === 'string') {
    const nonce = stellarNonce(payload.transaction);
    return nonce === AMBIGUOUS ? AMBIGUOUS : `tx:${sha(nonce ?? bytes(payload.transaction) ?? payload.transaction)}`;
  }
  if (family === 'algorand' && Array.isArray(payload.paymentGroup)) { const own = bytes(payload.paymentGroup[payload.paymentIndex] ?? ''); return own ? `tx:${sha(own)}` : null; }
  if (family === 'xrpl' && typeof payload.signedTxBlob === 'string') return `tx:${sha(payload.signedTxBlob.trim().toUpperCase())}`;
  if (family === 'near' && payload.signedDelegateAction) return `tx:${sha(typeof payload.signedDelegateAction === 'string' ? bytes(payload.signedDelegateAction) ?? payload.signedDelegateAction : JSON.stringify(payload.signedDelegateAction))}`;
  if (family === 'ccd') return concordiumPart(payload);
  return null;
}
// An address or a nonce with or without 0x: some facilitators read both.
const with0x = (v, digits) => (new RegExp(`^[0-9a-f]{${digits}}$`, 'i').test(v) ? `0x${v}` : v);
function keyOf(p, network) {
  const payload = p && p.payload;
  if (!payload || typeof payload !== 'object') return null;
  network = network || (p.accepted && p.accepted.network) || p.network || '';
  const signed = signedPart(String(network), payload);
  if (signed) return `${network}:${signed}`;
  if (payload.authorization && payload.permit2Authorization) return `${network}:${AMBIGUOUS}`;
  const auth = payload.permit2Authorization || payload.authorization;
  if (auth && auth.nonce) {
    // As a number: a Permit2 nonce is a decimal string, and facilitators read "07" as 7.
    let nonce;
    try { nonce = BigInt(payload.permit2Authorization ? auth.nonce : with0x(auth.nonce, 64)); } catch { return `${network}:${AMBIGUOUS}`; }
    return `${network}:${with0x(String(auth.from || '').toLowerCase(), 40)}:${payload.permit2Authorization ? 'permit2:' : ''}${nonce}`;
  }
  if (typeof payload.transaction === 'string') return `${network}:tx:${sha(payload.transaction)}`;
  return `${network}:${sha(JSON.stringify(payload))}`;
}

// take(key, { strict }) -> a hold on that payment, { refused: null, key, done(settled, until) }, or
// { refused: 'in_use' | 'used' | 'ambiguous' | 'unknown' } ('unknown': strict, and the store doesn't say).
// done(true): it paid for an answer, and stays used until then (keepMs from now). done(false): it is free again. The first
// word counts. When the store can't be told it is tried again later (againMs, the first three
// within storeMs, while others still see that it is in use); but a strict done(true) then gives false, as
// it does when another process holds the payment by now: no answer may be given, and the payment is let go.
// within(hold, fn): code that fn runs may take the same payment once more, and gets this hold, when the store still says that
// it is this one's.
// storeMs: a hold counts this long for other processes, as this one may have stopped; while it goes on that is renewed four
// times as often, so three renewals in a row must fail before another process may take the payment. stuckMs: a hold that nobody ends counts no longer than this.
// up: whether the store can be written to, as far as is known: asked again every upMs, and downMs after it failed.
function createPaymentLock({ store = null, stuckMs = 15 * 60_000, storeMs = 120_000, keepMs = 7 * 86_400_000, waitMs = 2500, againMs = [6_000, 20_000, 40_000, 120_000, 600_000, 3_600_000], upMs = 5 * 60_000, downMs = 15_000, max = 20_000, now = () => Date.now(), log = console } = {}) {
  const held = new Map(); // key -> { run, used, until, heard: only the store said so }
  const leaving = new Map(); // run -> { until }: holds that were let go here, and that the store may still have
  const context = new AsyncLocalStorage();
  const nameOf = (key) => `payment-lock ${key}`;
  const word = (what, until) => ({ status: 0, headers: {}, body: Buffer.from(what), until });
  const read = (found) => { const [what, run] = found.body.toString('utf8').split(' '); return { used: what === 'used', run }; };
  const refusal = ({ used }) => ({ refused: used ? 'used' : 'in_use' });
  function put(map, key, entry) {
    map.delete(key);
    map.set(key, entry);
    if (map.size > max) map.delete(map.keys().next().value);
  }
  setInterval(() => { const t = now(); for (const map of [held, leaving]) for (const [key, e] of map) if (e.until <= t) map.delete(key); }, 10 * 60_000).unref();
  const warn = (err) => log.warn?.(`[payment-lock] store: ${err.message}`);
  const soon = (promise, waitedFor) => {
    let timer;
    return Promise.race([promise, new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('the store did not answer')), waitMs); if (!waitedFor) timer.unref?.(); })]).finally(() => clearTimeout(timer));
  };
  // Whether the store took what was last written to it, and when that was. writes: false when it could do this one all the
  // same, being full. waitedFor: false when no request waits for it.
  let refusing = false, triedAt = -Infinity;
  const asked = async (promise, { writes = true, waitedFor = true } = {}) => {
    try {
      const out = await soon(promise, waitedFor);
      if (writes) { refusing = false; triedAt = now(); }
      return out;
    } catch (err) { refusing = true; triedAt = now(); throw err; }
  };
  // Tells the store, now or later. still: whether it is still true by then.
  async function tell(what, still = () => true, tries = againMs) {
    try { await what(); } catch (err) {
      warn(err);
      if (tries.length) setTimeout(() => { if (still()) tell(what, still, tries.slice(1)); }, tries[0]).unref?.();
    }
  }

  async function take(key, { strict = false } = {}) {
    if (key.endsWith(`:${AMBIGUOUS}`)) return { refused: 'ambiguous' };
    const own = context.getStore();
    const lent = own?.key === key ? await own.lend() : null;
    if (lent) return lent;
    const there = held.get(key), known = there && there.until > now() ? there : null;
    if (known && !known.heard) return refusal(known);
    const run = crypto.randomBytes(12).toString('hex'), name = nameOf(key);
    const mine = (found) => read(found).run === run;
    let last = Promise.resolve(), other = null, over = false, gone = false, unheard = false, handedOn = false, beat = null;
    // What this hold says to the store, one after the other.
    const inTurn = (what, how) => { last = last.then(() => asked(what(), how)); const said = last; last = last.catch(() => { unheard = true; }); return said; };
    // Writes its word in the store, over its own or where there is none, but never "in use" over "used". false: another process
    // holds the payment.
    async function say(what, until) {
      const next = word(`${what} ${run}`, until), older = (found) => mine(found) && (what === 'used' || !read(found).used);
      for (let i = 0; i < 3; i++) {
        if (await store.replace(name, older, next)) return true;
        if (gone) return true; // let go while the store was slow: that stays
        const found = await store.claim(name, next, { always: true });
        if (!found) return true;
        if (!mine(found)) { other = read(found); return false; }
        if (read(found).used) return true;
        // Its own "in use" came in between, from a call that the store did late: over that one again.
      }
      throw new Error('its own word came and went');
    }
    const renew = (how) => inTurn(() => say('in-use', now() + storeMs), how);
    const letGo = (until) => {
      if (held.get(key)?.run === run) held.delete(key);
      if (!store) return false;
      gone = true;
      put(leaving, run, { until });
      // What it said before may still come, from a call that the store does late: then it looks again.
      const remove = (more) => inTurn(() => store.replace(name, mine, null), { writes: false, waitedFor: false }).then((removed) => {
        if ((removed && !unheard) || !more.length) leaving.delete(run);
        else setTimeout(() => { if (leaving.has(run)) tell(() => remove(more.slice(1)), () => leaving.has(run)); }, more[0]).unref?.();
      });
      tell(() => remove(againMs.slice(0, 3)), () => leaving.has(run));
      return false;
    };
    put(held, key, { run, used: false, until: now() + stuckMs });
    if (store) {
      let found = null;
      const from = Date.now(), claim = () => asked(store.claim(name, word(`in-use ${run}`, now() + storeMs), { always: true }));
      try {
        // A call that fails at once is made once more; it may have been written the first time.
        found = await claim().catch((err) => { if (Date.now() - from > waitMs / 4) throw err; return claim(); });
        // The word of a hold that was let go here: this one comes in its place, or finds who came before it.
        const left = found && leaving.has(read(found).run) ? read(found).run : null;
        if (left) found = (await asked(store.replace(name, (f) => read(f).run === left, word(`in-use ${run}`, now() + storeMs)))) ? null : await claim();
      } catch (err) {
        warn(err);
        unheard = true;
        if (known) { put(held, key, known); return refusal(known); }
        if (strict) { letGo(now() + storeMs); return { refused: 'unknown' }; } // it may have been written all the same
        found = null; // from here on this process decides, and tells the store
      }
      if (found && !mine(found)) {
        const is = read(found);
        if (is.used) put(held, key, { ...is, until: found.until, heard: true }); else held.delete(key);
        return refusal(is);
      }
      const end = now() + stuckMs;
      let busy = false; // with the last one, when the store is slow
      beat = setInterval(() => {
        if (now() >= end) return clearInterval(beat);
        if (busy) return undefined;
        busy = true;
        return renew({ waitedFor: false }).catch(warn).finally(() => { busy = false; });
      }, storeMs / 4);
      beat.unref?.();
    }
    const hold = {
      refused: null,
      key,
      // Once, to code of the same request. It may have come here long after it was taken: this process may have stood still,
      // or the store was away. null: there is nothing to hand on.
      async lend() {
        if (handedOn) return null;
        handedOn = true;
        const still = store ? await renew().catch((err) => { warn(err); return true; }) : true;
        if (over) return null;
        return still ? hold : refusal(other);
      },
      async done(settled, until = now() + keepMs) {
        if (over) return false;
        over = true;
        clearInterval(beat);
        if (!settled) return letGo(now() + storeMs);
        put(held, key, { run, used: true, until });
        if (!store) return true;
        // It settled, whoever holds it by now.
        if (!strict) { tell(() => inTurn(() => store.put(name, word(`used ${run}`, until), { kind: 'small', always: true }), { waitedFor: false })); return true; }
        return (await inTurn(() => say('used', until)).catch((err) => { warn(err); return false; })) || letGo(until);
      },
    };
    return hold;
  }
  return {
    take,
    within: (hold, fn) => context.run(hold, fn),
    shared: Boolean(store),
    get up() {
      if (!store) return true;
      if (now() - triedAt >= (refusing ? downMs : upMs)) {
        triedAt = now();
        asked(store.put(nameOf('up'), word('up', now() + upMs), { kind: 'small', always: true }), { waitedFor: false }).catch(warn);
      }
      return store.ready !== false && !refusing;
    },
  };
}

export { createPaymentLock, keyOf, AMBIGUOUS };
