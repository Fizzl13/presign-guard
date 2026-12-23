// x402's payment-identifier extension: the 402 declares it, the buyer's client sends an id with the payment and keeps
// it when it retries after a lost answer (a timeout, a dropped connection). A retry with an id this service already
// answered, for the same route and input and the same payer, gets that answer again and is not settled a second time.
//
// The answer is kept when the handler has ended the response, not when it reached the buyer: a buyer that hung up
// while the work was still going on gets it too. A retry that comes while the first request is still running waits for
// it, and hears the same when that one fails: only a request sent after that starts a new purchase.
//
// Kept are answers whose payment settled (a PAYMENT-RESPONSE header and a status below 400), so a failed settlement
// never leaves a free answer behind; and what a route marks with res.locals.keepForRetry (Fizzl Pay's "your CCD was
// sent back", for a payment that was on chain before the answer).
//
// What shows that a retry comes from the buyer is the id: it is the buyer's secret, so a client should pick a random one.
// The payment itself is not checked again. Where the payer can be read it must be the same too: on EVM the
// authorization's `from`. A Concordium transaction the buyer already sent (submittedTransaction) counts by its hash,
// which is public on chain: another transaction is another payment that has already moved money, never a retry.
//
// The same id with another request (another route, query, body or sealing key) is refused with a 409 before anything
// settles, as the extension's specification asks (payment_identifier.md, "Request Binding"): it is a client's mistake, and
// a second purchase would charge it for that. The exception is a CCD transfer already on chain: that money has moved, so a
// refusal would leave the buyer with neither the money nor an answer. It is a new purchase, known by its own transaction
// (which PAYMENT-RESPONSE names); the id's first purchase keeps its request and its answer. An answer of its own that is
// still there always goes first, also under an id that later got another request.
//
// What an id was used for is in one of these states:
//   running  its request is being worked on: nothing has been sent to settle
//   sent     its payment went to settle, and nobody said it settled. Written down, with the answer, before it is sent
//            (beforeSettle), so a server that stops right after sending still knows. It may have moved the money, so the
//            id stays with its request until the chain says how it ended (src/payment-rail.js):
//              landed  the buyer paid, so a retry gets the answer that was made for it, and nothing is charged
//              never   the id is free
//              open    refused (409) until the payment can't land any more, unless the retry carries that same payment:
//                      a chain takes it only once
//              unknown (a network this can't read) the same
//   paid     settled: the id stays with that purchase, also when its answer is no longer kept
//   refunded a CCD transfer that was sent back: the same request may go again
// All of it ends after a week (holdMs); answers are kept for a day (ttlMs).
// A request that failed before its payment was sent frees the id. If a next request brings another payment, the chain is
// asked about the first one all the same.
//
// One payment pays one answer: an authorization sent for two requests, here, over MPP (noteSent) or at another Fizzl service
// on the same store, never gets an answer from the chain's word alone. Nor does one the facilitator refused in so many words:
// when it landed all the same, somebody else sent it, perhaps for an answer of theirs. That word is for a payment whose end
// nobody told: a crash, a timeout, a facilitator in trouble.
//
// In memory, and with a store (src/answer-store.js) also outside this process, so a restart doesn't lose them.
import { createHash } from "node:crypto";
import { authorizationOf } from "./payment-rail.js";
import { PAYMENT_IDENTIFIER, declarePaymentIdentifierExtension, extractPaymentIdentifier } from "@x402/extensions/payment-identifier";

const paymentIdentifierExtension = { [PAYMENT_IDENTIFIER]: declarePaymentIdentifierExtension() };
const KEPT_HEADERS = ["content-type", "payment-response", "cache-control"];
// What a retry hears that waited for a request that failed: that same answer.
const FAILED_HEADERS = [...KEPT_HEADERS, "payment-required", "retry-after"];
const SWEEP_MS = 10 * 60_000; // expired answers leave memory within this, also when nobody comes by

function decodePayment(header) {
  try { return JSON.parse(Buffer.from(String(header), "base64").toString("utf8")); } catch { return null; }
}
// A buyer can send anything where a text belongs.
const text = (v) => (typeof v === "string" ? v : "");
// Who pays: the payer of an EVM "exact" payment, the hash of a Concordium transaction already sent. Other networks
// carry the payer inside a signed transaction, so "" there: the id alone tells the buyer apart.
const payerOf = (payment) => (text(payment?.payload?.authorization?.from) || text(payment?.payload?.submittedTransaction?.hash)).toLowerCase();

const sha = (what) => createHash("sha256").update(what).digest("hex");
// The payment itself, whatever id or request it came with. An authorization by its payer and nonce: written in another
// way it is still the same one.
function fingerprint(payment) {
  const payload = payment?.payload;
  const from = text(payload?.authorization?.from), nonce = text(payload?.authorization?.nonce), hash = text(payload?.submittedTransaction?.hash);
  if (from && nonce) return `auth:${text(payment.accepted?.network)}:${from}:${nonce}`.toLowerCase();
  if (hash) return `tx:${hash.toLowerCase()}`;
  return `payload:${sha(JSON.stringify(payload ?? null))}`;
}
const buyerOf = (payment, id) => `${id} ${payerOf(payment)}`;

const refusal = (body, headers = {}) => ({ status: 409, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers }, body: Buffer.from(JSON.stringify(body)) });
const MISMATCH = refusal({ error: "This payment id was already used for another request. Nothing was charged for this one. Send it again with a new payment id.", code: "request_mismatch" });
const ALREADY_PAID = refusal({ error: "This payment id already paid for this request, and its answer is no longer kept. Nothing was charged for this one. To buy it again, send it with a new payment id.", code: "already_paid" });
const UNKNOWN = refusal({ error: "An earlier payment with this id was sent, and this service can't tell whether it went through. Nothing was charged for this one. Look that payment up in your wallet: if it did not go through, send this request with a new payment id.", code: "payment_unknown" });
// seconds comes from the buyer's own authorization (validBefore), which may name any year.
const openUntil = (seconds, now) => refusal({ error: `An earlier payment with this id can still go through until ${new Date(Math.min(seconds, 253_402_300_799) * 1000).toISOString()}. Nothing was charged for this one. Send the same request again after that; to buy it separately now, use a new payment id.`, code: "payment_open" }, { "retry-after": String(Math.min(30, Math.max(10, Math.ceil(seconds - now / 1000)))) }); // it may land any moment, and then the answer is there
const landedAlone = (tx, why = "but its answer is not kept here") => refusal({ error: `Your earlier payment with this id went through (${tx}), ${why}. Nothing was charged for this request. Write to frits@fizzl.eu with that transaction.`, code: "payment_landed", transaction: tx });
const landedShared = (tx) => landedAlone(tx, "but it was also sent for something else, or by someone else, so this service can't tell whether it already had an answer");
// Reasons of a facilitator that say it had trouble: the payment may be on its way. Any other says that it was not sent, or
// failed.
const TROUBLE = /^settle_failed$|unexpected|pending|time[_ ]?d?[_ ]?out|unavailable|internal|network_error|node|rpc|rate[_ ]?limit|congest/i;
const UNKNOWN_END = { state: "unknown" };

// What each id was used for, by buyer (id and payer). One for all routes of a service, also when they keep their answers
// apart (buy-server.js), so an id used on one route isn't free on another; `service` keeps the ids of services that share a
// store apart. attach() it to the resource server that settles the payments. Entries are small; over max the oldest go.
// A store that doesn't answer never stops a purchase: this process's own memory then decides alone.
function createUsedIds({ holdMs = 7 * 86_400_000, max = 20_000, stuckMs = 15 * 60_000, store = null, service = "", rail = null, now = () => Date.now(), log = console } = {}) {
  const used = new Map(); // buyer → { request, state: "sent" | "paid", payment: its fingerprint, terms: what the rail needs, at, until }
  const running = new Map(); // buyer → the request running now, see start()
  const unsent = new Map(); // buyer → the payment of a request that failed before it was sent: { payment, terms, at, until }
  const auths = new Map(); // authorization → { holder, until }: which purchase it was sent for, or SHARED
  const SHARED = "shared";
  const scope = service ? `${service} ` : "";
  const nameOf = (buyer) => `${scope}id-use ${buyer}`;
  // The authorization a payment carries (src/payment-rail.js). One name at every service on this store.
  const authOf = (payment, option) => (rail ? authorizationOf(payment, option) : null);
  const authOfTerms = (terms) => authOf({ payload: { authorization: terms } }, terms);
  const authName = (auth) => `sent-payment ${auth}`;
  const holderOf = (buyer, request) => sha(`${scope}${buyer} ${request}`);
  // The same use of an id: read again from the store it is another object.
  const same = (a, b) => a.state === b.state && a.payment === b.payment && a.at === b.at;
  const live = (map, key) => { const e = map.get(key); return e && e.until > now() ? e : null; };
  const warn = (what) => (err) => { log.warn?.(`[retry] ${what}: ${err.message}`); return null; };
  function put(map, key, entry, limit = max) {
    map.delete(key);
    map.set(key, entry);
    if (map.size > limit) map.delete(map.keys().next().value);
  }
  setInterval(() => { const t = now(); for (const map of [used, running, unsent, auths]) for (const [key, e] of map) if (e.until <= t) map.delete(key); }, SWEEP_MS).unref();

  const packed = ({ until, looked, ...entry }) => ({ status: 0, headers: {}, body: Buffer.from(JSON.stringify(entry)), until });
  const unpacked = (found) => ({ ...JSON.parse(found.body.toString("utf8")), until: found.until });

  // Writes down which purchase this authorization is sent for; "shared" when it was sent for another one too, or when the
  // store can't say.
  async function hold(auth, holder, until) {
    const mine = live(auths, auth);
    let ok = !mine || mine.holder === holder;
    if (ok && store) {
      try {
        const there = await store.claim(authName(auth), { status: 0, headers: {}, body: Buffer.from(holder), until });
        // Shared meanwhile: the same payment came in by another way while the store was asked.
        ok = (!there || there.body.toString("utf8") === holder) && live(auths, auth)?.holder !== SHARED;
      } catch (err) { warn("payment not stored")(err); ok = false; }
    }
    if (ok) put(auths, auth, { holder, until }); else share(auth);
  }
  function share(auth) {
    const until = now() + holdMs;
    put(auths, auth, { holder: SHARED, until });
    store?.put(authName(auth), { status: 0, headers: {}, body: Buffer.from(SHARED), until }, { kind: "small" }).catch(warn("payment not stored"));
  }
  // Sent for this purchase alone? null: the store can't say now.
  async function held(auth, holder) {
    const mine = live(auths, auth);
    if (mine && mine.holder !== holder) return false;
    if (!store) return Boolean(mine);
    return store.get(authName(auth)).then((there) => there?.body.toString("utf8") === holder, () => null);
  }
  // The chain's word on an entry's payment. A buyer may ask often, and many at once: the chain is asked again only 5 s after
  // its last answer, and never after a final one.
  function look(entry) {
    const was = entry.looked;
    if (!was || (was.done && !was.final && now() - was.at >= 5000)) {
      const looked = { done: false, final: false, at: 0 };
      looked.is = rail.outcome(entry.terms, entry.at).catch(() => UNKNOWN_END).then((is) => Object.assign(looked, { done: true, final: is.state === "landed" || is.state === "never", at: now() }) && is);
      entry.looked = looked;
    }
    return entry.looked.is;
  }

  const api = {
    attach(resourceServer) {
      resourceServer.onBeforeSettle(api.beforeSettle);
      resourceServer.onVerifiedPaymentCanceled(api.notSent);
      resourceServer.onSettleFailure(api.failed);
      return api;
    },
    // A payment that is sent without beforeSettle (src/mpp-pay.cjs): it has its answer there.
    noteSent(payment, option) {
      const auth = authOf(payment, option);
      if (auth && auth !== "unreadable") share(auth);
    },
    // The facilitator's word on a payment that did not settle.
    async failed({ paymentPayload, requirements, result, error }) {
      const why = text((result ?? error)?.errorReason);
      if (!why || TROUBLE.test(why)) return;
      // Sent before for this same purchase, and nobody said how that ended: this word is about the second time only.
      const id = extractPaymentIdentifier(paymentPayload);
      if (id && live(running, buyerOf(paymentPayload, id))?.again) return;
      api.noteSent(paymentPayload, requirements);
    },
    // What this process knows of the id: the request running with it, or what it was used for.
    known(buyer) { return live(running, buyer) ?? live(used, buyer); },
    // What it was used for before this request, also before this process started.
    async before(buyer) {
      const mine = live(used, buyer);
      if (mine || !store) return mine;
      try {
        const found = await store.get(nameOf(buyer));
        if (!found || found.until <= now()) return null;
        const entry = unpacked(found);
        put(used, buyer, entry);
        return entry;
      } catch (err) { return warn("store")(err); }
    },
    // save(): keeps the answer as it is now, for when only the chain knows that it was paid.
    start(buyer, request, payment, { save = async () => {} } = {}) {
      const mine = { request, state: "running", payment, save, sending: false, sent: false, again: false, stopped: false, until: now() + stuckMs };
      put(running, buyer, mine);
      mine.end = () => { if (running.get(buyer) === mine) running.delete(buyer); };
      return mine;
    },
    // The last moment before a payment is sent. Never throws: that would stop the settlement.
    async beforeSettle({ paymentPayload, requirements }) {
      const auth = authOf(paymentPayload, requirements);
      // Nobody signs like that, and it could not be told apart from the same payment sent elsewhere.
      if (auth === "unreadable") return { abort: true, reason: "invalid_payload", message: "This payment's authorization can't be read. It was not sent." };
      try {
        const terms = rail?.describe(paymentPayload, requirements) ?? null;
        const payment = fingerprint(paymentPayload);
        const until = now() + holdMs;
        const id = extractPaymentIdentifier(paymentPayload);
        const buyer = id && buyerOf(paymentPayload, id);
        const mine = buyer && live(running, buyer);
        // No id, or the payment is (also) being sent for something else than this request, such as a paid MCP tool.
        if (!mine || mine.payment !== payment || mine.sending) { if (auth) share(auth); return undefined; }
        mine.sending = true; // before anything is waited for: the same payment may come in twice at the same moment
        if (auth) await hold(auth, holderOf(buyer, mine.request), until);
        const entry = { request: mine.request, state: "sent", payment, terms, at: now(), until };
        const [there] = await Promise.all([store ? store.claim(nameOf(buyer), packed(entry)).then((e) => e && unpacked(e)).catch(warn("id not stored")) : null, mine.save()]);
        // Another process sent a payment with this id since this request looked: one of the two is enough.
        if (there && !(there.state === "sent" && there.payment === payment)) {
          return { abort: true, reason: "payment_id_in_use", message: "Another request with this payment id is being paid. This payment was not sent." };
        }
        const earlier = there ?? live(used, buyer);
        mine.again = earlier?.payment === payment;
        put(used, buyer, mine.again ? { ...entry, at: Math.min(entry.at, earlier.at) } : entry);
        mine.sent = true;
      } catch (err) { if (auth) share(auth); warn("before settling")(err); }
      return undefined;
    },
    // state: "refunded" when the money went back.
    paid(buyer, { request, payment }, state = "paid") {
      const entry = { request, state, payment, at: now(), until: now() + holdMs };
      put(used, buyer, entry);
      store?.put(nameOf(buyer), packed(entry), { kind: "small" }).catch(warn("id not stored"));
    },
    // Sent, but by a way that doesn't call beforeSettle.
    sent(buyer, { request, payment }) {
      const entry = { request, state: "sent", payment, terms: null, at: now(), until: now() + holdMs };
      put(used, buyer, entry);
      store?.put(nameOf(buyer), packed(entry), { kind: "small" }).catch(warn("id not stored"));
    },
    // A payment that was found valid, but not sent: its request failed, or beforeSettle stopped it.
    async notSent({ paymentPayload, requirements }) {
      const id = extractPaymentIdentifier(paymentPayload);
      if (!id) return;
      const buyer = buyerOf(paymentPayload, id), payment = fingerprint(paymentPayload);
      const mine = live(running, buyer);
      if (mine?.payment === payment && !mine.sent) mine.stopped = true;
      const terms = rail?.describe(paymentPayload, requirements);
      if (terms) put(unsent, buyer, { payment, terms, at: now(), until: now() + holdMs }, 2000);
    },
    // How the payment of an earlier use ended: { state: "landed", tx, shared } | { state: "never" } | { state: "open", until } |
    // { state: "unknown" }. shared: it was sent for something else too; null when that can't be looked up now.
    async outcome(buyer, entry) {
      if (!rail || !entry.terms) return UNKNOWN_END;
      const is = await look(entry);
      if (is.state !== "landed") return is;
      const alone = await held(authOfTerms(entry.terms), holderOf(buyer, entry.request));
      return { ...is, shared: alone === null ? null : !alone };
    },
    // A payment this service did not send, and all the same went through (whoever holds a signed authorization can send
    // it): its transaction, else null.
    async sentByOthers(buyer, payment) {
      const entry = live(unsent, buyer);
      if (!entry || entry.payment === payment) return null;
      const is = await look(entry);
      if (is.state === "landed") {
        // Sent for another purchase, here or at another Fizzl service: that one has its answer.
        const auth = authOfTerms(entry.terms);
        if (!live(auths, auth) && !(await store?.get(authName(auth)).catch(() => null))) return is.tx;
      }
      if (unsent.get(buyer) === entry) unsent.delete(buyer);
      return null;
    },
    // Only the use that was looked at: while the chain was asked, the id may have been freed and used again.
    async free(buyer, entry) {
      const mine = used.get(buyer);
      if (mine && !same(mine, entry)) return;
      used.delete(buyer);
      if (!store) return;
      try {
        const there = await store.get(nameOf(buyer));
        if (there && same(unpacked(there), entry)) await store.del(nameOf(buyer));
      } catch (err) { warn("id not freed")(err); }
    },
    size: () => used.size,
    forgetLooks() { for (const map of [used, unsent]) for (const e of map.values()) delete e.looked; }, // for tests
  };
  return api;
}

// maxBytes: a larger answer is not kept; maxTotalBytes: over it the oldest go. waitMs: how long a retry waits for the
// first request; maxWaiting: how many may, over all buyers. stuckMs: a request that never ends stops counting as running.
// onLanded({ work, tx, payer }): what a route does once it is paid never ran for a payment that only the
// chain knows of. Such a route sets res.locals.afterPaid to what it takes (plain JSON); that is kept with the answer and
// comes back here as `work`, before the buyer gets the answer. When it throws, the buyer hears payment_landed.
// resend: whether a payment that can still land may be sent again, which runs the route again. false for Fizzl Buy and Fizzl
// Pay, where each run pays a seller: the buyer hears payment_open until the chain has decided.
function createPaymentRetry({ ttlMs = 86_400_000, holdMs = 7 * 86_400_000, max = 2000, maxBytes = 256 * 1024, maxTotalBytes = 64 * 1024 * 1024, waitMs = 60_000, maxWaiting = 200, stuckMs = 15 * 60_000, store = null, service = "", rail = null, onLanded = null, resend = true, now = () => Date.now(), log = console, used = createUsedIds({ holdMs, stuckMs, store, service, rail, now, log }) } = {}) {
  const scope = service ? `${service} ` : "";
  const answers = new Map(); // key → { status, headers, body, until }, oldest first
  const running = new Map(); // key → a promise of how that request ended: its answer when it failed, else true
  let waiting = 0;
  let total = 0; // bytes of all bodies in answers

  function forget(key) {
    const a = answers.get(key);
    if (a) { total -= a.body.length; answers.delete(key); }
  }
  function prune() {
    const t = now();
    // All of them: an answer read back from the store is older than its place in the map.
    for (const [key, a] of answers) if (a.until <= t) forget(key);
    for (const key of answers.keys()) {
      if (answers.size <= max && total <= maxTotalBytes) break;
      forget(key);
    }
  }
  setInterval(prune, SWEEP_MS).unref();
  const keep = (key, answer) => { forget(key); answers.set(key, answer); total += answer.body.length; prune(); };
  const kept = (key) => { const a = answers.get(key); return a && a.until > now() ? a : null; };

  function give(res, a) {
    // The stored answer carries its PAYMENT-RESPONSE, but nothing is paid now, and this request's own header is never
    // verified: no Fizzl Pass credit for it (src/fizzl-vault.js).
    res.locals.noVaultCredit = true;
    res.status(a.status);
    for (const [name, value] of Object.entries(a.headers)) res.setHeader(name, value);
    return res.end(a.body);
  }

  const answerOf = (res, sent, names) => {
    const headers = {};
    for (const name of names) if (res.getHeader(name) != null) headers[name] = String(res.getHeader(name));
    return { status: res.statusCode, headers, body: Buffer.isBuffer(sent) ? sent : Buffer.from(sent == null ? "" : typeof sent === "string" ? sent : JSON.stringify(sent)) };
  };

  // Waits until the running request has ended, the retry's own caller is gone, or time is up (false).
  async function waitFor(done, res, ms) {
    let timer, gone;
    waiting += 1;
    try {
      return await Promise.race([
        done,
        new Promise((resolve) => { timer = setTimeout(() => resolve(false), ms); gone = () => resolve(false); res.once("close", gone); }),
      ]);
    } finally { waiting -= 1; clearTimeout(timer); res.removeListener("close", gone); }
  }

  const inStore = async (key) => {
    const a = store ? await store.get(`${scope}${key}`).catch((err) => { log.warn?.(`[retry] store: ${err.message}`); return null; }) : null;
    return a && a.until > now() ? a : null;
  };
  const toStore = (key, answer, options) => store?.put(`${scope}${key}`, answer, options).catch((err) => log.warn?.(`[retry] not stored: ${err.message}`));
  // An answer whose payment went to settle and nobody said it settled. Under a name of its own, so it is never taken for a
  // paid one: only the chain's word gives it to the buyer.
  const waitingFor = (key) => `unpaid ${key}`;

  // What the id was used for before decides: null to go on with this request, else the answer it gets.
  async function decide(key, buyer, request, payment, before) {
    if (!before) {
      const tx = await used.sentByOthers(buyer, payment);
      return tx ? landedAlone(tx) : null;
    }
    const same = before.request === request;
    if (before.state === "paid") return same ? ALREADY_PAID : MISMATCH;
    if (before.state === "refunded") { if (same) await used.free(buyer, before); return same ? null : MISMATCH; }
    const is = await used.outcome(buyer, before);
    if (is.state === "never") {
      // The answer made for that payment goes too: another payment gets its own.
      forget(waitingFor(key));
      await Promise.all([used.free(buyer, before), store?.del(`${scope}${waitingFor(key)}`).catch(() => {})]);
      return null;
    }
    if (!same) return MISMATCH;
    if (is.state === "landed") {
      if (is.shared) return landedShared(is.tx);
      if (is.shared === null) return landedAlone(is.tx, "but its answer can't be looked up just now; send the same request again in a minute");
      const { work, ...a } = kept(waitingFor(key)) ?? await inStore(waitingFor(key)) ?? {};
      if (!a.body) { log.error?.(`[retry] paid (${is.tx}) and its answer is gone`); return landedAlone(is.tx); }
      if (work) {
        try { await onLanded({ work, tx: is.tx, payer: before.terms.from }); } catch (err) {
          log.error?.(`[retry] paid (${is.tx}), but what it paid for could not be released: ${err.message}`);
          return landedAlone(is.tx, "but what it paid for could not be released just now; send the same request again in a minute");
        }
      }
      const receipt = { success: true, transaction: is.tx, network: before.terms.network, payer: before.terms.from };
      const answer = { ...a, headers: { ...a.headers, "payment-response": Buffer.from(JSON.stringify(receipt)).toString("base64") }, until: now() + ttlMs };
      keep(key, answer);
      toStore(key, answer);
      used.paid(buyer, before);
      return answer;
    }
    // The chain takes it only once. Where every run costs us money, an answer that is waiting for it isn't made again.
    if (before.payment === payment && (resend || is.state !== "open" || !(kept(waitingFor(key)) ?? await inStore(waitingFor(key))))) return null;
    return is.state === "open" ? openUntil(is.until, now()) : UNKNOWN;
  }

  // payment: its fingerprint.
  async function handle(req, res, next, key, buyer, request, payment) {
    const until = now() + waitMs;
    // A loop: a request that ended without an answer to give (it hung for stuckMs) leaves the purchase to one of the
    // waiting retries, and the others wait for that one.
    for (;;) {
      const a = kept(key);
      if (a) return give(res, a);
      const busy = used.known(buyer);
      if (busy && busy.request !== request) {
        // Its own answer may be in the store all the same: bought before a restart, or before ids were remembered.
        const own = await inStore(key);
        if (own) { keep(key, own); return give(res, own); }
        const no = busy.state === "running" ? MISMATCH : await decide(key, buyer, request, payment, busy);
        if (no) return give(res, no);
        continue;
      }
      const first = running.get(key);
      if (!first) break;
      const left = until - now();
      const ended = left <= 0 || waiting >= maxWaiting ? false : await waitFor(first, res, left);
      if (res.destroyed || res.writableEnded) return undefined; // nobody to answer, and nothing is bought for them
      if (ended.status) return give(res, ended);
      if (!ended) {
        res.set("Retry-After", "10");
        return res.status(409).json({ error: "This purchase is still running. Send the same request again in a few seconds for its answer; it is not charged twice." });
      }
    }
    let ended;
    const done = new Promise((resolve) => { ended = resolve; });
    running.set(key, done);
    let sent = null, worked = false;
    const mine = used.start(buyer, request, payment, {
      save: async () => {
        if (sent === null) return;
        const answer = { ...answerOf(res, sent, KEPT_HEADERS), ...(res.locals.afterPaid && { work: res.locals.afterPaid }), until: now() + ttlMs };
        if (answer.body.length > maxBytes) return;
        keep(waitingFor(key), answer);
        await toStore(waitingFor(key), answer, { kind: "waiting" });
      },
    });
    const finish = (how = true) => { clearTimeout(stuck); if (running.get(key) === done) running.delete(key); ended(how); };
    const stuck = setTimeout(() => finish(), stuckMs);
    stuck.unref?.();
    let answer;
    try {
      const [found, before] = await Promise.all([inStore(key), used.before(buyer)]);
      if (found) keep(key, found);
      answer = found ?? await decide(key, buyer, request, payment, before);
    } catch (err) { mine.end(); finish(); throw err; }
    if (answer) { mine.end(); finish(answer); return give(res, answer); }
    // Hung up meanwhile: go on all the same. A CCD payment is on chain already, so stopping here would lose it.
    const send = res.send.bind(res);
    res.send = (body) => { sent = body; if (res.statusCode < 400) worked = true; return send(body); };
    // The paywall holds the response back until the payment has settled, and calls this end then, also when the buyer
    // is gone ("finish" never comes in that case).
    const end = res.end;
    res.end = function (...args) {
      res.end = end;
      try {
        // Sent to settle: beforeSettle saw it. Without that, PAYMENT-RESPONSE says so, also when it failed; and a facilitator
        // whose answer can't be read gives an error without it, after the handler's own answer was fine.
        const settling = !mine.stopped && (mine.sent || res.getHeader("payment-response") || (worked && res.statusCode >= 400));
        const settled = res.statusCode < 400 && Boolean(res.getHeader("payment-response"));
        mine.end();
        if (settled || res.locals.keepForRetry) used.paid(buyer, mine, settled ? "paid" : "refunded");
        else if (settling && !mine.sent) used.sent(buyer, mine);
        if (settled || res.locals.keepForRetry) {
          forget(waitingFor(key));
          const answer = sent === null ? null : { ...answerOf(res, sent, KEPT_HEADERS), until: now() + ttlMs };
          if (answer && answer.body.length <= maxBytes) {
            keep(key, answer);
            toStore(key, answer);
          }
          if (mine.sent) store?.del(`${scope}${waitingFor(key)}`).catch(() => {}); // it ends by itself within a day
        }
      } finally { finish(res.statusCode >= 400 ? answerOf(res, sent, FAILED_HEADERS) : true); }
      return end.apply(res, args);
    };
    return next();
  }

  function middleware(req, res, next) {
    const header = req.get("payment-signature");
    const payment = header ? decodePayment(header) : null;
    const id = payment ? extractPaymentIdentifier(payment) : null;
    if (!id) return next();
    const input = req.body === undefined ? "" : sha(JSON.stringify(req.body));
    // A sealed answer (x402 Doctor's) only opens with the key it was sealed to: another key, or none, is
    // another answer, so the key is part of what a retry must repeat.
    const sealedKey = req.get("x-sealed-delivery");
    const sealed = sealedKey ? sha(sealedKey.trim()) : "-";
    return handle(req, res, next, `${req.method} ${req.originalUrl} ${input} ${id} ${sealed} ${payerOf(payment)}`, buyerOf(payment, id), sha(`${req.method} ${req.originalUrl} ${input} ${sealed}`), fingerprint(payment)).catch(next);
  }

  const paidOnes = () => [...answers.keys()].filter((key) => !key.startsWith("unpaid ")).length;
  return { middleware, size: paidOnes, attach: used.attach, noteSent: used.noteSent, forgetLooks: used.forgetLooks };
}

export { createPaymentRetry, createUsedIds, paymentIdentifierExtension };
