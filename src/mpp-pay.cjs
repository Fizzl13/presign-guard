// MPP (Machine Payments Protocol, Stripe + Tempo) next to x402 on the paid routes, so
// agents that speak MPP can pay the Doctor too. The `evm` charge method: the agent signs
// the same EIP-3009 USDC transfer on Base as for x402, so the same facilitator (CDP)
// verifies and settles it. Compatible with mppx (wevm/mppx) clients.
//
// - A 402 gets `WWW-Authenticate: Payment id=…, realm=…, method="evm", intent="charge",
//   request=…, expires=…, opaque=…` next to the x402 PAYMENT-REQUIRED header.
// - The agent answers with `Authorization: Payment <base64url credential>`. The challenge
//   id is an HMAC over the challenge (and the route and a random part, in opaque), so no state
//   is needed, and no two 402s have the same one;
//   the authorization nonce must be keccak256(JSON.stringify([id, realm])).
// - Like x402: verified first, settled only after a 2xx answer (a failed diagnosis is
//   never charged), then `Payment-Receipt` on the response.
//
// And, with `tempo`, the `tempo` charge method in "push" and "pull" mode. Push: the agent sends
// USDC on Tempo itself (a TIP-20 transferWithMemo whose memo binds the realm and challenge id) and
// answers with the transaction hash. Pull (mppx's default for a local key): the agent signs that
// same transaction, paying its own Tempo fee, and sends it; we check its one call before we
// broadcast it (no fee sponsoring). Either way we read the receipt from a Tempo RPC, so no
// facilitator. The payment is final before the answer; a failed answer frees the hash, so the
// same credential can be sent again while the challenge lasts.
//
// And, with `xrpl`, the `xrpl` charge method of Ripple's xrpl-mpp-sdk in "pull" mode: RLUSD on the XRP Ledger. The
// agent signs a Payment and sends the blob; it is verified and submitted by the same in-process XRPL facilitator as
// x402's xrpl:0 payments (src/xrpl-facilitator.js), after a 2xx answer like evm. The challenge names the InvoiceID
// the Payment must carry (sha256 of realm, "mpp" and the challenge's reference), so one signed Payment pays one
// challenge only.
//
// A credential that isn't taken gets a 402 with a new challenge, and a client pays for that. So one that may have paid already
// (used, in use, sent with an unknown end, too old to know) gets a 409 with the reason and no challenge. So does a Tempo
// transaction that doesn't fit: the agent has made that payment already.
const crypto = require('crypto');
const { keccak256, stringToHex, getAddress, decodeFunctionData } = require('viem');
// viem/tempo reads a signed Tempo transaction (type 0x76) for pull mode; loaded when first needed.
let tempoLib = null;
const tempoTx = () => (tempoLib ||= require('viem/tempo'));

const METHOD = 'evm';
const TEMPO = 'tempo';
const INTENT = 'charge';
const BASE_CHAIN_ID = 8453;
const BASE_USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const USDC_EIP712 = { name: 'USD Coin', version: '2' };
const EXPIRES_SECONDS = 300;
// Tempo mainnet pays in USDC.e (the mppx default), the Moderato testnet in pathUSD. Both 6 decimals.
const TEMPO_CHAINS = {
  4217: { name: 'Tempo', currency: getAddress('0x20c000000000000000000000b9537d11c60e8b50'), rpc: 'https://rpc.tempo.xyz' },
  42431: { name: 'Tempo Moderato', currency: getAddress('0x20c0000000000000000000000000000000000000'), rpc: 'https://rpc.moderato.tempo.xyz' },
};
const TRANSFER_WITH_MEMO = keccak256(stringToHex('TransferWithMemo(address,address,uint256,bytes32)'));
const XRPL = 'xrpl';
// RLUSD: its 5-letter code as a 40-hex currency code, and Ripple's issuer per network (the x402 network id with it).
const RLUSD_HEX = '524C555344000000000000000000000000000000';
const XRPL_NETWORKS = {
  mainnet: { x402: 'xrpl:0', issuer: 'rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De', label: 'xrpl:0' },
  testnet: { x402: 'xrpl:1', issuer: 'rQhWct2fv4Vc4KRjRgMrxa8xPN9Zx9iLKV', label: 'xrpl:1' },
};
const sha256Upper = (s) => crypto.createHash('sha256').update(String(s), 'utf8').digest('hex').toUpperCase();

// The 32-byte MPP memo (mppx Attribution): keccak256("mpp")[0:4], version 1,
// keccak256(realm)[0:10], client fingerprint [10 bytes], keccak256(challenge id)[0:7].
const MEMO_TAG = keccak256(stringToHex('mpp')).slice(0, 10);
const fingerprint = (value, bytes) => keccak256(stringToHex(String(value))).slice(2, 2 + bytes * 2);
function memoBinds(memo, realm, challengeId) {
  const m = String(memo).toLowerCase();
  return m.length === 66 && m.slice(0, 10) === MEMO_TAG && m.slice(10, 12) === '01'
    && m.slice(12, 32) === fingerprint(realm, 10) && m.slice(52) === fingerprint(challengeId, 7);
}
const topicAddress = (topic) => getAddress(`0x${String(topic).slice(-40)}`);

class RpcRefused extends Error {}
// The node says that it has the transaction already: it was sent before, and is on its way or in a block.
const HAS_IT = /\b(already (known|imported|exists)|known transaction)/i;
// Or that its nonce was used: by this transaction, or by another one of the same payer.
const NONCE_USED = /\bnonce( is)? too low/i;
// Broadcasts a signed transaction. A JSON-RPC error is the node refusing it (RpcRefused); anything else is an outage.
async function rpcSend(rpc, raw) {
  const res = await fetch(rpc, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_sendRawTransaction', params: [raw] }),
    signal: AbortSignal.timeout(10000),
  });
  if (!res.ok) throw new Error(`Tempo RPC answered ${res.status}`);
  const body = await res.json();
  if (body.error) throw new RpcRefused(String(body.error.message || 'refused').slice(0, 120));
  return body.result;
}

async function rpcReceipt(rpc, hash) {
  const res = await fetch(rpc, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_getTransactionReceipt', params: [hash] }),
    signal: AbortSignal.timeout(10000),
  });
  if (!res.ok) throw new Error(`Tempo RPC answered ${res.status}`);
  const body = await res.json();
  if (body.error) throw new Error(`Tempo RPC: ${body.error.message || 'error'}`);
  return body.result;
}

const b64u = (s) => Buffer.from(s).toString('base64url');
const fromB64u = (s) => Buffer.from(String(s), 'base64url').toString('utf8');

// RFC 8785-style canonical JSON (sorted keys), as mppx serializes the request.
function canonical(v) {
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  if (v && typeof v === 'object') return `{${Object.keys(v).sort().filter((k) => v[k] !== undefined).map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}`;
  return JSON.stringify(v);
}

// "10000" (USDC units) -> "0.01": RLUSD is an issued currency, so its amount is a decimal string.
function decimalUsd(atomic) {
  const s = String(atomic).padStart(7, '0');
  const frac = s.slice(-6).replace(/0+$/, '');
  return `${s.slice(0, -6).replace(/^0+(?=\d)/, '')}${frac ? `.${frac}` : ''}`;
}

// "$0.01" -> "10000" (USDC has 6 decimals).
function atomicUsdc(price) {
  const m = /^\$?(\d+)(?:\.(\d{1,6}))?$/.exec(String(price).trim());
  if (!m) throw new Error(`MPP: can't read price ${price}`);
  return String(BigInt(m[1]) * 1000000n + BigInt((m[2] || '').padEnd(6, '0') || '0'));
}

const quote = (s) => `"${String(s).replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;

// paid: the payment, when only its challenge isn't good (any more). moved: it was made before the request, so there may be no new
// challenge.
class PaymentError extends Error { constructor(message, { paid = null, moved = false } = {}) { super(message); Object.assign(this, { paid, moved }); } }
// A Tempo payment moves the money before the answer. So a buyer whose payment may be fine isn't asked for a new one: that is a
// 409 without a challenge, because a client pays for each 402 it gets.
class TempoOpen extends Error { constructor(error, code, reason, again = true) { super(error); this.says = { error, code, reason }; this.again = again; } }

// facilitator: { verify(paymentPayload, requirements), settle(paymentPayload, requirements) } (x402 v2),
// for the evm method. tempo: { recipient, chainId = 4217, currency, rpc, getReceipt(hash), sendRaw(raw),
// waitMs } turns on the tempo method (getReceipt and sendRaw replace the RPC calls, for tests). xrpl: { recipient, facilitator, network =
// "mainnet", issuer } turns on the xrpl method (RLUSD; the facilitator is an x402 XRPL one, src/xrpl-facilitator.js).
// noteSent(payment, requirements): called before a payment settles through the facilitator; { refused } when it may not be
// sent, else a hold on it whose done(settled, why) is told how it ended. The same authorization can also come in over x402, where
// a payment id could ask for the answer a second time (src/payment-retry.js). refusalOf(payment, { why, sent }), from there
// too: the 409 for a payment that was used, is being used, is too old to know or may have gone through, else null.
// lock (src/payment-lock.js): tempo needs it. That payment was made before the request, so nothing but the lock keeps it from
// paying a second answer. While its store is away tempo isn't offered, and a payment that is sent all the same waits.
function createMppPay({ secret, realm, recipient, routes, facilitator, noteSent = () => null, refusalOf = async () => null, lock = null, tempo = null, xrpl = null, now = () => Date.now(), log = console }) {
  if (!secret) throw new Error('MPP needs a secret');
  const payTo = recipient ? getAddress(recipient) : null;
  if (facilitator && !payTo) throw new Error('MPP evm needs a recipient');
  if (tempo && !lock) throw new Error('MPP tempo needs a payment lock');
  let tempoCfg = null;
  if (tempo) {
    const chainId = Number(tempo.chainId || 4217);
    const known = TEMPO_CHAINS[chainId] || {};
    const rpc = tempo.rpc || known.rpc;
    tempoCfg = {
      chainId,
      name: known.name || `Tempo ${chainId}`,
      recipient: getAddress(tempo.recipient),
      currency: getAddress(tempo.currency || known.currency),
      getReceipt: tempo.getReceipt || ((hash) => rpcReceipt(rpc, hash)),
      sendRaw: tempo.sendRaw || ((raw) => rpcSend(rpc, raw)),
      waitMs: tempo.waitMs ?? 15000, // pull mode: how long to wait for the broadcast transaction's receipt
      keepSent: tempo.keepSent ?? 10_000, // and how many transactions it remembers that it sent
    };
  }
  // xrpl.issuer overrides Ripple's RLUSD issuer (a test issuer on testnet).
  const xrplCfg = xrpl ? { ...XRPL_NETWORKS[xrpl.network || 'mainnet'], ...(xrpl.issuer && { issuer: xrpl.issuer }), network: xrpl.network || 'mainnet', recipient: xrpl.recipient, facilitator: xrpl.facilitator } : null;
  if (xrplCfg && !(xrplCfg.x402 && /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/.test(String(xrplCfg.recipient)) && xrplCfg.facilitator)) throw new Error('MPP xrpl needs a known network, an r-address recipient and a facilitator');
  const xrplBinding = (reference) => `${realm} mpp ${reference}`;
  // "GET /signal/:pair" -> the route key and its price; a request matches by method and path.
  const prices = new Map(Object.entries(routes).map(([route, price]) => [route, atomicUsdc(price)]));
  const patterns = [...prices.keys()].map((route) => {
    const [method, path] = route.split(' ');
    const re = new RegExp(`^${path.split('/').map((part) => (part.startsWith(':') ? '[^/]+' : part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))).join('/')}/?$`);
    return { route, method, re };
  });
  const routeOf = (req) => {
    const path = `${req.baseUrl || ''}${req.path}`;
    const hit = patterns.find((p) => p.method === req.method && p.re.test(path));
    return hit ? hit.route : null;
  };
  const inFlight = new Set(); // nonces being served, so one signature can't buy two answers at once
  const sent = new Set(); // Tempo transactions a node took from here, or may have: what it says of them later is no clear no

  const requestFor = {
    [METHOD]: facilitator ? (amount) => ({
      amount,
      currency: BASE_USDC,
      methodDetails: { chainId: BASE_CHAIN_ID, credentialTypes: ['authorization'], decimals: 6 },
      recipient: payTo,
    }) : null,
    // Push (the agent broadcasts and sends the hash) or pull (it sends the signed transaction and we broadcast it).
    [TEMPO]: tempoCfg ? (amount) => ({
      amount,
      currency: tempoCfg.currency,
      methodDetails: { chainId: tempoCfg.chainId, supportedModes: ['push', 'pull'] },
      recipient: tempoCfg.recipient,
    }) : null,
    // reference: a fresh nonce per challenge (the id is an HMAC over the challenge, so it covers it), and the InvoiceID
    // the signed Payment must carry. Pull only: we submit the blob after the answer.
    [XRPL]: xrplCfg ? (amount, reference = crypto.randomUUID()) => ({
      amount: decimalUsd(amount),
      currency: JSON.stringify({ currency: RLUSD_HEX, issuer: xrplCfg.issuer }),
      methodDetails: { invoiceId: sha256Upper(xrplBinding(reference)), network: xrplCfg.network, reference },
      recipient: xrplCfg.recipient,
    }) : null,
  };
  const methods = Object.keys(requestFor).filter((m) => requestFor[m]);
  if (!methods.length) throw new Error('MPP needs a facilitator (evm) or tempo');
  const idOf = (c) => crypto.createHmac('sha256', secret)
    .update([c.realm, c.method, c.intent, b64u(canonical(c.request)), c.expires || '', c.digest || '', c.opaque || ''].join('|'))
    .digest('base64url');

  function challengeFor(route, method = methods[0]) {
    const c = {
      realm,
      method,
      intent: INTENT,
      request: requestFor[method](prices.get(route)),
      expires: new Date(now() + EXPIRES_SECONDS * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z'),
      opaque: b64u(canonical({ route, once: crypto.randomBytes(16).toString('base64url') })),
    };
    c.id = idOf(c);
    return c;
  }
  const header = (c) => `Payment ${[
    `id=${quote(c.id)}`, `realm=${quote(c.realm)}`, `method=${quote(c.method)}`, `intent=${quote(c.intent)}`,
    `request=${quote(b64u(canonical(c.request)))}`, `expires=${quote(c.expires)}`, `opaque=${quote(c.opaque)}`,
  ].join(', ')}`;
  // One challenge per method, each its own WWW-Authenticate line.
  const headersFor = (route) => methods.filter((m) => m !== TEMPO || lock.up).map((m) => header(challengeFor(route, m)));

  const requirementsFor = (request) => ({
    scheme: 'exact',
    network: `eip155:${request.methodDetails.chainId}`,
    amount: request.amount,
    asset: request.currency,
    payTo: request.recipient,
    maxTimeoutSeconds: EXPIRES_SECONDS,
    extra: { ...USDC_EIP712, assetTransferMethod: 'eip3009' },
  });

  // The credential from the Authorization header, checked against what this route asks. Throws PaymentError.
  function readCredential(value, route) {
    const m = /(?:^|,)\s*Payment\s+([A-Za-z0-9_-]+)\s*(?:,|$)/i.exec(value);
    if (!m) throw new PaymentError('No Payment credential in the Authorization header.');
    let cred;
    try { cred = JSON.parse(fromB64u(m[1])); } catch { throw new PaymentError("The Payment credential isn't base64url JSON."); }
    const c = cred && cred.challenge, p = cred && cred.payload;
    if (!c || !p || typeof c !== 'object' || typeof p !== 'object') throw new PaymentError('The credential needs a challenge and a payload.');
    let request;
    try { request = typeof c.request === 'string' ? JSON.parse(fromB64u(c.request)) : c.request; } catch { throw new PaymentError("The challenge request can't be read."); }
    const echoed = { realm: c.realm, method: c.method, intent: c.intent, request, expires: c.expires, digest: c.digest, opaque: c.opaque };
    const want = Buffer.from(idOf(echoed)), got = Buffer.from(String(c.id || ''));
    const before = { moved: c.method === TEMPO };
    if (want.length !== got.length || !crypto.timingSafeEqual(want, got)) throw new PaymentError("That challenge wasn't issued here (id doesn't match). Ask again for a fresh 402.", before);
    // Several services may share one MPP_SECRET: a challenge only pays the service (realm) that issued it.
    if (c.realm !== realm) throw new PaymentError('That challenge is for another service.', before);
    let bound;
    try { bound = JSON.parse(fromB64u(c.opaque)).route; } catch { bound = null; }
    if (!methods.includes(c.method) || c.intent !== INTENT) throw new PaymentError(`Only intent "charge" with method ${methods.map((m) => `"${m}"`).join(' or ')} is accepted here.`, before);
    const late = bound !== route ? 'That challenge is for another route.'
      : canonical(request) !== canonical(requestFor[c.method](prices.get(route), request && request.methodDetails && request.methodDetails.reference)) ? 'The price changed. Ask again for a fresh 402.'
      : !(Date.parse(c.expires) > now()) ? 'That challenge has expired. Ask again for a fresh 402.' : null;
    const read = (paid) => { if (late) throw new PaymentError(late, { paid }); return paid; };
    if (c.method === TEMPO) {
      if (p.type !== 'hash' && p.type !== 'transaction') throw new PaymentError('Only a "hash" (push mode) or "transaction" (pull mode) credential is accepted for tempo.');
      let source = null;
      if (cred.source !== undefined) {
        const s = /^did:pkh:eip155:(\d+):(0x[0-9a-fA-F]{40})$/.exec(String(cred.source));
        if (!s || Number(s[1]) !== tempoCfg.chainId) throw new PaymentError(`source must be did:pkh:eip155:${tempoCfg.chainId}:<your address>.`, { moved: p.type === 'hash' });
        source = getAddress(s[2]);
      }
      const paid = { method: TEMPO, source, amount: request.amount, challengeId: c.id, end: Date.parse(c.expires) };
      if (p.type === 'transaction') return read({ ...paid, ...readTempoTransaction(p.signature, request, c.id, source) });
      if (!/^0x[0-9a-fA-F]{64}$/.test(String(p.hash || ''))) throw new PaymentError('The hash must be a 32-byte transaction hash.');
      return read({ ...paid, hash: p.hash.toLowerCase() });
    }
    if (c.method === XRPL) {
      if (p.type !== 'transaction') throw new PaymentError('Only a "transaction" credential (pull mode) is accepted for xrpl: send the signed Payment blob, we submit it.');
      if (!/^[0-9A-Fa-f]+$/.test(String(p.blob || '')) || p.blob.length > 8192) throw new PaymentError('blob must be the signed Payment, hex.');
      let source = null;
      if (cred.source !== undefined) {
        const s = /^did:pkh:xrpl:([a-z]+):(r[1-9A-HJ-NP-Za-km-z]{24,34})$/.exec(String(cred.source));
        if (!s || s[1] !== xrplCfg.network) throw new PaymentError(`source must be did:pkh:xrpl:${xrplCfg.network}:<your r-address>.`);
        source = s[2];
      }
      // The x402 XRPL facilitator checks the signature, destination, amount (RLUSD, no partial payment), InvoiceID,
      // sequence and expiry, and simulates it.
      const requirements = {
        scheme: 'exact', network: xrplCfg.x402, amount: request.amount, asset: RLUSD_HEX, payTo: xrplCfg.recipient, maxTimeoutSeconds: EXPIRES_SECONDS,
        extra: { issuer: xrplCfg.issuer, invoiceId: xrplBinding(request.methodDetails.reference), areFeesSponsored: false },
      };
      const paymentPayload = { x402Version: 2, accepted: requirements, payload: { signedTxBlob: p.blob.toUpperCase() } };
      return read({ method: XRPL, paymentPayload, requirements, facilitator: xrplCfg.facilitator, from: source, nonce: `xrpl ${request.methodDetails.reference}`, amount: request.amount, usd: Number(request.amount), network: xrplCfg.label });
    }
    if (p.type !== 'authorization') throw new PaymentError('Only an "authorization" (EIP-3009) credential is accepted.');
    let from, to;
    try { from = getAddress(p.from); to = getAddress(p.to); } catch { throw new PaymentError('from and to must be addresses.'); }
    if (to !== payTo) throw new PaymentError('The authorization pays someone else.');
    if (String(p.value) !== request.amount) throw new PaymentError('The authorization is for another amount.');
    if (p.nonce !== keccak256(stringToHex(JSON.stringify([c.id, c.realm])))) throw new PaymentError('The authorization nonce must be keccak256(JSON.stringify([id, realm])).');
    if (!/^0x[0-9a-fA-F]+$/.test(String(p.signature || ''))) throw new PaymentError('The authorization has no signature.');
    if (!/^\d+$/.test(String(p.validAfter)) || !/^\d+$/.test(String(p.validBefore))) throw new PaymentError('validAfter and validBefore must be integers.');
    const paymentPayload = {
      x402Version: 2,
      accepted: requirementsFor(request),
      payload: { authorization: { from, to, value: String(p.value), validAfter: String(p.validAfter), validBefore: String(p.validBefore), nonce: p.nonce }, signature: p.signature },
    };
    return read({ method: METHOD, paymentPayload, requirements: paymentPayload.accepted, facilitator, from, nonce: p.nonce, amount: request.amount, usd: Number(request.amount) / 1e6, network: 'Base' });
  }

  // Pull mode: a signed Tempo transaction whose one call is transferWithMemo(our recipient, the amount, the MPP memo
  // for this challenge) on the asked currency, on our chain, signed by its sender, with its own fee (we sponsor
  // none). Checked before we broadcast it, so we never send anything else. Throws PaymentError.
  function readTempoTransaction(raw, request, challengeId, source) {
    if (!/^0x7[68][0-9a-fA-F]+$/.test(String(raw || ''))) throw new PaymentError('A "transaction" credential must be a signed Tempo transaction (0x76…).');
    const { Transaction, Abis } = tempoTx();
    let tx;
    try { tx = Transaction.deserialize(raw); } catch { throw new PaymentError("That Tempo transaction can't be read."); }
    if (!tx.signature || !tx.from) throw new PaymentError('The Tempo transaction must be signed by its sender.');
    if (tx.feePayerSignature === null || tx.feePayer) throw new PaymentError("Fees aren't sponsored here: sign the transaction with your own fee token.");
    if (Number(tx.chainId) !== tempoCfg.chainId) throw new PaymentError(`The Tempo transaction is for chain ${tx.chainId}, not ${tempoCfg.chainId}.`);
    const from = getAddress(tx.from);
    if (source && source !== from) throw new PaymentError("The credential's source isn't the transaction's sender.");
    const calls = Array.isArray(tx.calls) ? tx.calls : [];
    let args = null;
    if (calls.length === 1 && calls[0].to && getAddress(calls[0].to) === tempoCfg.currency && !BigInt(calls[0].value || 0)) {
      try {
        const d = decodeFunctionData({ abi: Abis.tip20, data: calls[0].data });
        if (d.functionName === 'transferWithMemo') args = d.args;
      } catch { args = null; }
    }
    if (!args || getAddress(args[0]) !== tempoCfg.recipient || String(args[1]) !== request.amount || !memoBinds(args[2], realm, challengeId)) {
      throw new PaymentError(`The Tempo transaction must hold one call: transferWithMemo of ${request.amount} units of ${tempoCfg.currency} to ${tempoCfg.recipient} with the MPP memo for this challenge.`);
    }
    return { raw, source: from };
  }

  // Pull mode: broadcasts the checked transaction and waits for its receipt. Sent before, it may be on its way (the node has it
  // already) or on chain: then its receipt is waited for, or enough. Throws PaymentError when Tempo refuses it.
  async function broadcastTempo(paid) {
    let said = null;
    try { await tempoCfg.sendRaw(paid.raw); } catch (err) { said = err; }
    const no = said instanceof RpcRefused;
    if (no && !HAS_IT.test(said.message) && !(await tempoCfg.getReceipt(paid.hash))) {
      const why = `Tempo refused the transaction: ${said.message}`;
      if (!sent.has(paid.hash) && !NONCE_USED.test(said.message)) throw new PaymentError(why);
      throw new TempoOpen(`${why}. But a node may have taken it before, so it can be on Tempo all the same. Look it up there before you pay again: if it went through, send the same credential again. To buy, start with a request without a payment.`, 'payment_unknown', 'settlement_unclear', false);
    }
    sent.add(paid.hash);
    if (sent.size > tempoCfg.keepSent) sent.delete(sent.values().next().value);
    if (said && !no) throw said;
    const until = Date.now() + tempoCfg.waitMs;
    while (!(await tempoCfg.getReceipt(paid.hash))) {
      if (Date.now() >= until) return; // checkTempo answers "not on Tempo (yet), send the same credential again"
      await new Promise((r) => setTimeout(r, 500));
    }
  }

  // The Tempo transaction must hold a TransferWithMemo of the asked currency and amount, to our
  // recipient, from the payer, with the MPP memo for this realm and challenge. Throws PaymentError.
  async function checkTempo(paid) {
    const receipt = await tempoCfg.getReceipt(paid.hash);
    if (!receipt) throw new TempoOpen(`That transaction isn't on ${tempoCfg.name} (yet). Send the same credential again in a moment.`, 'payment_open', 'not_on_chain_yet');
    if (receipt.status !== '0x1' && receipt.status !== 'success') throw new PaymentError('That transaction failed on Tempo.');
    const payer = paid.source || getAddress(receipt.from);
    const hit = (receipt.logs || []).find((l) => {
      const t = l.topics || [];
      if (String(t[0]).toLowerCase() !== TRANSFER_WITH_MEMO || t.length !== 4) return false;
      if (String(l.address).toLowerCase() !== tempoCfg.currency.toLowerCase()) return false;
      try {
        return topicAddress(t[1]) === payer && topicAddress(t[2]) === tempoCfg.recipient
          && BigInt(l.data).toString() === paid.amount && memoBinds(t[3], realm, paid.challengeId);
      } catch { return false; }
    });
    if (!hit) throw new PaymentError(`No transfer in that transaction pays ${paid.amount} units of ${tempoCfg.currency} from ${payer} to ${tempoCfg.recipient} with the MPP memo for this challenge.`, { moved: true });
    return payer;
  }

  const LATER = new TempoOpen('The Tempo payment could not be checked right now. Send the same credential again in a moment.', 'payment_unknown', 'not_checked');
  const NOT_FOR_THIS = (message) => new TempoOpen(`${message} A payment on Tempo is made before the request, so this one may have gone through: look it up before you pay again. To buy, start with a request without a payment.`, 'payment_unknown', 'not_accepted', false);
  const REFUSED = {
    used: new TempoOpen('That transaction has already paid for an answer. Nothing was charged for this request. To buy again, start with a request without a payment.', 'payment_already_used', undefined, false),
    in_use: new TempoOpen('That transaction is paying for another request right now. If that one gives no answer, send the same credential again.', 'payment_in_use'),
  };
  // One transfer pays one challenge, and its memo names that one (checkTempo): with the hash, which is public, but another
  // challenge, nobody keeps it busy.
  const nameOf = (paid) => `tempo ${tempoCfg.chainId} ${paid.hash} ${fingerprint(paid.challengeId, 7)}`;
  // Pull mode: the node hashes the canonical envelope, so that one is broadcast and claimed.
  async function canonicalTempo(paid) {
    if (!paid.raw) return paid;
    const { Transaction } = tempoTx();
    let raw;
    try { raw = await Transaction.serialize(Transaction.deserialize(paid.raw)); } catch { throw new PaymentError("That Tempo transaction can't be read."); }
    return { ...paid, raw, hash: keccak256(raw).toLowerCase() };
  }
  // A payment for a challenge that isn't good any more, or not for this route. It gives no answer, but its money may have moved.
  async function tooLate(paid, message) {
    const is = await lock.standing(nameOf(await canonicalTempo(paid)));
    if (is) return REFUSED[is];
    if (now() < paid.end) return NOT_FOR_THIS(message);
    return now() >= paid.end + lock.keepMs
      ? new TempoOpen("That challenge ran out longer ago than this service remembers used payments (retention.used_payment_seconds), so it can't tell any more whether this transaction paid for an answer. Look it up on Tempo before you pay again. To buy, start with a request without a payment.", 'payment_unknown', 'retention_expired', false)
      : new TempoOpen('That challenge is no longer valid, so this transaction gets no answer. Look it up on Tempo before you pay again: if it went through and you got no answer for it, write to frits@fizzl.eu with it. To buy, start with a request without a payment.', 'payment_unknown', 'challenge_expired', false);
  }
  // Serves a request paid on Tempo: the transaction is claimed first, and let go when the answer fails. That it paid is written
  // down before the answer goes out; when that can't be done, the answer doesn't.
  async function serveTempo(req, res, next, route, paid) {
    paid = await canonicalTempo(paid);
    const hold = await lock.take(nameOf(paid), { strict: true, end: paid.end });
    if (hold.refused) return stop(res, REFUSED[hold.refused] || LATER);
    const free = () => hold.done(false);
    Promise.resolve().then(() => (paid.raw ? broadcastTempo(paid) : null)).then(() => checkTempo(paid)).then((payer) => {
      req.mppPaid = { payer, amount: paid.amount };
      const send = res.send, end = res.end;
      const restore = () => { res.send = send; res.end = end; };
      res.end = function (...args) {
        restore();
        if (res.headersSent) return end.apply(this, args);
        free();
        log.warn(`MPP: ${route} answered without res.send; refused`);
        return stop(res, new TempoOpen('This answer could not be served over MPP. Your payment stays valid: send the same credential again.', 'payment_open', 'not_served'));
      };
      res.send = function (body) {
        restore();
        if (res.statusCode < 200 || res.statusCode >= 300) { free(); return send.call(this, body); }
        hold.done(true).then((kept) => {
          if (!kept) return stop(res, LATER);
          res.set('Payment-Receipt', b64u(JSON.stringify({ method: TEMPO, reference: paid.hash, status: 'success', timestamp: new Date(now()).toISOString() })));
          res.locals.mppPayment = { usd: Number(paid.amount) / 1e6, network: tempoCfg.name, payer, tx: paid.hash, protocol: 'mpp' };
          return send.call(res, body);
        }).catch(next);
        return res;
      };
      next();
    }, (err) => {
      free();
      if (err instanceof PaymentError) return turnedDown(req, res, route, err);
      if (err instanceof TempoOpen) return stop(res, err);
      log.warn(`MPP tempo check failed on ${route}: ${err.message}`);
      stop(res, LATER);
    });
  }

  // The 409: a TempoOpen, or what refusalOf gave.
  function stop(res, { says: { error, ...says }, headers, again }) {
    res.locals.notSent = says.reason || says.code; // for the usage log
    res.set({ 'Cache-Control': 'no-store', ...(again ? { 'Retry-After': '10' } : headers?.['retry-after'] && { 'Retry-After': headers['retry-after'] }) });
    const retention = lock && { used_payment_seconds: Math.floor(lock.keepMs / 1000), payment_id_seconds: 0, answer_seconds: 0 };
    res.status(409).type('application/problem+json').send(JSON.stringify({ type: 'about:blank', title: 'Conflict', status: 409, detail: error, retention, ...says }));
  }
  // For an evm payment that wasn't taken: a new challenge, unless paying that could be paying twice.
  async function notTaken(req, res, route, paid, message, how) {
    const no = await refusalOf(paid.paymentPayload, how);
    return no ? stop(res, no) : refuse(req, res, route, message);
  }
  const turnedDown = (req, res, route, err) => (err.moved ? stop(res, NOT_FOR_THIS(err.message)) : refuse(req, res, route, err.message));

  function refuse(req, res, route, reason) {
    res.locals.mppRefused = String(reason).slice(0, 160); // for the usage log: why the credential was refused
    res.status(402);
    const challenges = headersFor(route);
    if (challenges.length) res.set('WWW-Authenticate', challenges);
    res.set('Cache-Control', 'no-store');
    res.type('application/problem+json').send(JSON.stringify({ type: 'https://paymentauth.org/problems/verification-failed', title: 'Payment failed', status: 402, detail: reason }));
  }

  // Before the x402 paywall: pays the request over MPP (req.mppPaid) or adds the MPP challenge to the 402.
  function middleware(req, res, next) {
    const route = routeOf(req);
    if (!route) return next();
    const auth = req.headers.authorization;
    if (!auth || !/(?:^|,)\s*Payment\s/i.test(auth)) {
      // No MPP credential: let x402 answer, and put the MPP challenge on its 402.
      const writeHead = res.writeHead;
      res.writeHead = function (...args) {
        // Not when an x402 payment was sent and didn't settle: that 402 has nothing to sign.
        if (res.statusCode === 402 && !res.getHeader('WWW-Authenticate') && !res.getHeader('PAYMENT-RESPONSE')) {
          const challenges = headersFor(route);
          if (challenges.length) res.setHeader('WWW-Authenticate', challenges);
        }
        return writeHead.apply(this, args);
      };
      return next();
    }
    let paid;
    const no = (err) => (err instanceof PaymentError ? turnedDown(req, res, route, err) : next(err));
    try { paid = readCredential(auth, route); } catch (err) {
      if (!err.paid) return no(err);
      return (err.paid.method === TEMPO ? tooLate(err.paid, err.message).then((open) => stop(res, open)) : notTaken(req, res, route, err.paid, err.message)).catch(no);
    }
    if (paid.method === TEMPO) return serveTempo(req, res, next, route, paid).catch(no);
    if (inFlight.has(paid.nonce)) return notTaken(req, res, route, paid, 'This authorization is already being used.', { why: 'payment_in_use' }).catch(next);
    inFlight.add(paid.nonce);
    const done = () => inFlight.delete(paid.nonce);
    // A facilitator may refuse a payment with an HTTP error too (@x402/core's VerifyError): its reason counts just the same. One
    // that is in trouble (429, 5xx) or doesn't answer goes to the log, below.
    const verdict = () => paid.facilitator.verify(paid.paymentPayload, paid.requirements).catch((err) => {
      if (!err?.invalidReason || err.statusCode === 429 || err.statusCode >= 500) throw err;
      return { isValid: false, invalidReason: err.invalidReason, invalidMessage: err.invalidMessage };
    });
    refusalOf(paid.paymentPayload, { before: true }).then((no) => no || verdict()).then((v) => {
      if (v?.says) { done(); return stop(res, v); }
      if (!v || !v.isValid) { done(); return notTaken(req, res, route, paid, `Payment not accepted: ${(v && (v.invalidMessage || v.invalidReason)) || 'invalid'}.`, { why: v?.invalidReason }); }
      // xrpl: the payer is the Payment's account; a credential that names another source is someone else's Payment.
      if (paid.method === XRPL && paid.from && v.payer && v.payer !== paid.from) { done(); return notTaken(req, res, route, paid, 'The Payment is signed by another account than the credential\'s source.'); }
      req.mppPaid = { payer: paid.from || v.payer, amount: paid.amount };
      // Settle only after a 2xx answer, before it is sent. res.json and res.render end in
      // res.send; anything that bypasses it (res.end, streams) is refused, never served unpaid.
      const send = res.send, end = res.end;
      const restore = () => { res.send = send; res.end = end; };
      // What the facilitator said of it, or threw.
      const failed = (said) => notTaken(req, res, route, paid, `Settlement failed: ${said?.errorMessage || said?.errorReason || 'the facilitator did not confirm it. Look it up on chain before you pay again'}.`, { why: said?.errorReason, sent: true });
      res.end = function (...args) {
        if (res.headersSent) { restore(); done(); return end.apply(this, args); }
        log.warn(`MPP: ${route} answered without res.send; refused`);
        res.send = res.end = () => res; // nothing else goes out while this payment is looked up
        refusalOf(paid.paymentPayload, {}).then((no) => {
          restore(); done();
          return no ? stop(res, no) : refuse(req, res, route, 'This answer could not be paid over MPP. Nothing was charged for it.');
        }).catch((err) => { restore(); done(); next(err); });
        return res;
      };
      res.send = function (body) {
        restore();
        if (res.statusCode < 200 || res.statusCode >= 300) { done(); return send.call(this, body); }
        Promise.resolve(noteSent(paid.paymentPayload, paid.requirements)).then(async (hold) => {
          if (hold?.refused) return hold;
          let s;
          try {
            s = await paid.facilitator.settle(paid.paymentPayload, paid.requirements);
          } catch (err) { await hold?.done(false, err?.errorReason); throw err; }
          if (s?.success) hold?.done(true); else await hold?.done(false, s?.errorReason);
          return s;
        }).then((s) => {
          done();
          if (s?.refused) return notTaken(req, res, route, paid, 'This payment was not sent: another request has it.', { why: s.refused === 'in_use' ? 'payment_in_use' : 'payment_already_used' });
          if (!s?.success) return failed(s);
          const timestamp = new Date(now()).toISOString();
          res.set('Payment-Receipt', b64u(JSON.stringify({ method: paid.method, reference: s.transaction, status: 'success', timestamp })));
          res.locals.mppPayment = { usd: paid.usd, network: paid.network, payer: s.payer || paid.from, tx: s.transaction || null, protocol: 'mpp' };
          send.call(res, body);
        }, (err) => { done(); log.warn(`MPP settle failed on ${route}: ${err.message}`); return failed(err); }).catch(next);
        return res;
      };
      next();
    }, (err) => { done(); log.warn(`MPP verify failed on ${route}: ${err.message}`); return notTaken(req, res, route, paid, 'The payment could not be checked right now. Try again.', { why: err.invalidReason }); }).catch(next);
  }

  return { middleware, challengeFor, header, readCredential, methods, tempo: tempoCfg && { chainId: tempoCfg.chainId, network: tempoCfg.name, currency: tempoCfg.currency, recipient: tempoCfg.recipient }, xrpl: xrplCfg && { network: xrplCfg.network, currency: JSON.stringify({ currency: RLUSD_HEX, issuer: xrplCfg.issuer }), recipient: xrplCfg.recipient } };
}

// MPP discovery (paymentauth.org draft-payment-discovery, read by MPPScan): adds the evm offer to
// every operation whose x-payment-info has a fixed USD price, next to the x402 fields, and the
// service metadata at the root. Changes and returns spec.
// include(path, method) limits it to the operations MPP really sells. protocols is written as
// objects ([{x402:{}}, {mpp:{…}}]) as @agentcash/discovery (MPPScan, x402scan) reads it: next to a
// price object, plain strings make it drop the payment info.
// tempo: { currency } adds the tempo offer too; evm: false leaves the evm offer out; session: { currency } adds a tempo session offer;
// xrpl: { currency } (the RLUSD currency JSON) adds the xrpl offer, priced in RLUSD as a decimal.
function addMppOffers(spec, { categories = [], docs = {}, contact = null, include = () => true, evm = true, tempo = null, session = null, xrpl = null } = {}) {
  spec['x-service-info'] = { categories, docs };
  if (contact && spec.info && !spec.info.contact) spec.info.contact = contact;
  for (const [path, methods] of Object.entries(spec.paths || {})) {
    for (const [method, op] of Object.entries(methods)) {
      if (!include(path, method.toUpperCase())) continue;
      const info = op && op['x-payment-info'];
      if (!info || !info.price || info.price.mode !== 'fixed' || info.price.amount === undefined) continue;
      const offered = [...(evm ? [[METHOD, BASE_USDC]] : []), ...(tempo ? [[TEMPO, tempo.currency]] : [])];
      info.offers = offered.map(([method, currency]) => ({ amount: atomicUsdc(info.price.amount), currency, description: op.summary || op.description || '', intent: INTENT, method }));
      info.protocols = [{ x402: {} }, ...offered.map(([method, currency]) => ({ mpp: { method, intent: INTENT, currency } }))];
      // session: { currency } (src/mpp-session.js) adds the pay-as-you-go tempo session offer.
      if (session) {
        info.offers.push({ amount: atomicUsdc(info.price.amount), currency: session.currency, description: op.summary || op.description || '', intent: 'session', method: TEMPO, unitType: 'request' });
        info.protocols.push({ mpp: { method: TEMPO, intent: 'session', currency: session.currency } });
      }
      if (xrpl) {
        info.offers.push({ amount: decimalUsd(atomicUsdc(info.price.amount)), currency: xrpl.currency, description: op.summary || op.description || '', intent: INTENT, method: XRPL });
        info.protocols.push({ mpp: { method: XRPL, intent: INTENT, currency: xrpl.currency } });
      }
    }
  }
  return spec;
}

// Skips the x402 paywall for a request already paid over MPP.
const unlessMppPaid = (paywall) => (req, res, next) => (req.mppPaid ? next() : paywall(req, res, next));

module.exports = { createMppPay, unlessMppPaid, addMppOffers, atomicUsdc, decimalUsd, canonical, memoBinds, RpcRefused, BASE_USDC, TEMPO_CHAINS, RLUSD_HEX, XRPL_NETWORKS };
