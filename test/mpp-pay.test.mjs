// MPP payment (src/mpp-pay.cjs, same module as x402 Doctor) on a POST route like /v1/check.
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { createRequire } from "node:module";
import express from "express";
import { getAddress, keccak256, stringToHex } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { createPaymentLock } from "../src/payment-lock.js";

const require = createRequire(import.meta.url);
const { createMppPay, unlessMppPaid } = require("../src/mpp-pay.cjs");
const PAY_TO = "0x6B0F4651eD42893ab58139938175E4a69f175F25";
const agent = privateKeyToAccount(generatePrivateKey());

async function serve({ status = 200, settle = () => ({ success: true, transaction: "0xabc" }), refused = () => null } = {}) {
  const calls = { verify: 0, settle: 0, noted: [], ended: [] };
  const facilitator = {
    async verify() { calls.verify++; return { isValid: true }; },
    async settle() { calls.settle++; return settle(); },
  };
  const mpp = createMppPay({ secret: "s", realm: "presign.test", recipient: PAY_TO, routes: { "POST /v1/check": "$0.005" }, facilitator, noteSent: (payment, option) => { calls.noted.push([payment.payload.authorization.from, option.network, calls.settle]); return { refused: refused(), done: (settled) => calls.ended.push(settled) }; }, log: { warn() {} } });
  const app = express();
  app.use(express.json());
  app.use(mpp.middleware);
  app.use(unlessMppPaid((req, res, next) => (req.path === "/v1/check" ? res.status(402).json({}) : next())));
  app.post("/v1/check", (req, res) => res.status(status).json({ verdict: "green", got: req.body }));
  const server = await new Promise((r) => { const s = http.createServer(app).listen(0, () => r(s)); });
  return { base: `http://127.0.0.1:${server.address().port}`, calls, close: () => server.close() };
}

function challengeOf(res) {
  const h = res.headers.get("www-authenticate");
  const p = (n) => new RegExp(`${n}="([^"]*)"`).exec(h)[1];
  const c = { id: p("id"), realm: p("realm"), method: p("method"), intent: p("intent"), request: p("request"), expires: p("expires"), opaque: p("opaque") };
  return { c, request: JSON.parse(Buffer.from(c.request, "base64url").toString()) };
}

async function credential({ c, request }, { value = request.amount } = {}) {
  const nonce = keccak256(stringToHex(JSON.stringify([c.id, c.realm])));
  const validBefore = String(Math.floor(Date.parse(c.expires) / 1000));
  const signature = await agent.signTypedData({
    domain: { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: request.currency },
    types: { TransferWithAuthorization: [{ name: "from", type: "address" }, { name: "to", type: "address" }, { name: "value", type: "uint256" }, { name: "validAfter", type: "uint256" }, { name: "validBefore", type: "uint256" }, { name: "nonce", type: "bytes32" }] },
    primaryType: "TransferWithAuthorization",
    message: { from: agent.address, to: request.recipient, value: BigInt(value), validAfter: 0n, validBefore: BigInt(validBefore), nonce },
  });
  const wire = { challenge: c, payload: { type: "authorization", from: agent.address, to: request.recipient, value, validAfter: "0", validBefore, nonce, signature } };
  return `Payment ${Buffer.from(JSON.stringify(wire)).toString("base64url")}`;
}

const post = (base, headers = {}) => fetch(`${base}/v1/check`, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify({ to: "0x1" }) });

test("POST /v1/check: 402 with an MPP evm challenge; a signed credential is served and settled once", async (t) => {
  const s = await serve(); t.after(s.close);
  const unpaid = await post(s.base);
  assert.equal(unpaid.status, 402);
  const ch = challengeOf(unpaid);
  assert.equal(ch.c.method, "evm");
  assert.equal(ch.request.amount, "5000");
  const res = await post(s.base, { authorization: await credential(ch) });
  assert.equal(res.status, 200);
  assert.deepEqual((await res.json()).got, { to: "0x1" });
  assert.equal(s.calls.settle, 1);
  assert.deepEqual(s.calls.noted, [[agent.address, "eip155:8453", 0]], "noted before it was sent (src/payment-retry.js)");
  assert.equal(JSON.parse(Buffer.from(res.headers.get("payment-receipt"), "base64url").toString()).reference, "0xabc");
});

test("a wrong amount is refused before the facilitator; a failed answer is never settled", async (t) => {
  const s = await serve({ status: 500 }); t.after(s.close);
  const ch = challengeOf(await post(s.base));
  let res = await post(s.base, { authorization: await credential(ch, { value: "1" }) });
  assert.equal(res.status, 402);
  assert.equal(s.calls.verify, 0);
  res = await post(s.base, { authorization: await credential(ch) });
  assert.equal(res.status, 500);
  assert.equal(s.calls.settle, 0);
});

test("openapi.json gets an evm offer on the routes MPP sells, not on the credit packs", async () => {
  const { openApi } = await import("../src/discovery.js");
  const { x402Routes } = await import("../src/presign-guard.js");
  const { addMppOffers } = require("../src/mpp-pay.cjs");
  const ROUTES = x402Routes(PAY_TO, "eip155:8453", null);
  const spec = addMppOffers(openApi("https://p.test", "eip155:8453", ["eip155:8453"], { credits: true }), { include: (p, m) => `${m} ${p}` in ROUTES });
  const info = spec.paths["/v1/check"].post["x-payment-info"];
  assert.deepEqual(info.protocols.map((p) => Object.keys(p)[0]), ["x402", "mpp"]);
  assert.deepEqual(spec.paths["/v1/credits/100"].get["x-payment-info"].protocols, [{ x402: {} }]);
  assert.equal(info.offers[0].method, "evm");
  assert.equal(info.offers[0].amount, String(Math.round(Number(info.price.amount) * 1e6)));
  assert.equal(spec.paths["/v1/credits/100"].get["x-payment-info"].offers, undefined);
});

test("openapi.json gets a tempo session offer when sessions are on", async () => {
  const { openApi } = await import("../src/discovery.js");
  const { x402Routes } = await import("../src/presign-guard.js");
  const { addMppOffers } = require("../src/mpp-pay.cjs");
  const ROUTES = x402Routes(PAY_TO, "eip155:8453", null);
  const USDCE = "0x20C000000000000000000000b9537d11c60E8b50";
  const spec = addMppOffers(openApi("https://p.test", "eip155:8453", ["eip155:8453"], {}), { include: (p, m) => `${m} ${p}` in ROUTES, tempo: { currency: USDCE }, session: { currency: USDCE } });
  const info = spec.paths["/v1/check"].post["x-payment-info"];
  assert.deepEqual(info.offers.map((o) => `${o.method}/${o.intent}`), ["evm/charge", "tempo/charge", "tempo/session"]);
  assert.equal(info.offers[2].unitType, "request");
  assert.equal(info.offers[2].amount, info.offers[0].amount);
  assert.deepEqual(info.protocols.at(-1), { mpp: { method: "tempo", intent: "session", currency: USDCE } });
});

// The xrpl method (Ripple's xrpl-mpp-sdk, pull mode): RLUSD, verified and settled by an x402 XRPL facilitator.
// Tested end to end on testnet with the SDK's own client (25 Oct 2026); here with a stand-in facilitator.
const XRPL_TO = "r9xmBsRr8Ao7jRgjjxreMiAwGiCK2FGwqw";
const PAYER = "rUVHd9p3uKPqJGshyfcLtE195MhDmwSwMZ";
async function serveXrpl({ status = 200, settle = () => ({ success: true, transaction: "57CF68FC", payer: PAYER }), noteSent } = {}) {
  const calls = { verify: [], settle: [] };
  const facilitator = {
    async verify(payload, req) { calls.verify.push({ payload, req }); return { isValid: true, payer: PAYER }; },
    async settle(payload, req) { calls.settle.push({ payload, req }); return settle(); },
  };
  const mpp = createMppPay({ secret: "s", realm: "presign.test", routes: { "POST /v1/check": "$0.005" }, xrpl: { recipient: XRPL_TO, facilitator }, noteSent, log: { warn() {} } });
  const app = express();
  app.use(express.json());
  app.use(mpp.middleware);
  app.use(unlessMppPaid((req, res, next) => (req.path === "/v1/check" ? res.status(402).json({}) : next())));
  app.post("/v1/check", (req, res) => res.status(status).json({ verdict: "green", paidBy: req.mppPaid }));
  const server = await new Promise((r) => { const s = http.createServer(app).listen(0, () => r(s)); });
  return { base: `http://127.0.0.1:${server.address().port}`, calls, mpp, close: () => server.close() };
}
const xrplCredential = ({ c }, payload, extra = {}) => `Payment ${Buffer.from(JSON.stringify({ challenge: c, payload, ...extra })).toString("base64url")}`;

test("xrpl: an RLUSD challenge bound to an InvoiceID; a signed Payment is verified, served, then settled", async (t) => {
  const { createHash } = await import("node:crypto");
  const { RLUSD_HEX } = require("../src/mpp-pay.cjs");
  const s = await serveXrpl(); t.after(s.close);
  const ch = challengeOf(await post(s.base));
  assert.equal(ch.c.method, "xrpl");
  const { amount, currency, recipient, methodDetails } = ch.request;
  assert.deepEqual([amount, JSON.parse(currency), recipient, methodDetails.network], ["0.005", { currency: RLUSD_HEX, issuer: "rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De" }, XRPL_TO, "mainnet"]);
  assert.match(methodDetails.reference, /^[0-9a-f-]{36}$/);
  // The Payment must carry this InvoiceID: x402's facilitator expects sha256(extra.invoiceId).
  assert.equal(methodDetails.invoiceId, createHash("sha256").update(`presign.test mpp ${methodDetails.reference}`).digest("hex").toUpperCase());
  assert.notEqual(challengeOf(await post(s.base)).request.methodDetails.reference, methodDetails.reference); // one per challenge

  const res = await post(s.base, { authorization: xrplCredential(ch, { type: "transaction", blob: "12000022" }, { source: `did:pkh:xrpl:mainnet:${PAYER}` }) });
  assert.equal(res.status, 200);
  assert.deepEqual((await res.json()).paidBy, { payer: PAYER, amount: "0.005" });
  const { payload, req } = s.calls.verify[0];
  assert.deepEqual(req, { scheme: "exact", network: "xrpl:0", amount: "0.005", asset: RLUSD_HEX, payTo: XRPL_TO, maxTimeoutSeconds: 300, extra: { issuer: "rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De", invoiceId: `presign.test mpp ${methodDetails.reference}`, areFeesSponsored: false } });
  assert.deepEqual(payload, { x402Version: 2, accepted: req, payload: { signedTxBlob: "12000022" } });
  assert.equal(s.calls.settle.length, 1);
  assert.deepEqual(JSON.parse(Buffer.from(res.headers.get("payment-receipt"), "base64url").toString()).method, "xrpl");
});

test("xrpl: push mode, a tampered challenge, another signer and a failed answer are refused or never settled", async (t) => {
  const s = await serveXrpl({ status: 500 }); t.after(s.close);
  const ch = challengeOf(await post(s.base));
  let res = await post(s.base, { authorization: xrplCredential(ch, { type: "hash", hash: "A".repeat(64) }) });
  assert.equal(res.status, 402);
  assert.match((await res.json()).detail, /pull mode/);
  const tampered = { c: { ...ch.c, request: Buffer.from(JSON.stringify({ ...ch.request, methodDetails: { ...ch.request.methodDetails, reference: "00000000-0000-4000-8000-000000000000" } })).toString("base64url") } };
  res = await post(s.base, { authorization: xrplCredential(tampered, { type: "transaction", blob: "12" }) });
  assert.match((await res.json()).detail, /wasn't issued here/);
  res = await post(s.base, { authorization: xrplCredential(ch, { type: "transaction", blob: "12" }, { source: "did:pkh:xrpl:mainnet:rMqtK5JB73Ks4nTtc58oJpK6LqgHHPXmoY" }) });
  assert.match((await res.json()).detail, /another account/);
  assert.equal(s.calls.verify.length, 1);
  res = await post(s.base, { authorization: xrplCredential(ch, { type: "transaction", blob: "12" }) });
  assert.equal(res.status, 500);
  assert.equal(s.calls.settle.length, 0);
});

test("xrpl: a payment that already gave its answer isn't sent, and an ending nobody knows isn't called a failure", async (t) => {
  const ended = [], noted = [];
  let refused = "used", reason = null;
  const s = await serveXrpl({
    noteSent: (payment, option) => { noted.push([payment.payload.signedTxBlob, option.network]); return { refused, done: (settled) => ended.push(settled) }; },
    settle: () => (reason ? { success: false, transaction: "57CF68FC", errorReason: reason } : { success: true, transaction: "57CF68FC", payer: PAYER }),
  });
  t.after(s.close);
  const send = async () => { const res = await post(s.base, { authorization: xrplCredential(challengeOf(await post(s.base)), { type: "transaction", blob: "12" }) }); return [res.status, (await res.json()).detail]; };
  const [status, detail] = await send();
  assert.equal(status, 402);
  assert.match(detail, /already went through for another request/);
  refused = "in_use";
  assert.match((await send())[1], /already being used/);
  assert.deepEqual([s.calls.settle.length, ended, noted], [0, [], [["12", "xrpl:0"], ["12", "xrpl:0"]]]);
  refused = null;
  assert.equal((await send())[0], 200);
  for (const [why, says] of [["transaction_failed: tecPATH_DRY", /Settlement failed/], ["transaction_failed: Connection closed", /did not confirm this payment/], ["transaction_failed: tesSUCCESS", /did not confirm this payment/], ["duplicate_settlement", /Settlement failed/]]) {
    reason = why;
    assert.match((await send())[1], says, why);
  }
  assert.deepEqual(ended, [true, false, false, false, false]);
});

test("openapi.json gets an xrpl offer priced in RLUSD when the xrpl method is on", async () => {
  const { openApi } = await import("../src/discovery.js");
  const { x402Routes } = await import("../src/presign-guard.js");
  const { addMppOffers } = require("../src/mpp-pay.cjs");
  const ROUTES = x402Routes(PAY_TO, "eip155:8453", null);
  const s = await serveXrpl(); s.close();
  const spec = addMppOffers(openApi("https://p.test", "eip155:8453", ["eip155:8453"], {}), { include: (p, m) => `${m} ${p}` in ROUTES, xrpl: s.mpp.xrpl });
  const info = spec.paths["/v1/check"].post["x-payment-info"];
  const offer = info.offers.find((o) => o.method === "xrpl");
  assert.equal(offer.amount, info.price.amount.replace(/^\$/, "").replace(/0+$/, ""));
  assert.deepEqual(info.protocols.at(-1), { mpp: { method: "xrpl", intent: "charge", currency: s.mpp.xrpl.currency } });
});

test("a settlement that fails, stays pending or can't be reached: a 402 without the verdict", async (t) => {
  for (const [settle, says] of [
    [() => ({ success: false, errorReason: "insufficient_funds" }), /Settlement failed: insufficient_funds/],
    [() => ({ success: false, errorReason: "transaction_pending" }), /did not confirm this payment/],
    [() => { throw new Error("no answer"); }, /did not confirm this payment/],
  ]) {
    const s = await serve({ settle }); t.after(s.close);
    const res = await post(s.base, { authorization: await credential(challengeOf(await post(s.base))) });
    const body = await res.text();
    assert.equal(res.status, 402);
    assert.equal(s.calls.settle, 1);
    assert.match(JSON.parse(body).detail, says);
    assert.doesNotMatch(body, /verdict|green/);
    assert.equal(res.headers.get("payment-receipt"), null);
  }
});

test("noteSent says that a payment already gave its answer: it is not sent; a settlement nobody confirms is not called free", async (t) => {
  let refused = "used", settle = () => ({ success: true, transaction: "0xabc" });
  const s = await serve({ refused: () => refused, settle: () => settle() }); t.after(s.close);
  const send = async () => { const res = await post(s.base, { authorization: await credential(challengeOf(await post(s.base))) }); return { status: res.status, ...(await res.json()) }; };
  const no = await send();
  assert.equal(no.status, 402);
  assert.match(no.detail, /already went through for another request/);
  refused = "in_use";
  assert.match((await send()).detail, /already being used/);
  assert.equal(s.calls.settle, 0);
  refused = null;
  assert.equal((await send()).status, 200);
  assert.deepEqual(s.calls.ended, [true], "it hears that the payment settled");
  settle = () => { throw new Error("timed out"); };
  const lost = await send();
  assert.equal(lost.status, 402);
  assert.match(lost.detail, /did not confirm this payment/);
  assert.doesNotMatch(lost.detail, /Nothing was charged/);
  settle = () => ({ success: false, errorReason: "settlement_pending", transaction: "0x1" });
  assert.match((await send()).detail, /did not confirm this payment/, "sent, and not yet in a block");
  assert.deepEqual(s.calls.ended, [true, false, false], "or that it did not");
});

// Tempo (push mode): the agent pays on Tempo itself and sends the hash; a stand-in RPC holds the receipts. What src/payment-lock.js
// itself does is tested in payment-lock.test.mjs; here: that this service's MPP code asks it.
const TEMPO_PAY_TO = "0x1111111111111111111111111111111111111111";
const TEMPO_USDC = getAddress("0x20c000000000000000000000b9537d11c60e8b50");
const HASH = `0x${"ab".repeat(32)}`;
const pad = (addr) => `0x${addr.slice(2).toLowerCase().padStart(64, "0")}`;
// The mppx memo: keccak("mpp")[0:4], 01, keccak(realm)[0:10], client [10], keccak(id)[0:7].
const memoFor = (id) => `0x${keccak256(stringToHex("mpp")).slice(2, 10)}01${keccak256(stringToHex("presign.test")).slice(2, 22)}${"0".repeat(20)}${keccak256(stringToHex(id)).slice(2, 16)}`;
const paidBy = (c) => ({ status: "0x1", from: agent.address, logs: [{ address: TEMPO_USDC.toLowerCase(), topics: [keccak256(stringToHex("TransferWithMemo(address,address,uint256,bytes32)")), pad(agent.address), pad(TEMPO_PAY_TO), memoFor(c.id)], data: `0x${(5000n).toString(16).padStart(64, "0")}` }] });

async function serveTempo({ lock = createPaymentLock(), receipts = new Map(), status = () => 200, work = async () => {} } = {}) {
  const calls = { handler: 0 };
  const mpp = createMppPay({ secret: "s", realm: "presign.test", routes: { "POST /v1/check": "$0.005" }, tempo: { recipient: TEMPO_PAY_TO, getReceipt: async (hash) => receipts.get(hash) || null }, lock, log: { warn() {} } });
  const app = express();
  app.use(express.json());
  app.use(mpp.middleware);
  app.use(unlessMppPaid((req, res, next) => (req.path === "/v1/check" ? res.status(402).json({}) : next())));
  app.post("/v1/check", async (req, res) => { calls.handler++; await work(); res.status(status()).json({ verdict: "green" }); });
  const server = await new Promise((r) => { const s = http.createServer(app).listen(0, () => r(s)); });
  return { base: `http://127.0.0.1:${server.address().port}`, calls, mpp, receipts, close: () => server.close() };
}
const tempoSend = async (s, c) => {
  const res = await post(s.base, { authorization: `Payment ${Buffer.from(JSON.stringify({ challenge: c, payload: { hash: HASH, type: "hash" }, source: `did:pkh:eip155:4217:${agent.address}` })).toString("base64url")}` });
  return { status: res.status, detail: (await res.json()).detail };
};
// Redis as src/answer-store.js offers it, for more than one process. away: it doesn't answer.
const sharedStore = () => {
  const kept = new Map(), s = { ready: true, away: false };
  const ask = (f) => async (...args) => { if (s.away) throw new Error("down"); return f(...args); };
  const get = (k) => (kept.get(k)?.until > Date.now() ? kept.get(k) : null);
  return Object.assign(s, { kept, get: ask(get), put: ask((k, v) => { kept.set(k, v); }), claim: ask((k, v) => { const was = get(k); if (!was) kept.set(k, v); return was; }), replace: ask((k, is, v) => { const was = get(k); if (!was || !is(was)) return false; if (v) kept.set(k, v); else kept.delete(k); return true; }), del: ask((k) => { kept.delete(k); }) });
};
const twoProcesses = async (t, options = {}) => {
  const store = sharedStore(), receipts = new Map();
  const [a, b] = await Promise.all([1, 2].map(() => serveTempo({ receipts, lock: createPaymentLock({ store, log: { warn() {} } }), ...options })));
  t.after(() => { a.close(); b.close(); });
  const { c } = challengeOf(await post(a.base));
  receipts.set(HASH, paidBy(c));
  return { store, a, b, c };
};

test("one Tempo transaction pays one answer, over all processes on one store and after a restart", async (t) => {
  let go;
  const wait = new Promise((resolve) => { go = resolve; });
  const { store, a, b, c } = await twoProcesses(t, { work: () => wait });
  const first = tempoSend(a, c);
  while (!a.calls.handler) await new Promise((r) => setTimeout(r, 5));
  assert.match((await tempoSend(b, c)).detail, /paying for another request right now/);
  go();
  assert.equal((await first).status, 200);
  const restarted = await serveTempo({ receipts: a.receipts, lock: createPaymentLock({ store, log: { warn() {} } }) });
  t.after(restarted.close);
  for (const s of [a, b, restarted]) assert.match((await tempoSend(s, c)).detail, /already paid/);
  assert.equal(a.calls.handler + b.calls.handler + restarted.calls.handler, 1);
  // Used for as long as its challenge can be sent.
  const used = [...store.kept.values()].filter((e) => String(e.body).startsWith("used "));
  assert.equal(used.length, 1);
  assert.ok(used[0].until > Date.parse(c.expires));
});

test("a Tempo hash is public: with another challenge it gets no answer, and does not keep the buyer waiting", async (t) => {
  const receipts = new Map(), s = await serveTempo({ receipts });
  t.after(s.close);
  const { c: mine } = challengeOf(await post(s.base)), { c: other } = challengeOf(await post(s.base));
  receipts.set(HASH, paidBy(mine));
  // Someone else's request is still being looked up while the buyer's comes in.
  const { get } = receipts;
  let go, asked = 0;
  const wait = new Promise((resolve) => { go = resolve; });
  receipts.get = function (hash) { return asked++ ? get.call(this, hash) : wait.then(() => get.call(this, hash)); };
  const theirs = tempoSend(s, other);
  while (!asked) await new Promise((r) => setTimeout(r, 5));
  assert.equal((await tempoSend(s, mine)).status, 200);
  go();
  assert.match((await theirs).detail, /with the MPP memo for this challenge/);
  assert.equal(s.calls.handler, 1);
});

test("the store is away: tempo is not offered, and a payment that was made waits for it", async (t) => {
  const { store, a, b, c } = await twoProcesses(t);
  Object.assign(store, { away: true, ready: false });
  assert.match((await tempoSend(a, c)).detail, /could not be checked right now/);
  assert.equal(a.calls.handler, 0);
  assert.doesNotMatch((await post(a.base)).headers.get("www-authenticate") || "", /method="tempo"/);
  // Nothing else to offer here: then no header at all, not an empty one.
  const no = await fetch(`${a.base}/v1/check`, { method: "POST", headers: { authorization: `Payment ${Buffer.from(JSON.stringify({ challenge: c, payload: {} })).toString("base64url")}` } });
  assert.deepEqual([no.status, no.headers.get("www-authenticate")], [402, null]);
  Object.assign(store, { away: false, ready: true });
  assert.equal((await tempoSend(a, c)).status, 200);
  assert.match((await tempoSend(b, c)).detail, /already paid/);
});

test("an answer only goes out once it is written down that its Tempo payment is used", async (t) => {
  const { store, a, b, c } = await twoProcesses(t);
  const { replace } = store;
  store.replace = async () => { store.replace = replace; throw new Error("down"); };
  assert.match((await tempoSend(a, c)).detail, /could not be checked right now/);
  await new Promise((r) => setTimeout(r, 20));
  assert.equal((await tempoSend(b, c)).status, 200, "let go: the same credential pays, at any process");
  assert.match((await tempoSend(a, c)).detail, /already paid/);
});

test("a failed answer frees a Tempo hash; no two 402s have the same challenge; tempo without a lock is a mistake in the set-up", async (t) => {
  let status = 500;
  const s = await serveTempo({ status: () => status }); t.after(s.close);
  const { c } = challengeOf(await post(s.base));
  s.receipts.set(HASH, paidBy(c));
  assert.equal((await tempoSend(s, c)).status, 500);
  status = 200;
  assert.equal((await tempoSend(s, c)).status, 200);
  const options = { secret: "s", realm: "presign.test", recipient: PAY_TO, routes: { "POST /v1/check": "$0.005" }, facilitator: {}, tempo: { recipient: TEMPO_PAY_TO }, now: () => 1_000_000 };
  const mpp = createMppPay({ ...options, lock: createPaymentLock() });
  for (const method of ["evm", "tempo"]) assert.equal(new Set(Array.from({ length: 50 }, () => mpp.challengeFor("POST /v1/check", method).id)).size, 50, method);
  assert.throws(() => createMppPay(options), /needs a payment lock/);
});
