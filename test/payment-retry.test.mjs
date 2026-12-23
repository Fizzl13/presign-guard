// src/payment-retry.js: x402's payment-identifier, end to end through @x402/express with a signed Base payment.
import test from "node:test";
import assert from "node:assert/strict";
import express from "express";
import { paymentMiddleware, x402ResourceServer } from "@x402/express";
import { ExactEvmScheme } from "@x402/evm/exact/server";
import { ExactEvmScheme as ExactEvmClient } from "@x402/evm/exact/client";
import { x402Client } from "@x402/core/client";
import { FacilitatorResponseError } from "@x402/core/server";
import { appendPaymentIdentifierToExtensions } from "@x402/extensions/payment-identifier";
import { privateKeyToAccount, generatePrivateKey } from "viem/accounts";
import { createPaymentRetry, paymentIdentifierExtension } from "../src/payment-retry.js";
import { createVault, memoryVault } from "../src/fizzl-vault.js";

const BASE = "eip155:8453";
const PAY_TO = "0x6B0F4651eD42893ab58139938175E4a69f175F25";

async function boot({ settleOk = () => true, before = null } = {}) {
  let settled = 0, served = 0;
  const facilitator = {
    getSupported: async () => ({ kinds: [{ x402Version: 2, scheme: "exact", network: BASE }], extensions: [], signers: {} }),
    verify: async (payload) => ({ isValid: true, payer: payload.payload.authorization.from }),
    settle: async (payload) => (settleOk() ? (settled++, { success: true, transaction: `0x${String(settled).padStart(64, "0")}`, network: BASE, payer: payload.payload.authorization.from }) : { success: false, errorReason: "insufficient_funds", transaction: "", network: BASE }),
  };
  const server = new x402ResourceServer(facilitator).register(BASE, new ExactEvmScheme());
  const retry = createPaymentRetry();
  const app = express();
  if (before) app.use(before);
  app.use(retry.middleware);
  app.use(paymentMiddleware({ "GET /signal/:pair": { accepts: [{ scheme: "exact", price: "$0.01", network: BASE, payTo: PAY_TO }], description: "test", mimeType: "application/json", extensions: { ...paymentIdentifierExtension } } }, server));
  app.get("/signal/:pair", (req, res) => { served++; res.json({ pair: req.params.pair, n: served }); });
  const http = await new Promise((resolve) => { const s = app.listen(0, "127.0.0.1", () => resolve(s)); });
  return { base: `http://127.0.0.1:${http.address().port}`, close: () => http.close(), counts: () => ({ settled, served }), retry };
}

// A signed payment for the 402 at url, with the given payment id (or none).
async function pay(url, account, id) {
  const challenge = JSON.parse(Buffer.from((await fetch(url)).headers.get("payment-required"), "base64").toString());
  const client = new x402Client().register(BASE, new ExactEvmClient(account));
  const payload = await client.createPaymentPayload(challenge);
  if (id) appendPaymentIdentifierToExtensions(payload.extensions, id);
  return Buffer.from(JSON.stringify(payload)).toString("base64");
}
const get = (url, header) => fetch(url, { headers: { "payment-signature": header } });

test("the 402 declares payment-identifier (optional)", async () => {
  const s = await boot();
  try {
    const challenge = JSON.parse(Buffer.from((await fetch(`${s.base}/signal/BTC-USDT`)).headers.get("payment-required"), "base64").toString());
    assert.deepEqual(challenge.extensions["payment-identifier"].info, { required: false });
  } finally { s.close(); }
});

test("a retry with the same id gets the stored answer and is not settled again; a new id is a new purchase", async () => {
  const s = await boot();
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const buyer = privateKeyToAccount(generatePrivateKey());
    const first = await get(url, await pay(url, buyer, "pay_0123456789abcdef"));
    assert.equal(first.status, 200);
    const receipt = first.headers.get("payment-response");
    assert.ok(receipt);
    assert.deepEqual(await first.json(), { pair: "BTC-USDT", n: 1 });
    // The answer got lost; the buyer signs again (a new authorization) with the same id.
    const again = await get(url, await pay(url, buyer, "pay_0123456789abcdef"));
    assert.equal(again.status, 200);
    assert.deepEqual(await again.json(), { pair: "BTC-USDT", n: 1 }, "the stored answer");
    assert.equal(again.headers.get("payment-response"), receipt, "with the first settlement's receipt");
    assert.deepEqual(s.counts(), { settled: 1, served: 1 }, "not settled, not served again");
    const other = await get(url, await pay(url, buyer, "pay_fedcba9876543210"));
    assert.deepEqual(await other.json(), { pair: "BTC-USDT", n: 2 });
    const noId = await get(url, await pay(url, buyer));
    assert.deepEqual(await noId.json(), { pair: "BTC-USDT", n: 3 }, "no id: an ordinary purchase");
    assert.deepEqual(s.counts(), { settled: 3, served: 3 });
  } finally { s.close(); }
});

test("the same id from another payer, or for another input, is not answered from the store", async () => {
  const s = await boot();
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const id = "pay_0123456789abcdef";
    await (await get(url, await pay(url, privateKeyToAccount(generatePrivateKey()), id))).json();
    const stranger = await get(url, await pay(url, privateKeyToAccount(generatePrivateKey()), id));
    assert.deepEqual(await stranger.json(), { pair: "BTC-USDT", n: 2 });
    const eth = `${s.base}/signal/ETH-USDT`;
    const otherPair = await get(eth, await pay(eth, privateKeyToAccount(generatePrivateKey()), id));
    assert.deepEqual(await otherPair.json(), { pair: "ETH-USDT", n: 3 });
    assert.equal(s.counts().settled, 3);
  } finally { s.close(); }
});

test("an answer whose settlement failed is not kept: the retry is a new attempt", async () => {
  let ok = false;
  const s = await boot({ settleOk: () => ok });
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const buyer = privateKeyToAccount(generatePrivateKey());
    const failed = await get(url, await pay(url, buyer, "pay_0123456789abcdef"));
    assert.equal(failed.status, 402);
    assert.equal(s.retry.size(), 0);
    ok = true;
    const retried = await get(url, await pay(url, buyer, "pay_0123456789abcdef"));
    assert.equal(retried.status, 200);
    assert.equal(s.counts().settled, 1);
  } finally { s.close(); }
});

test("a stored answer earns no Fizzl Pass credit, whatever its header says", async () => {
  const buyer = privateKeyToAccount(generatePrivateKey());
  const wallet = buyer.address.toLowerCase();
  const store = memoryVault();
  const vault = createVault({ store, fetchImpl: async () => ({ ok: true, json: async () => ({ pass: { tier: "gold", until: Date.now() + 86_400_000 } }) }) });
  const s = await boot({ before: vault.creditBack() });
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const header = await pay(url, buyer, "pay_0123456789abcdef");
    const settle = () => new Promise((r) => setTimeout(r, 30));
    assert.equal((await get(url, header)).status, 200);
    await settle();
    const once = await store.balance([wallet]);
    assert.ok(once > 0, "the payment itself earns credit");
    const other = JSON.parse(Buffer.from(header, "base64").toString());
    other.accepted.amount = "1000000000";
    for (const h of [header, Buffer.from(JSON.stringify(other)).toString("base64")]) {
      assert.equal((await get(url, h)).status, 200);
      await settle();
      assert.equal(await store.balance([wallet]), once);
    }
    assert.equal(s.counts().settled, 1);
  } finally { s.close(); }
});

test("an expired answer leaves memory by itself, also when nobody comes by with an id", async (t) => {
  t.mock.timers.enable({ apis: ["setInterval"] });
  let clock = 0;
  const retry = createPaymentRetry({ ttlMs: 1000, now: () => clock });
  const app = express();
  app.use(retry.middleware);
  app.get("/x", (_req, res) => { res.set("payment-response", "x"); res.json({ ok: 1 }); });
  const http = await new Promise((resolve) => { const s = app.listen(0, "127.0.0.1", () => resolve(s)); });
  try {
    const payment = { x402Version: 2, payload: {}, extensions: { "payment-identifier": { info: { required: false, id: "pay_0123456789abcdef" } } } };
    await (await fetch(`http://127.0.0.1:${http.address().port}/x`, { headers: { "payment-signature": Buffer.from(JSON.stringify(payment)).toString("base64") } })).json();
    clock = 999;
    t.mock.timers.tick(10 * 60_000);
    assert.equal(retry.size(), 1, "still within its time");
    clock = 1000;
    t.mock.timers.tick(10 * 60_000);
    assert.equal(retry.size(), 0);
  } finally { http.close(); }
});

test("the same id and payer with another request: 409, nothing served or settled; the first answer stays", async () => {
  const s = await boot();
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const buyer = privateKeyToAccount(generatePrivateKey());
    const id = "pay_0123456789abcdef";
    const header = await pay(url, buyer, id);
    assert.equal((await get(url, header)).status, 200);
    for (const other of [`${s.base}/signal/ETH-USDT`, `${url}?tf=4h`]) {
      const refused = await get(other, await pay(other, buyer, id));
      assert.equal(refused.status, 409, other);
      assert.equal(refused.headers.get("cache-control"), "no-store");
      assert.equal(refused.headers.get("payment-response"), null);
      const body = await refused.json();
      assert.equal(body.code, "request_mismatch");
      assert.match(body.error, /Nothing was charged.*new payment id/);
    }
    assert.deepEqual(s.counts(), { settled: 1, served: 1 });
    assert.deepEqual(await (await get(url, header)).json(), { pair: "BTC-USDT", n: 1 });
    const eth = `${s.base}/signal/ETH-USDT`;
    assert.deepEqual(await (await get(eth, await pay(eth, buyer, "pay_fedcba9876543210"))).json(), { pair: "ETH-USDT", n: 2 }, "a new id buys it");
  } finally { s.close(); }
});

test("a settlement that failed, or whose outcome nobody knows, keeps the id for its own request", async () => {
  // The last one: a facilitator whose answer can't be read. The paywall then says 502, without PAYMENT-RESPONSE.
  for (const [status, fails] of [[402, () => false], [402, () => { throw new Error("facilitator timed out"); }], [502, () => { throw new FacilitatorResponseError("not JSON"); }]]) {
    let ok = fails;
    const s = await boot({ settleOk: () => ok() });
    try {
      const btc = `${s.base}/signal/BTC-USDT`, eth = `${s.base}/signal/ETH-USDT`;
      const buyer = privateKeyToAccount(generatePrivateKey());
      const id = "pay_0123456789abcdef";
      assert.equal((await get(btc, await pay(btc, buyer, id))).status, status);
      ok = () => true;
      assert.equal((await get(eth, await pay(eth, buyer, id))).status, 409, "the money may have moved");
      assert.equal(s.counts().settled, 0);
      assert.equal((await get(btc, await pay(btc, buyer, id))).status, 200, "the same request may try again");
      assert.equal(s.counts().settled, 1);
    } finally { s.close(); }
  }
});

// The middleware alone, with a stub behind it that "settles".
async function stub(options = {}, hold = null) {
  const seen = [];
  const retry = createPaymentRetry(options);
  const app = express();
  app.use(express.json(), retry.middleware);
  app.post("/buy", async (req, res) => { seen.push(req.body.q); if (hold) await hold; if (req.body.fail) return res.status(502).json({ error: "no" }); res.set("payment-response", "x"); res.json({ q: req.body.q }); });
  const http = await new Promise((resolve) => { const h = app.listen(0, "127.0.0.1", () => resolve(h)); });
  const header = (payload, id) => Buffer.from(JSON.stringify({ x402Version: 2, payload, extensions: { "payment-identifier": { info: { required: false, id } } } })).toString("base64");
  const buy = (body, { payload = { authorization: { from: "0xA" } }, id = "pay_0123456789abcdef", signal } = {}) => fetch(`http://127.0.0.1:${http.address().port}/buy`, { method: "POST", signal, headers: { "content-type": "application/json", "payment-signature": header(payload, id) }, body: JSON.stringify(body) });
  return { seen, buy, close: () => http.close() };
}
const tick = () => new Promise((r) => setTimeout(r, 5));

test("another body is another request, also while the first still runs or its buyer hung up; a failed one frees the id", async () => {
  let go;
  const s = await stub({}, new Promise((r) => { go = r; }));
  try {
    const gone = new AbortController();
    const first = s.buy({ q: "a" }, { signal: gone.signal }).catch(() => null);
    while (!s.seen.length) await tick();
    assert.equal((await s.buy({ q: "b" })).status, 409);
    gone.abort();
    await first;
    assert.equal((await s.buy({ q: "b" })).status, 409, "the work goes on without its buyer");
    go();
    await tick();
    assert.equal((await s.buy({ q: "b" })).status, 409);
    assert.deepEqual(await (await s.buy({ q: "a" })).json(), { q: "a" }, "and the buyer that hung up gets its answer");
    assert.deepEqual(s.seen, ["a"]);
    const id = "pay_fedcba9876543210";
    assert.equal((await s.buy({ q: "c", fail: true }, { id })).status, 502);
    assert.equal((await s.buy({ q: "d" }, { id })).status, 200);
  } finally { s.close(); }
});

test("a Concordium transfer already on chain is a purchase of its own under a used id, for one request", async () => {
  const s = await stub();
  try {
    const sent = (hash) => ({ payload: { submittedTransaction: { hash, ticket: "t" } } });
    assert.equal((await s.buy({ q: "a" }, sent("aa"))).status, 200);
    assert.deepEqual(await (await s.buy({ q: "b" }, sent("bb"))).json(), { q: "b" }, "its money has moved: not refused");
    assert.deepEqual(await (await s.buy({ q: "a" }, sent("aa"))).json(), { q: "a" }, "the first purchase keeps its answer");
    assert.equal((await s.buy({ q: "c" }, sent("bb"))).status, 409, "one transfer doesn't buy two things");
    assert.deepEqual(s.seen, ["a", "b"]);
  } finally { s.close(); }
});

test("an id is free again after the answers' day, and memory keeps a limited number of them", async () => {
  let clock = 0;
  const s = await stub({ ttlMs: 1000, maxUsed: 2, now: () => clock });
  try {
    for (const from of ["0xA", "0xB", "0xC"]) assert.equal((await s.buy({ q: "a" }, { payload: { authorization: { from } } })).status, 200);
    assert.equal((await s.buy({ q: "b" }, { payload: { authorization: { from: "0xC" } } })).status, 409);
    assert.equal((await s.buy({ q: "b" })).status, 200, "the oldest was forgotten");
    clock = 1001;
    assert.equal((await s.buy({ q: "b" }, { payload: { authorization: { from: "0xC" } } })).status, 200);
  } finally { s.close(); }
});

test("a copy of the same request that fails doesn't free the id while the other copy still runs", async () => {
  const go = [];
  const app = express();
  app.use(express.json(), createPaymentRetry().middleware);
  let settled = 0;
  app.post("/buy", async (req, res) => { const ok = await new Promise((r) => { go.push(r); }); if (!ok) return res.status(502).json({ error: "no" }); settled++; res.set("payment-response", "x"); res.json({ q: req.body.q }); });
  const http = await new Promise((resolve) => { const h = app.listen(0, "127.0.0.1", () => resolve(h)); });
  const payment = Buffer.from(JSON.stringify({ x402Version: 2, payload: { authorization: { from: "0xA" } }, extensions: { "payment-identifier": { info: { required: false, id: "pay_0123456789abcdef" } } } })).toString("base64");
  const buy = (q) => fetch(`http://127.0.0.1:${http.address().port}/buy`, { method: "POST", headers: { "content-type": "application/json", "payment-signature": payment }, body: JSON.stringify({ q }) });
  try {
    const one = buy("a"), two = buy("a");
    while (go.length < 2) await tick();
    go[0](false);
    await Promise.race([one, two]);
    assert.equal((await buy("b")).status, 409);
    go[1](true);
    await Promise.all([one, two]);
    assert.equal((await buy("b")).status, 409);
    assert.equal(settled, 1);
  } finally { http.close(); }
});

test("a buyer that hung up still earns Fizzl Pass credit for its purchase", async () => {
  const buyer = privateKeyToAccount(generatePrivateKey());
  const wallet = buyer.address.toLowerCase();
  const store = memoryVault();
  const vault = createVault({ store, fetchImpl: async () => ({ ok: true, json: async () => ({ pass: { tier: "gold", until: Date.now() + 86_400_000 } }) }) });
  let go, dropped, started = false;
  const hungUp = new Promise((r) => { dropped = r; });
  const held = new Promise((r) => { go = r; });
  const s = await boot({ before: (req, res, next) => vault.creditBack()(req, res, async () => { if (req.get("payment-signature") && !started) { started = true; res.on("close", dropped); await held; } next(); }) });
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const header = await pay(url, buyer, "pay_0123456789abcdef");
    const gone = new AbortController();
    const lost = fetch(url, { headers: { "payment-signature": header }, signal: gone.signal }).catch(() => null);
    while (!started) await tick();
    gone.abort();
    await lost;
    await hungUp; // the server knows too: "finish" won't come any more
    go();
    while (!s.counts().settled) await tick();
    await new Promise((r) => setTimeout(r, 30));
    assert.ok((await store.balance([wallet])) > 0);
    assert.deepEqual(await (await get(url, header)).json(), { pair: "BTC-USDT", n: 1 }, "and its answer is there");
    assert.equal(s.counts().settled, 1);
  } finally { s.close(); }
});
