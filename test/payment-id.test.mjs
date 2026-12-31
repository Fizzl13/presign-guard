// src/payment-retry.js: x402's payment-identifier, end to end through @x402/express with a signed Base payment.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { AsyncResource } from "node:async_hooks";
import express from "express";
import { paymentMiddleware, x402ResourceServer } from "@x402/express";
import { createPaymentWrapper } from "@x402/mcp";
import { ExactEvmScheme } from "@x402/evm/exact/server";
import { ExactEvmScheme as ExactEvmClient } from "@x402/evm/exact/client";
import { x402Client } from "@x402/core/client";
import { FacilitatorResponseError } from "@x402/core/server";
import { VerifyError } from "@x402/core/types";
import { appendPaymentIdentifierToExtensions } from "@x402/extensions/payment-identifier";
import { privateKeyToAccount, generatePrivateKey } from "viem/accounts";
import { createPaymentRetry, createUsedIds, paymentIdentifierExtension } from "../src/payment-retry.js";
import { createRail } from "../src/payment-rail.js";
import { createPaymentLock, keyOf } from "../src/payment-lock.js";
import { createVerdictEvidence, VERDICTS } from "../src/verdict-evidence.js";

const BASE = "eip155:8453";
const PAY_TO = "0x6B0F4651eD42893ab58139938175E4a69f175F25";

// rail: what the chain says of an earlier payment (src/payment-rail.js), "open" unless told otherwise.
const chain = (says = { state: "open", until: Math.floor(Date.now() / 1000) + 300 }) => {
  const rail = { says, asked: [], describe: createRail().describe, outcome: async (terms) => { rail.asked.push(terms); return rail.says; } };
  return rail;
};
// What src/payment-rail.js says with an answer, and how that reads in X-Payment-Id-Check.
const USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", FIRST = `0x${"0a".repeat(32)}`;
// The nonce that a payment header (pay) carries, and how the payment that it is reads in a header.
const nonceIn = (header) => JSON.parse(Buffer.from(header, "base64")).payload.authorization.nonce;
const endIn = (header) => Number(JSON.parse(Buffer.from(header, "base64")).payload.authorization.validBefore);
const named = (header) => `network=${BASE}, asset="${USDC}", nonce="${nonceIn(header)}", valid-before=${endIn(header)}`;
const byDate = (branch) => ["unused", "expired"].includes(branch);
const checked = (branch, verdict, observed, block_time = 1_800_000_000) => ({ branch, verdict, network: BASE, asset: USDC, nonce: FIRST, block_tag: "latest", block: 45_000_000, block_time, ...(byDate(branch) ? { valid_before: block_time - observed } : { event_block: 44_999_000, event_block_time: block_time - observed }), margin_rule: "more_than", margin_seconds: 60, observed_seconds: observed });
const field = (branch, verdict, observed, time = 1_800_000_000) => `branch=${branch}, verdict=${verdict}, network=${BASE}, asset="${USDC}", nonce="${FIRST}", block-tag=latest, block=45000000, block-time=${time}, ${byDate(branch) ? `valid-before=${time - observed}` : `event-block=44999000, event-block-time=${time - observed}`}, margin-rule=more_than, margin-seconds=60, observed-seconds=${observed}`;
const outside = new AsyncResource("another request"); // code run in it belongs to no request here
// Redis as src/answer-store.js offers it, shared by "processes".
const shared = (now = Date.now) => {
  const kept = new Map();
  const live = (k) => (kept.get(k)?.until > now() ? kept.get(k) : null);
  return {
    kept,
    get: async (k) => live(k),
    put: async (k, v) => { kept.set(k, v); },
    claim: async (k, v) => { const there = live(k); if (there) return there; kept.set(k, v); return null; },
    replace: async (k, is, v) => { const there = live(k); if (!there || !is(there)) return false; if (v) kept.set(k, v); else kept.delete(k); return true; },
    del: async (k) => { kept.delete(k); },
  };
};
const clocks = new Map(); // address of a service with a clock of its own -> that clock
async function boot({ settleOk = () => true, onVerify = async () => null, onSettle = async () => {}, rail = chain(), store = null, service = "", hook = true, onLanded = null, onUnpaid = null, reason = "insufficient_funds", onServe = async () => {}, shareAgainMs, lookMs, settleMs, awayMs, log = { warn() {}, error() {} }, ...more } = {}) {
  let settled = 0, served = 0;
  const facilitator = {
    getSupported: async () => ({ kinds: [{ x402Version: 2, scheme: "exact", network: BASE }], extensions: [], signers: {} }),
    verify: async (payload) => (await onVerify(payload)) ?? { isValid: true, payer: payload.payload.authorization.from },
    settle: async (payload) => (await onSettle(payload), settleOk(payload) ? (settled++, { success: true, transaction: `0x${String(settled).padStart(64, "0")}`, network: BASE, payer: payload.payload.authorization.from }) : { success: false, errorReason: typeof reason === "function" ? reason() : reason, transaction: "", network: BASE }),
  };
  const server = new x402ResourceServer(facilitator).register(BASE, new ExactEvmScheme());
  const retry = createPaymentRetry({ rail, store, service, onLanded, onUnpaid, shareAgainMs, lookMs, settleMs, awayMs, log, ...more });
  if (hook) retry.attach(server);
  const app = express();
  app.use(retry.middleware);
  app.use(paymentMiddleware({ "GET /signal/:pair": { accepts: [{ scheme: "exact", price: "$0.01", network: BASE, payTo: PAY_TO }], description: "test", mimeType: "application/json", extensions: { ...paymentIdentifierExtension } } }, server));
  app.get("/free", (req, res) => res.json({ free: true }));
  app.get("/signal/:pair", async (req, res) => { if (await onServe() === "fail" || req.params.pair === "FAIL") return res.status(502).json({ error: "no" }); served++; if (req.params.pair === "WORK") res.locals.afterPaid = { order: served }; res.json({ pair: req.params.pair, n: served }); });
  const http = await new Promise((resolve) => { const s = app.listen(0, "127.0.0.1", () => resolve(s)); });
  const base = `http://127.0.0.1:${http.address().port}`;
  if (more.now) clocks.set(base, more.now);
  return { base, close: () => http.close(), counts: () => ({ settled, served }), retry, rail, server };
}

// A signed payment for the 402 at url, with the given payment id (or none), good for five minutes by the service's clock, or until
// validBefore (seconds): nobody checks the signature here.
async function pay(url, account, id, validBefore) {
  const challenge = JSON.parse(Buffer.from((await fetch(url)).headers.get("payment-required"), "base64").toString());
  const client = new x402Client().register(BASE, new ExactEvmClient(account));
  const payload = await client.createPaymentPayload(challenge);
  const clock = clocks.get(new URL(url).origin);
  if (validBefore ?? clock) payload.payload.authorization.validBefore = String(validBefore ?? Math.floor(clock() / 1000) + 300);
  if (id) appendPaymentIdentifierToExtensions(payload.extensions, id);
  return Buffer.from(JSON.stringify(payload)).toString("base64");
}
const ask = (url, header) => fetch(url, { headers: { "payment-signature": header } });
// What each reading of the chain has next to it, checked here for every test, and left out of what the tests compare: the nonce of
// the payment in this very request, and for the request that got the id what became of the payment that was read, in words.
const noteFor = (verdict, branch, nonce, end) => ({
  free: `The payment with nonce ${nonce}${{
    expired: ` and valid-before ${end} ran out unused, so it can't go through any more. This says nothing about any other payment, also not about one with the same nonce.`,
    cancelled: " was cancelled before it was used, so it can't go through any more. This says nothing about any other payment.",
    other_transfer: " can't go through any more: its nonce went to another transfer. This says nothing about any other payment.",
  }[branch]}`,
  expired_unknown: `This service never found out whether ${nonce ? `the payment with nonce ${nonce}` : "the earlier payment with this id"} went through, and it still can if it hasn't run out. Look it up before you sign another one.`,
})[verdict];
const get = async (url, header) => {
  const res = await ask(url, header), field = res.headers.get("x-payment-id-check");
  if (field === null) return res;
  const nonce = nonceIn(header).toLowerCase(), verdict = /(?:^|, )verdict=(\w+)/.exec(field)[1];
  const [, read, note, sent] = /^(.*?)(?:, note="([^"\\]*)")?, nonce-sent="(0x[0-9a-f]{64})"$/.exec(field) ?? assert.fail(`no nonce-sent at the end: ${field}`);
  assert.equal(sent, nonce, "the nonce of this request");
  assert.equal(note, noteFor(verdict, /^branch=(\w+)/.exec(field)?.[1], /, nonce="([^"]*)"/.exec(field)?.[1], /, valid-before=(\d+)/.exec(field)?.[1]), field);
  const headers = new Headers(res.headers);
  headers.set("x-payment-id-check", read);
  let body = await res.text();
  const says = res.status === 409 && JSON.parse(body);
  if (says?.check) {
    assert.equal(says.check.nonce_sent, nonce);
    delete says.check.nonce_sent;
    body = JSON.stringify(says);
  }
  return new Response(body, { status: res.status, headers });
};
const whyOf = (res) => JSON.parse(Buffer.from(res.headers.get("payment-response"), "base64").toString()).errorReason;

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

test("an answer whose settlement failed is not given away: the retry waits until the first payment can't land any more", async () => {
  let ok = false;
  const s = await boot({ settleOk: () => ok });
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const buyer = privateKeyToAccount(generatePrivateKey());
    const id = "pay_0123456789abcdef";
    const failed = await get(url, await pay(url, buyer, id));
    assert.equal(failed.status, 402);
    assert.equal(s.retry.size(), 0);
    ok = true;
    const early = await get(url, await pay(url, buyer, id));
    assert.equal(early.status, 409);
    const wait = Number(early.headers.get("retry-after"));
    assert.equal(wait, 30, "it can land any moment, and then the answer is there");
    const body = await early.json();
    assert.equal(body.code, "payment_open");
    assert.match(body.error, /Nothing was charged/);
    assert.deepEqual(s.counts(), { settled: 0, served: 1 }, "neither served nor charged");
    s.rail.says = { state: "never" };
    s.retry.forgetLooks();
    assert.equal((await get(url, await pay(url, buyer, id))).status, 200);
    assert.deepEqual(s.counts(), { settled: 1, served: 2 });
  } finally { s.close(); }
});

test("a retry with another X-Sealed-Delivery key (or none) is not handed the stored answer sealed to the first key", async () => {
  const s = await boot();
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const buyer = privateKeyToAccount(generatePrivateKey());
    const header = await pay(url, buyer, "pay_sealedkey000001");
    const first = await fetch(url, { headers: { "payment-signature": header, "x-sealed-delivery": "key-one" } });
    assert.equal(first.status, 200);
    assert.deepEqual(await first.json(), { pair: "BTC-USDT", n: 1 });
    const again = await fetch(url, { headers: { "payment-signature": header, "x-sealed-delivery": "key-one" } });
    assert.deepEqual(await again.json(), { pair: "BTC-USDT", n: 1 }, "same key: the stored answer");
    // Another key, or no key: not the stored answer, and not a second purchase either.
    for (const headers of [{ "x-sealed-delivery": "key-two" }, {}]) {
      const other = await fetch(url, { headers: { "payment-signature": header, ...headers } });
      assert.equal(other.status, 409);
      assert.equal((await other.json()).code, "request_mismatch");
    }
    assert.deepEqual(s.counts(), { settled: 1, served: 1 });
  } finally { s.close(); }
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

// The ways a settlement ends without an answer to the buyer. The last one: a facilitator whose answer can't be read. The
// paywall then says 502, without PAYMENT-RESPONSE.
// When nobody knows how it ended that goes out as a 409, except the 502 of a service that doesn't hear of its settlements.
const expected = (status, hook, fails) => { try { fails(); return 402; } catch { return status === 502 && !hook ? 502 : 409; } };
const FAILURES = [[402, () => false], [402, () => { throw new Error("facilitator timed out"); }], [502, () => { throw new FacilitatorResponseError("not JSON"); }]];

test("a settlement that failed, or whose outcome nobody knows, keeps the id for its own request until the chain says the money can't move", async () => {
  for (const hook of [true, false]) for (const [status, fails] of FAILURES) {
    let ok = fails;
    const s = await boot({ settleOk: () => ok(), hook });
    try {
      const btc = `${s.base}/signal/BTC-USDT`, eth = `${s.base}/signal/ETH-USDT`;
      const buyer = privateKeyToAccount(generatePrivateKey());
      const id = "pay_0123456789abcdef";
      const first = await pay(btc, buyer, id);
      assert.equal((await get(btc, first)).status, expected(status, hook, fails));
      ok = () => true;
      const other = await get(eth, await pay(eth, buyer, id));
      assert.equal(other.status, 409, "the money may have moved");
      assert.equal((await other.json()).code, "request_mismatch");
      const again = await get(btc, await pay(btc, buyer, id));
      assert.equal(again.status, 409, "another payment for the same request could pay twice");
      assert.equal((await again.json()).code, hook ? "payment_open" : "payment_unknown", "without the hook nothing says what to look for");
      assert.equal(s.counts().settled, 0);
      if (hook) {
        assert.equal((await (await get(btc, first)).json()).code, "payment_open", "nor is that payment sent again while it can land");
        s.rail.says = { state: "unknown" };
        s.retry.forgetLooks();
        const no = await get(btc, first);
        assert.deepEqual([no.status, no.headers.get("retry-after"), (await no.json()).code], [409, "30", "payment_unknown"], "no node answers now");
        s.rail.says = { state: "never" };
        s.retry.forgetLooks();
      }
      assert.equal(s.counts().settled, 0);
      assert.equal((await get(btc, hook ? await pay(btc, buyer, id) : first)).status, 200, "where the chain can't be asked the same payment may try again: a chain takes it once");
      assert.equal(s.counts().settled, 1);
    } finally { s.close(); }
  }
});

test("the payment landed though nobody said so: the retry gets the answer that was made for it, and nothing is charged", async () => {
  for (const [, fails] of FAILURES) {
    let ok = fails;
    const s = await boot({ settleOk: () => ok(), reason: "unexpected_settle_error" });
    try {
      const url = `${s.base}/signal/BTC-USDT`, eth = `${s.base}/signal/ETH-USDT`;
      const buyer = privateKeyToAccount(generatePrivateKey());
      const id = "pay_0123456789abcdef", tx = `0x${"ab".repeat(32)}`;
      const header = await pay(url, buyer, id);
      const signed = JSON.parse(Buffer.from(header, "base64").toString()).payload.authorization;
      await get(url, header);
      ok = () => true;
      s.rail.says = { state: "landed", tx };
      assert.equal((await get(eth, await pay(eth, buyer, id))).status, 409, "another request gets nothing for it");
      const again = await get(url, await pay(url, buyer, id));
      assert.equal(again.status, 200);
      assert.deepEqual(await again.json(), { pair: "BTC-USDT", n: 1 });
      const receipt = JSON.parse(Buffer.from(again.headers.get("payment-response"), "base64").toString());
      assert.deepEqual(receipt, { success: true, transaction: tx, network: BASE, payer: buyer.address.toLowerCase() });
      assert.deepEqual(s.counts(), { settled: 0, served: 1 });
      // Asked for: the payer, the seller's own address and price, and this authorization.
      assert.deepEqual([s.rail.asked[0].from, s.rail.asked[0].to, s.rail.asked[0].value, s.rail.asked[0].nonce], [buyer.address.toLowerCase(), PAY_TO.toLowerCase(), "10000", signed.nonce]);
      const looks = s.rail.asked.length;
      assert.deepEqual(await (await get(url, header)).json(), { pair: "BTC-USDT", n: 1 }, "from now on an ordinary kept answer");
      assert.equal(s.rail.asked.length, looks);
      assert.equal((await get(eth, await pay(eth, buyer, id))).status, 409);
    } finally { s.close(); }
  }
});

test("the server stops right after a payment was sent: the next one knows it, and gives the answer once the chain says it landed", async () => {
  const store = shared();
  const url = (s) => `${s.base}/signal/BTC-USDT`;
  const buyer = privateKeyToAccount(generatePrivateKey());
  const id = "pay_0123456789abcdef", tx = `0x${"cd".repeat(32)}`;
  let sent;
  const inSettle = new Promise((r) => { sent = r; });
  const one = await boot({ store, onSettle: () => { sent(new Set(store.kept.keys())); return new Promise(() => {}); } }); // never answers
  const gone = new AbortController();
  const lost = fetch(url(one), { headers: { "payment-signature": await pay(url(one), buyer, id) }, signal: gone.signal }).catch(() => null);
  const written = await inSettle;
  assert.deepEqual([...written].map((k) => k.split(" ")[0]).sort(), ["id-use", "payment-lock", "sent-payment", "unpaid"], "all written before the payment went out");
  gone.abort();
  await lost;
  one.close();
  const two = await boot({ store });
  try {
    const early = await get(url(two), await pay(url(two), buyer, id));
    assert.equal(early.status, 409);
    assert.equal((await early.json()).code, "payment_open");
    two.rail.says = { state: "landed", tx };
    two.retry.forgetLooks();
    const again = await get(url(two), await pay(url(two), buyer, id));
    assert.equal(again.status, 200);
    assert.deepEqual(await again.json(), { pair: "BTC-USDT", n: 1 });
    assert.deepEqual(two.counts(), { settled: 0, served: 0 });
  } finally { two.close(); }
});

test("two processes on one store: only one of them sends a payment for an id", async () => {
  const store = shared();
  let go, sending = 0;
  const both = new Promise((r) => { go = r; });
  const buyer = privateKeyToAccount(generatePrivateKey());
  const id = "pay_0123456789abcdef";
  // Each looks in the store before the other has written anything.
  const slow = { ...store, claim: async (k, v) => { if (++sending >= 2) go(); await both; return store.claim(k, v); } };
  const s = await Promise.all([boot({ store: slow }), boot({ store: slow })]);
  try {
    const got = await Promise.all(s.map(async (x) => get(`${x.base}/signal/BTC-USDT`, await pay(`${x.base}/signal/BTC-USDT`, buyer, id))));
    assert.deepEqual(got.map((r) => r.status).sort(), [200, 409]);
    const no = got.find((r) => r.status === 409);
    assert.equal(JSON.parse(Buffer.from(no.headers.get("payment-response"), "base64").toString()).errorReason, "payment_id_in_use");
    assert.equal(s[0].counts().settled + s[1].counts().settled, 1);
    // The loser's own retry gets the winner's answer.
    const loser = s[got.indexOf(no)];
    const again = await get(`${loser.base}/signal/BTC-USDT`, await pay(`${loser.base}/signal/BTC-USDT`, buyer, id));
    assert.equal(again.status, 200);
    assert.deepEqual(await again.json(), await got.find((r) => r.status === 200).json());
    assert.equal(s[0].counts().settled + s[1].counts().settled, 1);
  } finally { s.forEach((x) => x.close()); }
});

test("one payment sent for two requests pays one of them: the other gets no answer from the chain's word", async () => {
  const id = "pay_0123456789abcdef", tx = `0x${"ef".repeat(32)}`;
  const withId = (header, other) => {
    const p = JSON.parse(Buffer.from(header, "base64").toString());
    if (other === "other spelling") for (const f of ["from", "nonce"]) p.payload.authorization[f] = `0x${p.payload.authorization[f].slice(2).toUpperCase()}`;
    if (other) p.extensions["payment-identifier"].info.id = "pay_fedcba9876543210"; else delete p.extensions["payment-identifier"].info.id;
    return Buffer.from(JSON.stringify(p)).toString("base64");
  };
  // Settled for: the same payment without an id, with another id, and at another service on the same store.
  for (const where of ["plain", "other id", "other spelling", "other service"]) for (const paidFirst of [true, false]) {
    const store = shared();
    let ok = true;
    const s = await boot({ store, service: "one", settleOk: () => ok });
    const t = where === "other service" ? await boot({ store, service: "two" }) : s;
    try {
      const buyer = privateKeyToAccount(generatePrivateKey());
      const url = `${s.base}/signal/BTC-USDT`;
      const header = await pay(url, buyer, id);
      const settle = async () => { ok = true; assert.equal((await get(`${t.base}/signal/BTC-USDT`, withId(header, where.startsWith("other s") || where === "other id" ? where : null))).status, 200); };
      if (paidFirst) await settle();
      ok = false; // the chain refuses the second use
      const { served } = s.counts();
      const second = await get(url, header);
      if (paidFirst) assert.deepEqual([second.status, (await second.json()).code, s.counts().served], [409, "payment_already_used", served], where);
      else assert.equal(second.status, 402);
      if (!paidFirst) await settle();
      ok = true;
      s.rail.says = { state: "landed", tx };
      const again = await get(url, await pay(url, buyer, id));
      if (paidFirst) { // it was never sent for this id, so a new payment buys with it
        assert.equal(again.status, 200, where);
        continue;
      }
      assert.equal(again.status, 409, where);
      const no = await again.json();
      assert.deepEqual([no.code, no.transaction], ["payment_landed", tx]);
      assert.match(no.error, /may also have been sent for something else/);
    } finally { s.close(); if (t !== s) t.close(); }
  }
});

test("a payment that was used is refused before any work is done for it: a 409 that says so, so nobody signs a new one by mistake", async () => {
  const store = shared();
  let checked = 0;
  const boots = async () => {
    const s = await boot({ store });
    s.server.onAfterVerify(async () => { checked++; });
    return s;
  };
  for (const id of [null, "pay_0123456789abcdef"]) {
    const [s, t] = [await boots(), await boots()];
    try {
      const url = `${s.base}/signal/BTC-USDT`;
      const header = await pay(url, privateKeyToAccount(generatePrivateKey()), id);
      assert.equal((await get(url, header)).status, 200);
      const other = (() => { const p = JSON.parse(Buffer.from(header, "base64").toString()); p.extensions["payment-identifier"].info.id = "pay_fedcba9876543210"; return Buffer.from(JSON.stringify(p)).toString("base64"); })();
      const restarted = await boots();
      checked = 0;
      try {
        for (const x of [s, t, restarted]) for (const h of id ? [other] : [header, other]) {
          const no = await get(`${x.base}/signal/BTC-USDT`, h);
          const body = await no.json();
          assert.deepEqual([no.status, body.code, no.headers.get("payment-required")], [409, "payment_already_used", null]);
          assert.match(body.error, /was already used.*nothing was charged for this one.*same id/s);
        }
        assert.deepEqual([checked, s.counts(), t.counts(), restarted.counts()], [0, { settled: 1, served: 1 }, { settled: 0, served: 0 }, { settled: 0, served: 0 }]);
        if (id) assert.equal((await get(`${restarted.base}/signal/BTC-USDT`, header)).status, 200, "its own id gets the answer");
      } finally { restarted.close(); }
    } finally { s.close(); t.close(); }
  }
});

test("a payment that another request is using: a 409 with the reason, and free again when that one fails", async () => {
  for (const id of [null, "pay_0123456789abcdef"]) {
    const store = shared();
    let go, ok = false;
    const held = new Promise((r) => { go = r; });
    let busy;
    const settling = new Promise((r) => { busy = r; });
    const s = await boot({ store, settleOk: () => ok, onSettle: async () => { busy(); await held; } }), t = await boot({ store });
    try {
      const url = `${s.base}/signal/BTC-USDT`;
      const header = await pay(url, privateKeyToAccount(generatePrivateKey()), id);
      const first = get(url, header);
      await settling;
      // Another id than the first one's, so that the payment is all they share.
      const p = JSON.parse(Buffer.from(header, "base64").toString());
      if (id) p.extensions["payment-identifier"].info.id = "pay_fedcba9876543210";
      const again = Buffer.from(JSON.stringify(p)).toString("base64");
      const no = await get(`${t.base}/signal/BTC-USDT`, again);
      const body = await no.json();
      assert.deepEqual([no.status, body.code, no.headers.get("payment-required"), no.headers.get("retry-after"), no.headers.get("payment-response")], [409, "payment_in_use", null, "10", null]);
      assert.match(body.error, /nothing was charged for it/);
      assert.deepEqual([t.counts().served, t.rail.asked.length], [0, 0], "and no work is done for it");
      go();
      const failed = await first;
      assert.deepEqual([failed.status, whyOf(failed)], [402, "insufficient_funds"], "any other reason stays a 402");
      assert.equal((await get(`${t.base}/signal/BTC-USDT`, again)).status, 200);
      ok = true;
    } finally { go(); s.close(); t.close(); }
  }
});

// The payment in a header, sent with another id (null: none), or with other terms.
const alter = (header, change) => { const p = JSON.parse(Buffer.from(header, "base64").toString()); change(p); return Buffer.from(JSON.stringify(p)).toString("base64"); };
const withId = (header, id) => alter(header, (p) => { if (id) p.extensions["payment-identifier"].info.id = id; else delete p.extensions["payment-identifier"]; });

test("a payment that a request is worked for: another request with it is refused before its own work starts, until the first one fails", async () => {
  const id = "pay_0123456789abcdef";
  for (const [other, end] of [["pay_fedcba9876543210", "paid"], [null, "paid"], ["pay_fedcba9876543210", "fail"], [null, "fail"]]) {
    let go, started = 0;
    const held = new Promise((r) => { go = r; });
    const s = await boot({ onServe: async () => { started++; return started === 1 ? held : undefined; } });
    try {
      const url = `${s.base}/signal/BTC-USDT`;
      const header = await pay(url, privateKeyToAccount(generatePrivateKey()), id), again = withId(header, other);
      const first = get(url, header);
      while (!started) await new Promise((r) => setTimeout(r, 1));
      for (const x of [again, again]) {
        const no = await get(url, x);
        assert.deepEqual([no.status, (await no.json()).code, no.headers.get("retry-after"), no.headers.get("payment-required"), no.headers.get("payment-response")], [409, "payment_in_use", "10", null, null]);
      }
      assert.equal(started, 1, "nothing was done for it");
      go(end);
      assert.equal((await first).status, end === "paid" ? 200 : 502);
      const last = await get(url, again), says = await last.json();
      if (end === "paid") assert.deepEqual([last.status, says.code, started, s.counts().settled], [409, "payment_already_used", 1, 1]);
      else assert.deepEqual([last.status, started, s.counts().settled], [200, 2, 1], "it failed, so the payment is free");
    } finally { go(); s.close(); }
  }
});

test("a payment is only kept busy by one that was found valid, and not for longer than a request counts as running", async () => {
  let clock = Date.now(), valid = false, go, started = 0;
  const held = new Promise((r) => { go = r; });
  const s = await boot({ now: () => clock, stuckMs: 1000, onVerify: async (p) => (valid ? null : { isValid: false, invalidReason: "invalid_signature", payer: p.payload.authorization.from }), onServe: async () => { started++; return started === 1 ? held : undefined; } });
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const header = await pay(url, privateKeyToAccount(generatePrivateKey()));
    const forged = await get(url, header);
    assert.deepEqual([forged.status, started], [402, 0]);
    valid = true;
    const first = get(url, header);
    while (!started) await new Promise((r) => setTimeout(r, 1));
    assert.equal((await get(url, header)).status, 409, "a forged one before it changes nothing, and this one is busy");
    clock += 1001;
    assert.deepEqual([(await get(url, header)).status, started], [200, 2], "the first request hangs");
    go();
    const late = await first;
    assert.deepEqual([late.status, (await late.json()).code, s.counts().settled], [409, "payment_already_used", 1], "one of them is sent");
  } finally { go(); s.close(); }
});

test("the same id and request on other payment terms: 409 that says so, also when the answer is there; the first payment still gets it", async () => {
  const id = "pay_0123456789abcdef";
  const terms = [["scheme", "upto"], ["network", "eip155:137"], ["asset", `0x${"aa".repeat(20)}`], ["amount", "20000"], ["payTo", `0x${"bb".repeat(20)}`]];
  const store = shared(), buyer = privateKeyToAccount(generatePrivateKey());
  const s = await boot({ store }), later = await boot({ store });
  const refused = async (url, header) => {
    const no = await get(url, header), body = await no.json();
    assert.deepEqual([no.status, body.code, body.reason, no.headers.get("payment-required"), no.headers.get("payment-response")], [409, "request_mismatch", "payment_terms", null, null]);
    assert.match(body.error, /Nothing was charged.*repeat that first request exactly/);
  };
  try {
    const url = `${s.base}/signal/BTC-USDT`, there = `${later.base}/signal/BTC-USDT`;
    const header = await pay(url, buyer, id), fresh = await pay(url, buyer, id);
    assert.equal((await get(url, header)).status, 200);
    // At the process that sold it, and at one that has it from the store: when it asks for the first time, and after that.
    for (const to of [url, there]) for (const [name, value] of terms) for (const h of [header, fresh]) await refused(to, alter(h, (p) => { p.accepted[name] = value; }));
    await refused(url, alter(header, (p) => { delete p.accepted; }));
    // The same terms, also with an address in capitals.
    for (const to of [url, there]) for (const h of [header, fresh, alter(header, (p) => { p.accepted.payTo = p.accepted.payTo.toLowerCase(); p.accepted.asset = p.accepted.asset.toUpperCase().replace("0X", "0x"); })]) {
      const got = await get(to, h);
      assert.deepEqual([got.status, await got.json()], [200, { pair: "BTC-USDT", n: 1 }]);
    }
    assert.deepEqual([s.counts(), later.counts()], [{ settled: 1, served: 1 }, { settled: 0, served: 0 }]);
  } finally { s.close(); later.close(); }
});

test("other payment terms while the first request runs, after it was sent and nobody says how that ended, and when its answer is gone", async () => {
  const id = "pay_0123456789abcdef", dearer = (h) => alter(h, (p) => { p.accepted.amount = "20000"; });
  const reasonOf = async (res) => { const b = await res.json(); return [res.status, b.code, b.reason ?? null, b.check?.verdict ?? null]; };
  let go, ok = true, clock = Date.now();
  const held = new Promise((r) => { go = r; });
  let started = 0;
  const s = await boot({ now: () => clock, settleOk: () => { if (!ok) throw new Error("facilitator timed out"); return true; }, onServe: async () => { started++; return started === 1 ? held : undefined; } });
  try {
    const url = `${s.base}/signal/BTC-USDT`, buyer = privateKeyToAccount(generatePrivateKey());
    const header = await pay(url, buyer, id);
    const first = get(url, header);
    while (!started) await new Promise((r) => setTimeout(r, 1));
    assert.deepEqual(await reasonOf(await get(url, dearer(header))), [409, "request_mismatch", "payment_terms", null]);
    go();
    assert.equal((await first).status, 200);
    clock += 86_400_001; // a day: the answer is gone, the id is not
    assert.deepEqual(await reasonOf(await get(url, dearer(header))), [409, "request_mismatch", "payment_terms", null]);
    assert.deepEqual(await reasonOf(await get(url, header)), [409, "already_paid", null, null]);
    // Sent, and it isn't known how that ended.
    ok = false;
    const other = privateKeyToAccount(generatePrivateKey()), lost = await pay(url, other, id);
    assert.equal((await get(url, lost)).status, 409);
    // Nothing was bought yet: the buyer hears how that payment stands, as on the same terms.
    for (const h of [lost, dearer(lost)]) {
      const no = await get(url, h);
      assert.deepEqual([no.headers.get("retry-after"), ...(await reasonOf(no))], ["10", 409, "payment_open", "still_valid", null]);
    }
    s.retry.forgetLooks();
    s.rail.says = { state: "landed", tx: `0x${"cd".repeat(32)}`, check: checked("transferred", "paid", 90) };
    assert.deepEqual(await reasonOf(await get(url, dearer(lost))), [409, "request_mismatch", "payment_terms", "paid"]);
    assert.equal((await get(url, lost)).status, 200, "and the payment that was sent gets the answer");
    // It never landed: the id is free, on any terms.
    const third = privateKeyToAccount(generatePrivateKey()), never = await pay(url, third, id);
    assert.equal((await get(url, never)).status, 409);
    s.rail.says = { state: "never", check: checked("expired", "free", 90) };
    const next = await get(url, dearer(await pay(url, third, id)));
    assert.equal(next.status, 402, "the paywall itself says what it costs");
    assert.ok(next.headers.get("payment-required"));
  } finally { go(); s.close(); }
});

test("other payment terms where the chain can't be asked: the payment that was sent may go again, but not on those", async () => {
  let ok = false;
  const s = await boot({ settleOk: () => ok, rail: { describe: () => null, outcome: async () => ({ state: "unknown" }) } });
  try {
    const url = `${s.base}/signal/BTC-USDT`, header = await pay(url, privateKeyToAccount(generatePrivateKey()), "pay_0123456789abcdef");
    assert.equal((await get(url, header)).status, 402);
    const no = await get(url, alter(header, (p) => { p.accepted.amount = "20000"; })), says = await no.json();
    assert.deepEqual([no.status, says.code, says.reason], [409, "request_mismatch", "payment_terms"]);
    ok = true;
    assert.equal((await get(url, header)).status, 200);
  } finally { s.close(); }
});

test("in a coin whose price moves another amount gets the answer all the same, on other terms it doesn't", async () => {
  let runs = 0;
  const retry = createPaymentRetry({ log: { warn() {} } }), app = express();
  app.use(retry.middleware);
  app.get("/a", (_req, res) => { res.set("payment-response", "x"); res.json({ n: ++runs }); });
  const http = await new Promise((resolve) => { const h = app.listen(0, "127.0.0.1", () => resolve(h)); });
  try {
    let n = 0;
    for (const [network, asset, moves] of [["ccd:x", "CCD", true], ["xrpl:0", "XRP", true], ["solana:x", "8Qj1i5Q8DJ1HJW2rEpdzED47jNi2f5XvaqwykqQQpump", true], ["solana:x", "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", false], [BASE, USDC, false]]) {
      const id = `pay_${String(++n).padStart(16, "0")}`;
      const buy = async (accepted, tx) => get(`http://127.0.0.1:${http.address().port}/a`, Buffer.from(JSON.stringify({ x402Version: 2, accepted: { scheme: "exact", network, asset, amount: "100", payTo: "me", ...accepted }, payload: { transaction: tx }, extensions: { "payment-identifier": { info: { required: false, id } } } })).toString("base64"));
      assert.deepEqual(await (await buy({}, "one")).json(), { n });
      const dearer = await buy({ amount: "101" }, "signed again");
      assert.equal(dearer.status, moves ? 200 : 409, asset);
      if (moves) assert.deepEqual(await dearer.json(), { n });
      assert.equal((await buy({ payTo: "somebody else" }, "one")).status, 409);
    }
    assert.equal(runs, 5);
  } finally { http.close(); }
});

test("a payment that paid for another request while this one was verified: refused before its work starts", async () => {
  for (const elsewhere of [false, true]) {
    const store = shared();
    let go, looking = false, started = 0;
    const held = new Promise((r) => { go = r; });
    const onServe = async () => { started++; };
    const s = await boot({ store, onServe, onVerify: async () => { if (!looking) { looking = true; await held; } return null; } });
    const t = elsewhere ? await boot({ store, onServe }) : s;
    try {
      const header = await pay(`${s.base}/signal/BTC-USDT`, privateKeyToAccount(generatePrivateKey()));
      const late = get(`${s.base}/signal/BTC-USDT`, header);
      while (!looking) await new Promise((r) => setTimeout(r, 1));
      assert.equal((await get(`${t.base}/signal/BTC-USDT`, header)).status, 200);
      go();
      const no = await late;
      assert.deepEqual([no.status, (await no.json()).code, started], [409, "payment_already_used", 1], `elsewhere ${elsewhere}`);
    } finally { go(); s.close(); if (t !== s) t.close(); }
  }
});

test("an id and an answer from before the terms were written down fit any terms", async () => {
  const store = shared(), id = "pay_0123456789abcdef";
  const s = await boot({ store });
  let later;
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const header = await pay(url, privateKeyToAccount(generatePrivateKey()), id);
    assert.equal((await get(url, header)).status, 200);
    await new Promise((r) => setTimeout(r, 20));
    let olds = 0;
    for (const [k, v] of store.kept) {
      const { offer, ...rest } = v;
      if (k.startsWith("id-use ")) { const { offer: was, ...use } = JSON.parse(v.body); assert.ok(was); rest.body = Buffer.from(JSON.stringify(use)); olds++; } else if (offer) olds++;
      store.kept.set(k, rest);
    }
    assert.equal(olds, 2);
    later = await boot({ store });
    const got = await get(`${later.base}/signal/BTC-USDT`, alter(header, (p) => { p.accepted.amount = "20000"; }));
    assert.deepEqual([got.status, await got.json()], [200, { pair: "BTC-USDT", n: 1 }]);
  } finally { s.close(); later?.close(); }
});

test("a facilitator that refuses a payment because another request sent it a moment ago: the same 409s, and no new payment asked for", async () => {
  const reason = "invalid_exact_evm_payload_authorization_nonce_used";
  for (const id of [null, "pay_0123456789abcdef"]) for (const elsewhere of [false, true]) {
    const store = shared(), where = `${id ? "with" : "without"} an id, ${elsewhere ? "another" : "the same"} process`;
    // The first request stays in its work until serve(), and in its settlement until go(). The facilitator looks at two others from
    // before it was sent, one until it is in its settlement (soon) and one until after that (slow).
    let go, busy, serve, done, soon, looked = 0, atWork = false;
    const held = new Promise((r) => { go = r; }), settling = new Promise((r) => { busy = r; }), work = new Promise((r) => { serve = r; });
    const until = [new Promise((r) => { soon = r; }), new Promise((r) => { done = r; })];
    const onVerify = async () => { if (!atWork) return null; await until[looked++]; return { isValid: false, invalidReason: reason }; };
    const s = await boot({ store, onVerify, onServe: async () => { atWork = true; await work; }, onSettle: async () => { busy(); await held; } });
    const t = elsewhere ? await boot({ store, onVerify }) : s;
    try {
      const url = `${s.base}/signal/BTC-USDT`, there = `${t.base}/signal/BTC-USDT`;
      const header = await pay(url, privateKeyToAccount(generatePrivateKey()), id);
      const again = id ? withId(header, "pay_fedcba9876543210") : header;
      const first = get(url, header);
      while (!atWork) await new Promise((r) => setTimeout(r, 1));
      const quick = get(there, id ? withId(header, "pay_aaaaaaaaaaaaaaaa") : header); // an id each: with the same one they wait for each other
      while (looked < 1) await new Promise((r) => setTimeout(r, 1));
      const second = get(there, again);
      while (looked < 2) await new Promise((r) => setTimeout(r, 1));
      serve();
      await settling;
      soon();
      // The one it says no to while the first is in its settlement, and one that comes only then.
      for (const no of [await quick, await get(there, id ? withId(header, "pay_bbbbbbbbbbbbbbbb") : header)]) assert.deepEqual([no.status, (await no.json()).code, no.headers.get("payment-required")], [409, "payment_in_use", null], where);
      go();
      assert.equal((await first).status, 200);
      done();
      const no = await second;
      assert.deepEqual([no.status, (await no.json()).code, no.headers.get("payment-required")], [409, "payment_already_used", null], where);
      assert.equal(looked, 2, where);
      if (!id) {
        const old = await fetch(there, { headers: { "x-payment": header } });
        assert.deepEqual([old.status, (await old.json()).code], [409, "payment_already_used"], "in the older header");
      }
      // Used, but not for anything this service knows of: only the facilitator says so.
      const other = await get(there, await pay(url, privateKeyToAccount(generatePrivateKey()), id)), { code, reason: which } = await other.json();
      assert.deepEqual([other.status, code, which, other.headers.get("payment-required")], [409, "payment_already_used", "used_on_chain", null], where);
      assert.deepEqual(s.counts().settled, 1);
    } finally { serve(); soon(); done(); go(); s.close(); if (t !== s) t.close(); }
  }
});

// The header, and `retention` in a refusal.
const KEPT = "used-payment=604800, payment-id=604800, answer=86400";
const RETENTION = { used_payment_seconds: 604_800, payment_id_seconds: 604_800, answer_seconds: 86_400 };
// Without an id: an answer isn't kept for it.
const KEPT_LESS = "used-payment=604800, payment-id=0, answer=0";
const NO_ID = { used_payment_seconds: 604_800, payment_id_seconds: 0, answer_seconds: 0 };

test("how long used payments, ids and answers are remembered goes along with every answer to a payment, and with each refusal", async () => {
  let fail = false;
  const s = await boot({ settleOk: () => !fail });
  try {
    const url = `${s.base}/signal/BTC-USDT`, buyer = privateKeyToAccount(generatePrivateKey()), id = "pay_0123456789abcdef";
    const header = await pay(url, buyer, id), other = await pay(url, buyer);
    const heard = async (at, sent) => { const res = await get(at, sent), body = await res.json(); return [res.status, res.headers.get("x-payment-retention"), body.code, body.retention]; };
    assert.equal((await fetch(url)).headers.get("x-payment-retention"), null, "nothing was paid");
    assert.deepEqual(await heard(url, header), [200, KEPT, undefined, undefined]);
    assert.deepEqual(await heard(url, header), [200, KEPT, undefined, undefined], "the kept answer");
    assert.deepEqual(await heard(`${s.base}/signal/ETH-USDT`, header), [409, KEPT, "request_mismatch", RETENTION]);
    assert.deepEqual(await heard(url, other), [200, KEPT_LESS, undefined, undefined], "without an id");
    assert.deepEqual(await heard(url, other), [409, KEPT_LESS, "payment_already_used", NO_ID]);
    fail = true;
    assert.deepEqual(await heard(url, await pay(url, buyer)), [402, KEPT_LESS, undefined, undefined]);
    assert.equal((await get(`${s.base}/free`, "x")).headers.get("x-payment-retention"), null, "a header that is no payment");
    const odd = alter(other, (p) => { p.payload.authorization.nonce = "zz"; });
    assert.equal((await get(`${s.base}/free`, odd)).headers.get("x-payment-retention"), KEPT_LESS, "a payment that can't be told from another");
  } finally { s.close(); }
  assert.deepEqual(createUsedIds({ holdMs: 90_000 }).retention(5000), { used_payment_seconds: 90, payment_id_seconds: 90, answer_seconds: 5 }, "as it is set");
});

test("a payment that ran out longer ago than used ones are remembered: refused as that, whether it was used or not, and never as used", async () => {
  const day = 86_400_000, from = 1_800_000_000_000, end = from + 300_000;
  let clock = from;
  const store = shared(() => clock), start = () => boot({ store, now: () => clock });
  const s = await start();
  const url = `${s.base}/signal/BTC-USDT`, someone = () => privateKeyToAccount(generatePrivateKey());
  const heard = async (at, header) => { const res = await get(`${at.base}/signal/BTC-USDT`, header), { code, reason } = await res.json(); return [res.status, code, reason, res.headers.get("payment-required")]; };
  const used = [409, "payment_already_used", undefined, null], forgotten = [409, "payment_unknown", "retention_expired", null], bought = [200, undefined, undefined, null];
  const [early, late, fresh, old] = await Promise.all([null, "pay_0123456789abcdef", null, "pay_fedcba9876543210"].map((id) => pay(url, someone(), id)));
  let two = null;
  try {
    assert.deepEqual(await heard(s, early), bought);
    clock = end + day; // a facilitator that still takes it
    assert.deepEqual(await heard(s, late), bought);
    clock = end + 7 * day - 1;
    two = await start();
    for (const at of [s, two]) assert.deepEqual(await heard(at, early), used, "used, and still remembered");
    assert.deepEqual(await heard(two, fresh), bought, "not used: that is still known, so the facilitator says what it is worth");
    clock = end + 7 * day;
    const { settled, served } = two.counts();
    for (const at of [s, two]) {
      assert.deepEqual(await heard(at, early), forgotten, "nobody can say any more that it was used");
      assert.deepEqual(await heard(at, old), forgotten, "nor that it wasn't");
    }
    assert.deepEqual(await heard(two, fresh), used, "what is known goes first");
    assert.deepEqual(two.counts(), { settled, served }, "nothing was sent or worked for");
    const res = await get(url, early), { error } = await res.json();
    assert.match(error, /can't tell any more whether this one paid for an answer/);
    assert.doesNotMatch(error, /already used/);
    assert.equal(res.headers.get("retry-after"), null, "asking again changes nothing");
  } finally { s.close(); two?.close(); }
});

test("a payment that never had an end in x402's time is the facilitator's to refuse", async () => {
  const s = await boot({ store: shared(), onVerify: async () => ({ isValid: false, invalidReason: "invalid_exact_evm_payload_authorization_valid_before" }) });
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    for (const end of [0, 1, 1_700_000_000, "soon", 10 ** 13]) for (const id of [null, "pay_0123456789abcdef"]) {
      const no = await get(url, await pay(url, privateKeyToAccount(generatePrivateKey()), id, end));
      assert.equal(no.status, 402, `${end}`);
      assert.ok(no.headers.get("payment-required"), "it may sign a new one");
    }
  } finally { s.close(); }
});

test("a facilitator that says that the chain has this payment already: a 409 with that reason, and no new payment asked for", async () => {
  for (const reason of ["invalid_exact_evm_nonce_already_used", "invalid_exact_near_payload_delegate_action_nonce_already_used", "permit2_invalid_nonce", "invalid_exact_evm_payload_authorization_nonce_used"]) for (const at of ["verify", "settle"]) for (const id of [null, "pay_0123456789abcdef"]) {
    const s = await boot({ reason, settleOk: () => at === "verify", onVerify: async () => (at === "verify" ? { isValid: false, invalidReason: reason } : null) });
    try {
      const url = `${s.base}/signal/BTC-USDT`, no = await get(url, await pay(url, privateKeyToAccount(generatePrivateKey()), id)), body = await no.json();
      assert.deepEqual([no.status, body.code, body.reason, no.headers.get("payment-required"), no.headers.get("retry-after"), body.retention], [409, "payment_already_used", "used_on_chain", null, null, id ? RETENTION : NO_ID], `${reason} ${at}`);
      assert.match(body.error, at === "settle" ? /Settling this payment for this request failed/ : /It was not sent again/);
      assert.equal(s.counts().settled, 0);
    } finally { s.close(); }
  }
  for (const reason of ["insufficient_funds", "invalid_exact_evm_nonce_unused", "nonce_already_used_up", ""]) {
    const s = await boot({ onVerify: async () => ({ isValid: false, invalidReason: reason }) });
    try { assert.equal((await get(`${s.base}/signal/BTC-USDT`, await pay(`${s.base}/signal/BTC-USDT`, privateKeyToAccount(generatePrivateKey())))).status, 402, reason); } finally { s.close(); }
  }
});

test("a facilitator that is settling this payment already, or did so a moment ago: nobody can say how that ended, so no new payment asked for", async () => {
  let refuses = null;
  for (const reason of ["duplicate_settlement", "already_settling"]) for (const id of [null, "pay_0123456789abcdef"]) {
    const s = await boot({ reason, settleOk: () => false, onVerify: async () => refuses && { isValid: false, invalidReason: refuses } });
    try {
      const url = `${s.base}/signal/BTC-USDT`, no = await get(url, await pay(url, privateKeyToAccount(generatePrivateKey()), id)), body = await no.json();
      assert.deepEqual([no.status, body.code, body.reason, no.headers.get("payment-required")], [409, "payment_unknown", "settlement_unclear", null], reason);
      if (id) continue;
      const header = await pay(url, privateKeyToAccount(generatePrivateKey()));
      assert.equal((await get(url, header)).status, 409);
      refuses = "insufficient_funds";
      assert.equal((await get(url, header)).status, 409, "that is remembered as well");
      refuses = null;
    } finally { s.close(); }
  }
});

test("a payment that was sent, and nobody said how that ended: when it is refused later, that is no reason to sign a new one", async () => {
  const from = 1_800_000_000_000, day = 86_400_000;
  let clock = from, refuses = null, settles = false, reason = "invalid_exact_evm_transaction_failed", settling = async () => {};
  const store = shared(() => clock);
  const start = (how) => boot({ store, now: () => clock, onVerify: async () => refuses && { isValid: false, invalidReason: refuses }, onSettle: () => settling(), settleOk: () => settles, reason: () => reason, ...how });
  const s = await start(), t = await start();
  const heard = async (at, header) => { const res = await get(`${at.base}/signal/BTC-USDT`, header), body = await res.json(); return [res.status, body.code, body.reason, Boolean(res.headers.get("payment-required"))]; };
  const buy = (id, end) => pay(`${s.base}/signal/BTC-USDT`, privateKeyToAccount(generatePrivateKey()), id, end);
  const refused = [402, undefined, undefined, false], unclear = [409, "payment_unknown", "settlement_unclear", false], asked = [402, undefined, undefined, true];
  // How a facilitator refuses one that went through: it ran out, or the money is gone, or it can't be simulated any more.
  const late = ["invalid_exact_evm_payload_authorization_valid_before", "insufficient_funds", "invalid_exact_svm_transaction_simulation_failed"];
  try {
    const one = await buy(), thrown = await buy(), clear = await buy(), unsent = await buy(), long = await buy(null, from / 1000 + 30 * 86_400);
    for (const header of [one, long]) assert.deepEqual(await heard(s, header), unclear, "said at once, and nothing to sign in it");
    settling = async () => { throw new Error("timed out"); };
    assert.equal((await heard(s, thrown))[3], false);
    settling = async () => {}; reason = "insufficient_funds";
    assert.deepEqual(await heard(s, clear), refused, "x402's own 402");
    for (refuses of late) for (const at of [s, t]) {
      for (const header of [one, thrown]) assert.deepEqual(await heard(at, header), unclear, `${refuses}, here and at another service`);
      for (const header of [clear, unsent]) assert.deepEqual(await heard(at, header), asked, "a clear no, or never sent");
    }
    refuses = "invalid_exact_evm_nonce_already_used";
    assert.deepEqual(await heard(t, one), unclear, "the chain has it, and may have it from here: asked again, it gets its answer");
    const mcp = await t.retry.refusalOf(JSON.parse(Buffer.from(one, "base64").toString()), { why: "insufficient_funds" });
    assert.deepEqual([mcp.says.code, mcp.says.reason], ["payment_unknown", "settlement_unclear"], "and over MCP and MPP");
    const unread = await t.retry.refusalOf({ payload: {} }, { why: "settlement_pending", sent: true });
    assert.equal(unread.says.reason, "settlement_unclear", "also of one that can't be told from another");

    // Until a week after it ran out; then nobody can tell anything about it.
    refuses = late[0];
    clock = from + 300_000 + 7 * day - 1;
    for (const at of [s, t]) assert.deepEqual([await heard(at, one), await heard(at, long)], [unclear, unclear]);
    clock += 1;
    for (const at of [s, t]) assert.deepEqual([await heard(at, one), await heard(at, long)], [[409, "payment_unknown", "retention_expired", false], unclear]);
    clock = from + 37 * day - 1;
    assert.deepEqual(await heard(t, long), unclear);

    // It may be sent again, and then it buys.
    refuses = null; settles = false; reason = "settlement_pending";
    const again = await buy();
    assert.deepEqual(await heard(s, again), unclear);
    settles = true;
    assert.deepEqual(await heard(t, again), [200, undefined, undefined, false]);
    assert.deepEqual(await heard(s, again), [409, "payment_already_used", undefined, false]);
  } finally { s.close(); t.close(); }
});

// A payment without an id that was sent while nobody said how that ended (handleBare).
const gone = () => { throw new Error("Facilitator settle failed (504): {}"); };
const tx9 = `0x${"9a".repeat(32)}`;
const heardOf = async (res) => { const b = await res.json(); return [res.status, b.code ?? null, b.reason ?? null, Boolean(res.headers.get("payment-required")), res.headers.get("retry-after")]; };
const SAME = [409, "payment_unknown", "settlement_unclear", false, "10"];

test("without an id: a payment that landed without a word gives the answer that was made for it, at any process, and isn't sent again", async () => {
  const store = shared(), rail = chain(), s = await boot({ store, rail, settleOk: gone }), t = await boot({ store, rail });
  try {
    const url = `${s.base}/signal/BTC-USDT`, header = await pay(url, privateKeyToAccount(generatePrivateKey()));
    const first = await get(url, header);
    assert.equal(whyOf(first), "Facilitator settle failed (504): {}", "the facilitator's word stays with it");
    assert.equal(first.headers.get("x-payment-retention"), "used-payment=604800, payment-id=0, answer=0");
    const { error, ...says } = await first.json();
    assert.deepEqual([first.status, first.headers.get("retry-after"), first.headers.get("payment-required"), says], [409, "10", null, { code: "payment_unknown", reason: "settlement_unclear", retention: NO_ID }]);
    assert.match(error, /Don't sign a new payment: send this same request again, with this same payment/);
    rail.says = { state: "landed", tx: tx9, check: checked("this_payment", "paid", 90) };
    // Another request with it hears whose it is; nothing is worked for.
    assert.deepEqual(await heardOf(await get(`${t.base}/signal/ETH-USDT`, header)), [409, "payment_unknown", "settlement_unclear", false, null]);
    for (const x of [t, s, t]) {
      const again = await get(`${x.base}/signal/BTC-USDT`, header);
      assert.deepEqual([again.status, await again.json(), JSON.parse(Buffer.from(again.headers.get("payment-response"), "base64")).transaction, again.headers.get("x-payment-id-check")], [200, { pair: "BTC-USDT", n: 1 }, tx9, field("this_payment", "paid", 90)]);
    }
    assert.deepEqual([s.counts(), t.counts()], [{ settled: 0, served: 1 }, { settled: 0, served: 0 }]);
    // On other terms, or for another request, it is used now.
    for (const h of [alter(header, (p) => { p.accepted.amount = "20000"; })]) assert.equal((await heardOf(await get(`${t.base}/signal/BTC-USDT`, h)))[1], "payment_already_used");
    assert.equal((await heardOf(await get(`${t.base}/signal/ETH-USDT`, header)))[1], "payment_already_used");
  } finally { s.close(); t.close(); }
});

test("without an id: while it can still land it may go again as it is, and then it buys once; a word of the chain that comes later still finds the answer", async () => {
  for (const state of ["open", "unknown"]) {
    const store = shared(), rail = chain({ state, until: 9_999_999_999 });
    let settles = gone;
    const s = await boot({ store, rail, settleOk: () => settles() }), t = await boot({ store, rail, settleOk: () => settles(), reason: "invalid_exact_evm_nonce_already_used" });
    const kept = () => [...store.kept.keys()].filter((k) => /bare /.test(k));
    try {
      const url = (x, pair = "BTC-USDT") => `${x.base}/signal/${pair}`, header = await pay(url(s), privateKeyToAccount(generatePrivateKey()));
      assert.deepEqual(await heardOf(await get(url(s), header)), SAME);
      assert.equal(kept().length, 2, "its request and its answer");
      // Both are locked with their name. The answer's has the whole request in it, for the payment itself is public later.
      assert.match(kept().find((k) => k.startsWith("unpaid ")), /^unpaid bare .+ [0-9a-f]{24} [0-9a-f]{64}$/);
      assert.deepEqual(await heardOf(await get(url(s, "ETH-USDT"), header)), [409, "payment_unknown", "settlement_unclear", false, null]);
      assert.deepEqual(await heardOf(await get(url(t), header)), SAME, "lost again");
      settles = () => true;
      assert.equal((await get(url(t), header)).status, 200);
      assert.deepEqual([s.counts().settled, t.counts().settled], [0, 1]);
      for (let i = 0; i < 200 && kept().length; i++) await new Promise((r) => setTimeout(r, 5));
      assert.deepEqual(kept(), [], "nothing is left of it");
      for (const x of [s, t]) assert.deepEqual((await heardOf(await get(url(x), header))).slice(0, 2), [409, "payment_already_used"]);
      // The chain had it already when it went the second time: that no is about the second time.
      settles = gone;
      const two = await pay(url(s), privateKeyToAccount(generatePrivateKey()));
      assert.deepEqual(await heardOf(await get(url(s), two)), SAME);
      const made = s.counts().served;
      for (const x of [s, t]) { assert.deepEqual(await heardOf(await get(url(x), two)), SAME, "lost once more, here and there"); }
      settles = () => false;
      assert.deepEqual(await heardOf(await get(url(t), two)), SAME, "asked again, it gets its answer");
      rail.says = { state: "landed", tx: tx9 };
      s.retry.forgetLooks(); t.retry.forgetLooks();
      assert.deepEqual(await (await get(url(t), two)).json(), { pair: "BTC-USDT", n: made }, "the first answer");
    } finally { s.close(); t.close(); }
  }
});

test("without an id: one that never landed frees what was made for it, and then the paywall asks for a new payment", async () => {
  const store = shared(), undone = [], rail = chain();
  let refuses = null;
  const s = await boot({ store, rail, settleOk: gone, onUnpaid: async ({ work }) => { undone.push(work); }, onVerify: async () => refuses && { isValid: false, invalidReason: refuses } });
  try {
    const url = `${s.base}/signal/WORK`, header = await pay(url, privateKeyToAccount(generatePrivateKey()));
    assert.deepEqual(await heardOf(await get(url, header)), SAME);
    refuses = "invalid_exact_evm_payload_authorization_valid_before";
    // Nobody can say yet, so nothing new to sign, and it is worth asking again.
    assert.deepEqual(await heardOf(await get(url, header)), SAME);
    rail.says = { state: "never", check: checked("expired", "free", 90) };
    s.retry.forgetLooks();
    assert.deepEqual(await heardOf(await get(url, header)), [402, null, null, true, null]);
    assert.deepEqual([undone, [...store.kept.keys()].filter((k) => k.startsWith("unpaid "))], [[{ order: 1 }], []]);
  } finally { s.close(); }
});

test("without an id: what a landed payment paid for is released once, however many ask at the same time", async () => {
  const store = shared(), done = [], rail = chain();
  const s = await boot({ store, rail, settleOk: gone, onLanded: async (what) => { await new Promise((r) => setTimeout(r, 20)); done.push(what); } });
  try {
    const url = `${s.base}/signal/WORK`, header = await pay(url, privateKeyToAccount(generatePrivateKey()));
    await get(url, header);
    rail.says = { state: "landed", tx: tx9 };
    const all = await Promise.all(Array.from({ length: 4 }, () => get(url, header)));
    assert.deepEqual([all.map((r) => r.status), done.map((d) => [d.work, d.tx])], [[200, 200, 200, 200], [[{ order: 1 }, tx9]]]);
  } finally { s.close(); }
});

test("without an id: one that went again at another process and settled there pays for nothing more here", async () => {
  const store = shared(), done = [], rail = chain(), onLanded = async (what) => { done.push(what); };
  let settles = gone;
  const s = await boot({ store, rail, onLanded, settleOk: () => settles() }), t = await boot({ store, rail, onLanded, settleOk: () => settles() });
  try {
    const url = (x) => `${x.base}/signal/WORK`, header = await pay(url(s), privateKeyToAccount(generatePrivateKey()));
    assert.deepEqual(await heardOf(await get(url(s), header)), SAME);
    settles = () => true;
    assert.equal((await get(url(t), header)).status, 200);
    rail.says = { state: "landed", tx: tx9 };
    for (const x of [s, t]) assert.deepEqual((await heardOf(await get(url(x), header))).slice(0, 2), [409, "payment_already_used"]);
    assert.deepEqual(done, []);
  } finally { s.close(); t.close(); }
});

test("without an id: a landed payment that another process sends again at that moment releases nothing here, and is asked about once more", async () => {
  const store = shared(), done = [], elsewhere = createPaymentLock({ store });
  let hold = null, key;
  const rail = { ...chain(), outcome: async () => { hold ??= await elsewhere.take(key); return { state: "landed", tx: tx9 }; } };
  const s = await boot({ store, rail, settleOk: gone, onLanded: async (what) => { done.push(what); } });
  try {
    const url = `${s.base}/signal/WORK`, header = await pay(url, privateKeyToAccount(generatePrivateKey()));
    key = keyOf(JSON.parse(Buffer.from(header, "base64").toString()));
    assert.deepEqual(await heardOf(await get(url, header)), SAME);
    assert.deepEqual(await heardOf(await get(url, header)), [409, "payment_landed", null, false, "30"]);
    await hold.done(true);
    assert.deepEqual((await heardOf(await get(url, header))).slice(0, 2), [409, "payment_already_used"]);
    assert.deepEqual(done, []);
  } finally { s.close(); }
});

test("without an id: when what it paid for can't be released at once, a later request with it, also at another process, still gets the answer", async () => {
  for (const elsewhere of [false, true]) {
    const store = shared(), done = [], rail = chain();
    let away = true;
    const onLanded = async (what) => { if (away) throw new Error("the store is away"); done.push(what.work); };
    const s = await boot({ store, rail, settleOk: gone, onLanded }), t = elsewhere ? await boot({ store, rail, onLanded }) : s;
    try {
      const url = (x) => `${x.base}/signal/WORK`, header = await pay(url(s), privateKeyToAccount(generatePrivateKey()));
      assert.deepEqual(await heardOf(await get(url(s), header)), SAME);
      rail.says = { state: "landed", tx: tx9 };
      s.retry.forgetLooks();
      assert.deepEqual(await heardOf(await get(url(s), header)), [409, "payment_landed", null, false, "30"]);
      away = false;
      assert.equal((await get(url(t), header)).status, 200);
      assert.deepEqual(done, [{ order: 1 }]);
    } finally { s.close(); if (t !== s) t.close(); }
  }
});

test("without an id: it landed, its answer couldn't be given just then, and next the chain can't be read: the buyer hears to ask again, not that it is used", async () => {
  const inner = shared(), rail = chain();
  let late = false;
  const store = { ...inner, put: async (k, v) => { if (late && k.startsWith("answered-payment")) { late = false; throw new Error("late"); } return inner.put(k, v); } };
  const s = await boot({ store, rail, settleOk: gone });
  try {
    const url = `${s.base}/signal/BTC-USDT`, header = await pay(url, privateKeyToAccount(generatePrivateKey()));
    assert.deepEqual(await heardOf(await get(url, header)), SAME);
    rail.says = { state: "landed", tx: tx9 };
    late = true;
    assert.deepEqual(await heardOf(await get(url, header)), [409, "payment_landed", null, false, "30"]);
    rail.says = { state: "unknown" };
    s.retry.forgetLooks();
    assert.deepEqual(await heardOf(await get(url, header)), SAME);
    rail.says = { state: "landed", tx: tx9 };
    s.retry.forgetLooks();
    assert.equal((await get(url, header)).status, 200);
  } finally { s.close(); }
});

test("without an id: a store that can't be read is never a reason to call the answer gone, or the payment used", async () => {
  const inner = shared(), rail = chain(), noStore = [409, "payment_unknown", "no_store", false, "10"];
  let late = null;
  const store = { ...inner, get: async (k) => { if (late?.test(k)) throw new Error("late"); return inner.get(k); } };
  const s = await boot({ store: inner, rail, settleOk: gone });
  const at = () => boot({ store, rail, settleOk: () => false, reason: "invalid_exact_evm_nonce_already_used" });
  const [t, u, v] = [await at(), await at(), await at()];
  try {
    const url = (x) => `${x.base}/signal/BTC-USDT`, header = await pay(url(s), privateKeyToAccount(generatePrivateKey()));
    assert.deepEqual(await heardOf(await get(url(s), header)), SAME);
    late = /unpaid /;
    assert.deepEqual(await heardOf(await get(url(t), header)), noStore, "the answer that waits");
    late = /^id-use/;
    assert.deepEqual(await heardOf(await get(url(u), header)), SAME, "what it was used for: the chain has it, so ask again");
    late = null;
    rail.says = { state: "landed", tx: tx9 };
    s.retry.forgetLooks();
    const given = await get(url(s), header), answer = await given.json();
    assert.equal(given.status, 200, "sent again by a process that couldn't look, and still its answer");
    const paid = () => [...inner.kept].some(([k, v]) => k.startsWith("id-use") && JSON.parse(v.body).state === "paid");
    for (let i = 0; i < 200 && !paid(); i++) await new Promise((r) => setTimeout(r, 10)); // written just after the answer left
    late = /^bare-answer/;
    assert.deepEqual(await heardOf(await get(url(v), header)), noStore, "the answer that was given");
    late = /^id-use/;
    const w = await at();
    try {
      assert.deepEqual(await heardOf(await get(url(w), header)), noStore, "used, but for what");
      late = null;
      for (const x of [t, u, v, w]) assert.deepEqual(await (await get(url(x), header)).json(), answer);
    } finally { w.close(); }
  } finally { for (const x of [s, t, u, v]) x.close(); }
});

test("without an id: two processes that each made an answer give one and the same, and release what goes with that one", async () => {
  for (const full of [false, true]) {
    const inner = shared(), rail = chain(), done = [];
    let late = false;
    const store = { ...inner, get: async (k) => { if (late && k.startsWith("id-use")) throw new Error("late"); return inner.get(k); }, claim: async (k, v, o) => { if (full && o?.kind === "waiting") throw new Error("used up"); return inner.claim(k, v); } };
    // As far away as a real one, so the two are at it at the same time.
    for (const name of ["get", "put", "claim"]) { const real = store[name]; store[name] = async (...a) => { await new Promise((r) => setTimeout(r, 5)); return real(...a); }; }
    const options = { store, rail, settleOk: gone, onLanded: async ({ work }) => { done.push(work.order); } };
    const s = await boot(options), t = await boot(options);
    try {
      const url = (x) => `${x.base}/signal/WORK`;
      await get(url(t), await pay(url(t), privateKeyToAccount(generatePrivateKey()))); // so its next answer has another number
      const header = await pay(url(s), privateKeyToAccount(generatePrivateKey()));
      assert.deepEqual(await heardOf(await get(url(s), header)), SAME);
      late = true;
      assert.deepEqual(await heardOf(await get(url(t), header)), SAME);
      late = false;
      if (full) for (const k of [...inner.kept.keys()]) if (k.startsWith("unpaid ")) inner.kept.delete(k);
      rail.says = { state: "landed", tx: tx9 };
      for (const x of [s, t]) x.retry.forgetLooks();
      if (full) { assert.equal((await get(url(s), header)).status, 200, "no room to say who is first"); continue; }
      const [a, b] = await Promise.all([s, t].map(async (x) => { const r = await get(url(x), header); return [r.status, await r.json()]; }));
      assert.equal(a[0], 200);
      assert.deepEqual(a, b);
      assert.equal(new Set(done).size, 1, "the work of one of the two");
    } finally { s.close(); t.close(); }
  }
});

test("without an id: a payment that was sent for the same path at two services pays neither of them for sure", async () => {
  const store = shared(), rail = chain(), s = await boot({ store, rail, service: "one", settleOk: gone }), t = await boot({ store, rail, service: "two", settleOk: gone });
  try {
    const header = await pay(`${s.base}/signal/BTC-USDT`, privateKeyToAccount(generatePrivateKey()));
    for (const x of [s, t]) assert.equal((await get(`${x.base}/signal/BTC-USDT`, header)).status, 409);
    rail.says = { state: "landed", tx: tx9 };
    const said = [];
    for (const x of [s, t]) { x.retry.forgetLooks(); said.push((await heardOf(await get(`${x.base}/signal/BTC-USDT`, header))).slice(0, 2)); }
    assert.deepEqual(said, [[409, "payment_landed"], [409, "payment_already_used"]]);
  } finally { s.close(); t.close(); }
});

test("where the chain can't be read, the first word on a payment without an end says so, with and without an id", async () => {
  for (const id of [null, "pay_0123456789abcdef"]) {
    const s = await boot({ store: shared(), rail: { describe: () => null, outcome: async () => ({ state: "unknown" }) }, settleOk: gone });
    try {
      const url = `${s.base}/signal/BTC-USDT`, no = await get(url, await pay(url, privateKeyToAccount(generatePrivateKey()), id)), { error } = await no.json();
      assert.deepEqual([no.status, no.headers.get("retry-after")], [409, "10"]);
      assert.match(error, /can't look this network up itself/);
      assert.doesNotMatch(error, /If the payment went through, you get your answer then/);
    } finally { s.close(); }
  }
});

test("whether a payment was sent before, while the store is away: nobody can say, until that has lasted a while", async () => {
  const no = async () => { throw new Error("away"); }, payment = { x402Version: 2, accepted: { scheme: "exact", network: BASE }, payload: { signature: "0x1", authorization: { from: PAY_TO, nonce: FIRST, validBefore: "9999999999" } } };
  let clock = Date.now();
  const used = createUsedIds({ store: { get: no, put: no, claim: no, replace: no, del: no }, now: () => clock, awayMs: 60_000, log: { warn() {} } });
  assert.equal(await used.unsure(payment), null);
  clock += 62_000;
  assert.equal(await used.unsure(payment), null, "two moments with a minute between them");
  for (const wait of [30_000, 29_999]) { clock += wait; assert.equal(await used.unsure(payment), null); }
  clock += 1;
  assert.equal(await used.unsure(payment), false);
  assert.equal(await createUsedIds({ log: { warn() {} } }).unsure(payment), false, "without a store its own memory is all there is");
});

test("without an id: nothing is written down for one that settled, that was refused with a clear reason, or whose request failed", async () => {
  const store = shared();
  let settles = () => true;
  const s = await boot({ store, settleOk: () => settles() });
  try {
    const url = `${s.base}/signal/BTC-USDT`, sign = () => pay(url, privateKeyToAccount(generatePrivateKey()));
    assert.equal((await get(url, await sign())).status, 200);
    assert.equal((await get(`${s.base}/signal/FAIL`, await sign())).status, 502);
    settles = () => false;
    const no = await get(url, await sign());
    assert.deepEqual([no.status, whyOf(no), await no.text()], [402, "insufficient_funds", "{}"], "x402's own 402");
    assert.deepEqual([...store.kept.keys()].filter((k) => /bare|unsure/.test(k)), []);
  } finally { s.close(); }
});

test("without an id: one that was sent for something else too gets no answer on the chain's word, and hears where to ask", async () => {
  const store = shared(), rail = chain(), s = await boot({ store, rail, settleOk: gone }), t = await boot({ store });
  try {
    const url = `${s.base}/signal/BTC-USDT`, header = await pay(url, privateKeyToAccount(generatePrivateKey())), payment = JSON.parse(Buffer.from(header, "base64").toString());
    await get(url, header);
    await (await t.retry.noteSent(payment, payment.accepted)).done(false, "settlement_pending");
    rail.says = { state: "landed", tx: tx9 };
    const no = await get(url, header), body = await no.json();
    assert.deepEqual([no.status, body.code, body.transaction, body.retention], [409, "payment_landed", tx9, NO_ID]);
    assert.match(body.error, /^This payment went through .* frits@fizzl.eu with that transaction\.$/);
  } finally { s.close(); t.close(); }
});

test("a facilitator whose answer can't be read, after the payment was sent: that nobody knows, and not a 502; before it was sent: a 502", async () => {
  for (const id of [null, "pay_0123456789abcdef"]) {
    const s = await boot({ settleOk: () => { throw new FacilitatorResponseError("not JSON"); } }), t = await boot({ onVerify: async () => { throw new FacilitatorResponseError("not JSON"); } });
    try {
      const url = (x) => `${x.base}/signal/BTC-USDT`, sign = (x) => pay(url(x), privateKeyToAccount(generatePrivateKey()), id);
      assert.deepEqual(await heardOf(await get(url(s), await sign(s))), SAME);
      assert.equal((await get(url(t), await sign(t))).status, 502);
    } finally { s.close(); t.close(); }
  }
});

test("a store that hangs while nobody says how a payment ended: this process still knows, and the buyer hears it in time", async () => {
  let hangs = false;
  const inner = shared(), rail = chain(), never = new Promise(() => {}), alive = setInterval(() => {}, 1000);
  const store = Object.fromEntries(Object.entries(inner).map(([k, f]) => [k, typeof f === "function" ? (...a) => (hangs ? never : f(...a)) : f]));
  const s = await boot({ store, rail, lookMs: 100, settleOk: () => { hangs = true; return gone(); } });
  try {
    const url = `${s.base}/signal/BTC-USDT`, header = await pay(url, privateKeyToAccount(generatePrivateKey())), from = Date.now();
    assert.deepEqual(await heardOf(await get(url, header)), SAME);
    assert.ok(Date.now() - from < 3000);
    hangs = false;
    rail.says = { state: "landed", tx: tx9 };
    assert.equal((await get(url, header)).status, 200);
  } finally { clearInterval(alive); s.close(); }
});

test("a payment that landed without a word, and that the chain has when it is sent again: refused in other words later, still no new one", async () => {
  let refuses = null;
  const store = shared(), start = () => boot({ store, reason: "invalid_exact_evm_nonce_already_used", settleOk: () => false, onVerify: async () => refuses && { isValid: false, invalidReason: refuses } });
  const s = await start(), t = await start();
  try {
    const url = `${s.base}/signal/BTC-USDT`, header = await pay(url, privateKeyToAccount(generatePrivateKey())), over = JSON.parse(Buffer.from(await pay(url, privateKeyToAccount(generatePrivateKey())), "base64").toString());
    const first = await get(url, header);
    assert.deepEqual([first.status, (await first.json()).reason], [409, "used_on_chain"]);
    await (await s.retry.noteSent(over, over.accepted)).done(false, "invalid_exact_evm_nonce_already_used");
    refuses = "invalid_exact_evm_payload_authorization_valid_before";
    for (const at of [s, t]) {
      const no = await get(`${at.base}/signal/BTC-USDT`, header);
      assert.deepEqual([no.status, (await no.json()).reason, no.headers.get("payment-required")], [409, "settlement_unclear", null]);
      assert.equal((await at.retry.refusalOf(over, { why: refuses })).says.reason, "settlement_unclear", "and over MPP");
    }
  } finally { s.close(); t.close(); }
});

test("that nobody knows how a payment ended is written down before another request can have it, and read after who has it", { timeout: 20_000 }, async () => {
  const inner = shared(), told = [];
  let look = null, looked = null, hangs = false, asksHang = false;
  const store = {
    ...inner,
    put: async (name, ...rest) => {
      if (hangs) return new Promise(() => {});
      if (name.startsWith("unsure-payment")) { await new Promise((r) => setTimeout(r, 50)); told.push("written down"); }
      return inner.put(name, ...rest);
    },
    replace: async (name, is, next) => { if (!next && name.startsWith("payment-lock")) told.push("let go"); return inner.replace(name, is, next); },
    get: async (name) => { if (asksHang && name.startsWith("unsure-payment")) return new Promise(() => {}); if (look && name.startsWith("payment-lock")) { looked(); await look; } return inner.get(name); },
  };
  const start = () => boot({ store, lookMs: 400, settleOk: () => false, reason: "settlement_pending" });
  const s = await start(), t = await start();
  const alive = setInterval(() => {}, 1000);
  try {
    const url = `${s.base}/signal/BTC-USDT`, sign = async () => JSON.parse(Buffer.from(await pay(url, privateKeyToAccount(generatePrivateKey())), "base64").toString());
    const gone = async () => { for (let i = 0; i < 200 && !told.includes("let go"); i++) await new Promise((r) => setTimeout(r, 10)); return told.splice(0); };
    assert.equal((await get(url, Buffer.from(JSON.stringify(await sign())).toString("base64"))).status, 409);
    assert.deepEqual(await gone(), ["written down", "let go"], "over x402");
    const over = await sign(), hold = await s.retry.noteSent(over, over.accepted);
    // Another service asks who has it, and hears that only when this one is done with it.
    let go;
    const asked = new Promise((r) => { looked = r; });
    look = new Promise((r) => { go = r; });
    const no = t.retry.refusalOf(over, { why: "insufficient_funds" });
    await asked;
    await hold.done(false, "settlement_pending");
    assert.deepEqual(await gone(), ["written down", "let go"], "over MPP");
    go(); look = null;
    assert.equal((await no)?.says.reason, "settlement_unclear");
    // A store that hangs holds nobody up for long.
    const last = await sign(), other = await s.retry.noteSent(last, last.accepted), from = Date.now();
    hangs = true;
    await other.done(false, "settlement_pending");
    assert.ok(Date.now() - from < 5000);
    asksHang = true;
    assert.equal((await s.retry.refusalOf(last, { why: "insufficient_funds" })).says.reason, "settlement_unclear", "its own memory says so");
  } finally { clearInterval(alive); s.close(); t.close(); }
});

test("a payment that says another network than the one it is sent on: an unknown end is remembered of the one it is sent on", async () => {
  const s = await boot({});
  try {
    const paid = JSON.parse(Buffer.from(await pay(`${s.base}/signal/BTC-USDT`, privateKeyToAccount(generatePrivateKey())), "base64").toString()), { accepted } = paid;
    const odd = { ...paid, accepted: { ...accepted, network: "eip155:137" } };
    await (await s.retry.noteSent(odd, accepted)).done(false, "settlement_pending");
    assert.equal((await s.retry.refusalOf(paid, { why: "insufficient_funds" }))?.says.reason, "settlement_unclear");
  } finally { s.close(); }
});

test("the same with a payment id: what the chain says goes first, and one that it says never landed is no reason to keep a buyer from a new one", async () => {
  let clock = Date.now(), refuses = null, reason = "settlement_pending";
  const store = shared(() => clock), id = "pay_0123456789abcdef";
  const start = () => boot({ store, now: () => clock, onVerify: async () => refuses && { isValid: false, invalidReason: refuses }, settleOk: () => false, reason: () => reason });
  const s = await start(), t = await start();
  const heard = async (at, header) => { const res = await get(`${at.base}/signal/BTC-USDT`, header), body = await res.json(); return [res.status, body.code, body.reason, Boolean(res.headers.get("payment-required"))]; };
  try {
    const header = await pay(`${s.base}/signal/BTC-USDT`, privateKeyToAccount(generatePrivateKey()), id);
    assert.deepEqual(await heard(s, header), [409, "payment_unknown", "settlement_unclear", false]);
    refuses = "invalid_exact_evm_payload_authorization_valid_before";
    for (const x of [s, t]) x.rail.says = { state: "open", until: Math.floor(clock / 1000) + 200, check: checked("unused", "held", 0) };
    assert.deepEqual(await heard(t, header), [409, "payment_open", "still_valid", false]);
    // The id is let go after a week, and nobody ever knew: then still no new one.
    const { restart } = { restart: clock };
    clock += 7 * 86_400_000;
    assert.deepEqual(await heard(t, header), [409, "payment_unknown", "settlement_unclear", false]);
    clock = restart;
    t.retry.forgetLooks(); s.retry.forgetLooks();
    for (const x of [s, t]) x.rail.says = { state: "never", check: checked("expired", "free", 70) };
    assert.deepEqual(await heard(s, header), [402, undefined, undefined, true], "it never landed and can't any more");
    refuses = "insufficient_funds";
    const bare = JSON.parse(Buffer.from(header, "base64").toString());
    delete bare.extensions["payment-identifier"];
    const without = Buffer.from(JSON.stringify(bare)).toString("base64");
    for (const at of [s, t]) assert.deepEqual(await heard(at, without), [402, undefined, undefined, true], "also without the id, and at another service");

    // The other service sent it as well, before the chain was asked: what the chain said to this one goes for both.
    refuses = null;
    const two = await pay(`${s.base}/signal/BTC-USDT`, privateKeyToAccount(generatePrivateKey()), "pay_fedcba9876543210"), sent = JSON.parse(Buffer.from(two, "base64").toString());
    assert.deepEqual(await heard(s, two), [409, "payment_unknown", "settlement_unclear", false]);
    await (await t.retry.noteSent(sent, sent.accepted)).done(false, "settlement_pending");
    refuses = "insufficient_funds";
    assert.equal((await t.retry.refusalOf(sent, { why: refuses })).says.reason, "settlement_unclear");
    assert.deepEqual(await heard(s, two), [402, undefined, undefined, true], "it never landed and can't any more");
    for (let i = 0; i < 200 && (await t.retry.refusalOf(sent, { why: refuses })); i++) await new Promise((r) => setTimeout(r, 10));
    assert.equal(await t.retry.refusalOf(sent, { why: refuses }), null);
  } finally { s.close(); t.close(); }
});

test("a payment that was sent twice, and nobody said how that ended: the second time counts as well", async () => {
  const day = 86_400_000, inner = shared(() => clock);
  let clock = Date.now(), down = true;
  const names = (name) => name.startsWith("unsure-payment");
  const store = { ...inner, put: async (name, ...rest) => { if (down && names(name)) throw new Error("down"); return inner.put(name, ...rest); } };
  const start = () => boot({ store, now: () => clock, shareAgainMs: [] });
  const s = await start(), t = await start();
  try {
    const paid = JSON.parse(Buffer.from(await pay(`${s.base}/signal/BTC-USDT`, privateKeyToAccount(generatePrivateKey())), "base64").toString());
    const send = async () => (await s.retry.noteSent(paid, paid.accepted)).done(false, "settlement_pending");
    const says = async (at) => (await at.retry.refusalOf(paid, { why: "insufficient_funds" }))?.says.reason;
    await send();
    assert.deepEqual([await says(s), await says(t)], ["settlement_unclear", undefined], "the store was away");
    down = false;
    await send();
    assert.equal(await says(t), "settlement_unclear", "written down now");
    // One that doesn't say when it runs out is known for a week after the last time.
    delete paid.payload.authorization.validBefore;
    await send();
    clock += 6 * day;
    await send();
    clock += 2 * day;
    for (const at of [s, t]) assert.equal(await says(at), "settlement_unclear");
  } finally { s.close(); t.close(); }
});

test("a store that doesn't take that a payment has an unknown end is told again later; one that is away leaves it to this process", async () => {
  const inner = shared();
  let down = true;
  const names = (name) => name.startsWith("unsure-payment");
  const store = { ...inner, put: async (name, ...rest) => { if (down && names(name)) throw new Error("down"); return inner.put(name, ...rest); }, get: async (name) => { if (down && names(name)) throw new Error("down"); return inner.get(name); } };
  let refuses = null;
  const start = () => boot({ store, shareAgainMs: [20, 20, 20], settleOk: () => false, reason: "settlement_pending", onVerify: async () => refuses && { isValid: false, invalidReason: refuses } });
  const s = await start(), t = await start();
  try {
    const url = `${s.base}/signal/BTC-USDT`, header = await pay(url, privateKeyToAccount(generatePrivateKey()));
    assert.equal((await get(url, header)).status, 409);
    refuses = "insufficient_funds";
    assert.deepEqual([(await get(url, header)).status, (await get(`${t.base}/signal/BTC-USDT`, header)).status], [409, 402]);
    down = false;
    for (let i = 0; i < 200 && ![...inner.kept.keys()].some(names); i++) await new Promise((r) => setTimeout(r, 10));
    assert.equal((await get(`${t.base}/signal/BTC-USDT`, header)).status, 409);
  } finally { s.close(); t.close(); }
});

test("a paid MCP tool: a payment that may have paid already gets the reason as a code, how long that is remembered, and nothing new to sign", async () => {
  const from = 1_800_000_000_000, day = 86_400_000, retention = { ...RETENTION, payment_id_seconds: 0, answer_seconds: 0 };
  let clock = from, refuses = null, settling = async () => {}, settles = true, reason = "insufficient_funds";
  const store = shared(() => clock), told = [];
  const start = () => boot({ store, now: () => clock, onVerify: async () => refuses && { isValid: false, invalidReason: refuses }, onSettle: (p) => settling(p), settleOk: () => settles, reason: () => reason });
  const s = await start(), t = await start();
  const accepts = await s.server.buildPaymentRequirements({ scheme: "exact", price: "$0.01", network: BASE, payTo: PAY_TO });
  const tool = (x) => {
    const run = createPaymentWrapper(x.server, { accepts, resource: { url: "mcp://tool/signal", description: "test" } })(async () => { told.push(1); return { content: [{ type: "text", text: "the answer" }] }; });
    return (payment) => x.retry.overMcp(payment, () => run({}, payment ? { _meta: { "x402/payment": payment } } : {}));
  };
  const [one, two] = [tool(s), tool(t)];
  const asked = await one(undefined);
  assert.deepEqual([asked.isError, asked.structuredContent.accepts, "retention" in asked.structuredContent], [true, accepts, false], "without a payment: what it costs");
  const sign = async (end = clock / 1000 + 300) => {
    const payment = await new x402Client().register(BASE, new ExactEvmClient(privateKeyToAccount(generatePrivateKey()))).createPaymentPayload(asked.structuredContent);
    payment.payload.authorization.validBefore = String(end);
    return payment;
  };
  // What it says, after what goes with every such refusal.
  const says = (out) => {
    const { error, retention: kept, ...rest } = out.structuredContent;
    assert.equal(out.isError, true);
    assert.deepEqual([kept, JSON.parse(out.content[0].text)], [retention, out.structuredContent], "the same as text, for a client that reads that");
    assert.ok(!("accepts" in rest));
    return [error, rest];
  };
  try {
    const paid = await sign();
    assert.equal((await one(paid)).content[0].text, "the answer");
    for (const call of [one, two]) {
      const [error, rest] = says(await call(paid));
      assert.deepEqual(rest, { code: "payment_already_used" });
      assert.match(error, /an answer of this route isn't kept/);
    }

    let go, busy;
    const held = new Promise((r) => { go = r; }), began = new Promise((r) => { busy = r; });
    settling = async () => { busy(); await held; };
    const slow = await sign(), first = one(slow);
    await began;
    assert.deepEqual(says(await two(slow))[1], { code: "payment_in_use", retry_after: 10 });
    go();
    assert.equal((await first).content[0].text, "the answer");

    settling = async () => { throw new Error("timed out"); };
    const lost = await sign(), unclear = { code: "payment_unknown", reason: "settlement_unclear" };
    const [error, rest] = says(await one(lost));
    assert.deepEqual(rest, unclear);
    assert.match(error, /it isn't known whether it went through/);
    settling = async () => {}; settles = false;
    for (reason of ["", "duplicate_settlement", "already_settling", "settle_failed", "settle_failed: busy", "unknown_error: busy", "invalid_exact_evm_failed_to_get_receipt", "invalid_exact_evm_transfer_event_mismatch", "invalid_exact_evm_failed_to_execute_transfer", "settle_exact_svm_block_height_exceeded", "smart_wallet_deployment_failed", "unexpected_settle_error", "invalid_exact_evm_transaction_failed", "invalid_exact_svm_transaction_failed", "transaction_failed", "settlement_failed", "invalid_exact_avm_confirmation_failed", "settle_exact_stellar_transaction_submission_retryable", "post_settlement_transfer_not_confirmed", "unknown_settlement_error", "transaction_failed: Connection closed", "transaction_failed: tesSUCCESS", "transaction_failed: tefPAST_SEQ", "transaction_failed: Transaction failed, temBAD_AMOUNT: Malformed: Bad amount.", "transaction_failed: The latest ledger sequence 12 is greater than the transaction's LastLedgerSequence (11). Preliminary result: tefMAX_LEDGER"]) assert.deepEqual(says(await one(await sign()))[1], unclear, reason);
    reason = "invalid_exact_evm_nonce_already_used";
    assert.deepEqual(says(await one(await sign()))[1], { code: "payment_already_used", reason: "used_on_chain" });
    refuses = reason;
    assert.deepEqual(says(await one(await sign()))[1], { code: "payment_already_used", reason: "used_on_chain" });

    // Refused for good: the buyer may sign a new one, and hears why.
    refuses = null;
    for (reason of ["transaction_failed: tecPATH_DRY", "invalid_exact_svm_payload_unknown_instruction", "invalid_exact_evm_network_mismatch", "invalid_exact_evm_transaction_simulation_failed", "settle_exact_failed_onchain", "insufficient_funds"]) {
      const failed = await one(await sign());
      assert.deepEqual([failed.isError, failed.structuredContent.accepts, failed.structuredContent.error, failed.structuredContent.code], [true, accepts, `Payment settlement failed: ${reason}`, undefined]);
      assert.deepEqual(JSON.parse(failed.content[0].text), failed.structuredContent);
    }
    settling = async () => { throw Object.assign(new Error("no"), { errorReason: "insufficient_funds" }); };
    const thrown = await one(await sign());
    assert.deepEqual([thrown.structuredContent.accepts, thrown.structuredContent.error], [accepts, "Payment settlement failed: insufficient_funds"], "also when the facilitator's no was thrown, which the library loses");
    settling = async () => {};
    refuses = "insufficient_funds";
    const no = await one(await sign());
    assert.deepEqual([no.isError, no.structuredContent.accepts, no.structuredContent.error], [true, accepts, "insufficient_funds"]);
    refuses = null; settles = true;
    assert.equal((await one(lost)).content[0].text, "the answer", "one that nobody knew the end of may be sent again");
    const odd = await sign();
    odd.payload.authorization.nonce = "0x1";
    const unread = (await one(odd)).structuredContent;
    assert.deepEqual([unread.accepts, unread.error], [accepts, "Payment settlement failed: invalid_payload"]);

    const times = told.length;
    clock = from + 300_000 + 7 * day;
    for (const call of [one, two]) for (const payment of [paid, await sign(from / 1000 + 300)]) assert.deepEqual(says(await call(payment))[1], { code: "payment_unknown", reason: "retention_expired" });
    assert.equal(told.length, times, "before any work");
  } finally { s.close(); t.close(); }
});

test("a paid MCP tool: a facilitator that refuses with an HTTP error, or gives no answer: the reason stays, as over HTTP", async () => {
  let fault;
  const lines = [];
  const s = await boot({ onVerify: async () => { throw fault; }, log: { warn: (line) => lines.push(line) } });
  const accepts = await s.server.buildPaymentRequirements({ scheme: "exact", price: "$0.01", network: BASE, payTo: PAY_TO });
  const run = createPaymentWrapper(s.server, { accepts, resource: { url: "mcp://tool/signal", description: "test" } })(async () => { throw new Error("no work for a payment that isn't valid"); });
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const both = async () => {
      const header = await pay(url, privateKeyToAccount(generatePrivateKey())), payment = JSON.parse(Buffer.from(header, "base64").toString());
      return [await get(url, header), (await s.retry.overMcp(payment, () => run({}, { _meta: { "x402/payment": payment } }))).structuredContent];
    };
    for (const why of ["invalid_exact_evm_payload_authorization_valid_before: valid before expired: 1", "Facilitator verify failed (503): busy"]) {
      fault = new Error(why);
      const [http, says] = await both();
      const offer = JSON.parse(Buffer.from(http.headers.get("payment-required"), "base64").toString());
      assert.deepEqual([http.status, offer.error, says.error, says.accepts], [402, why, why, accepts]);
    }
    for (const [why, code, reason] of [["invalid_exact_evm_nonce_already_used", "payment_already_used", "used_on_chain"], ["permit2_invalid_nonce", "payment_already_used", "used_on_chain"], ["duplicate_settlement", "payment_unknown", "settlement_unclear"], ["already_settling", "payment_unknown", "settlement_unclear"]]) for (const words of ["", ": in the facilitator's own words"]) {
      fault = new Error(why + words);
      const [http, says] = await both(), no = await http.json();
      assert.deepEqual([http.status, no.code, no.reason, says.code, says.reason, "accepts" in says], [409, code, reason, code, reason, false], why + words);
    }
    fault = new FacilitatorResponseError("not JSON");
    lines.length = 0;
    assert.deepEqual((([no, over]) => [no.status, over.error])(await both()), [502, "not JSON"], "over HTTP that stays x402's own answer");
    assert.deepEqual(lines, ["[retry] a payment over MCP could not be checked: \"not JSON\""], "a facilitator in trouble can be seen in the log");
    fault = new VerifyError(400, { isValid: false, invalidReason: "insufficient_funds" });
    assert.equal((await both())[1].error, "insufficient_funds");
    assert.equal(lines.length, 1, "a payment that is refused is no trouble");
    fault = new VerifyError(500, { isValid: false, invalidReason: "unexpected_verify_error", invalidMessage: "HTTP request\nfailed" });
    assert.equal((await both())[1].error, "unexpected_verify_error: HTTP request\nfailed");
    assert.equal(lines[1], "[retry] a payment over MCP could not be checked: \"unexpected_verify_error: HTTP request\\nfailed\"");
    assert.equal(s.counts().served, 0);
  } finally { s.close(); }
});

test("a used payment on a route that costs nothing changes nothing there, and one that can't be read gets its 402", async () => {
  const s = await boot({ store: shared() });
  try {
    const url = `${s.base}/signal/BTC-USDT`, buyer = privateKeyToAccount(generatePrivateKey());
    const header = await pay(url, buyer);
    assert.equal((await get(url, header)).status, 200);
    assert.deepEqual([(await get(url, header)).status, (await get(`${s.base}/free`, header)).status, (await get(`${s.base}/nowhere`, header)).status], [409, 200, 404]);
    for (const id of [null, "pay_0123456789abcdef"]) {
      const odd = JSON.parse(Buffer.from(await pay(url, buyer, id), "base64").toString());
      odd.accepted.network = { toString: 1, valueOf: 1 };
      const asked = Buffer.from(JSON.stringify(odd)).toString("base64");
      assert.deepEqual([(await get(url, asked)).status, (await get(`${s.base}/free`, asked)).status], [402, 200]);
    }
  } finally { s.close(); }
});

test("the same over MCP, that has no status: the reason says so", async () => {
  const store = shared();
  const s = await boot({ store }), t = await boot({ store });
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const payment = JSON.parse(Buffer.from(await pay(url, privateKeyToAccount(generatePrivateKey())), "base64").toString());
    const tool = (x) => x.server.verifyPayment(payment, payment.accepted, {}, { toolName: "signal" });
    assert.equal((await tool(s)).isValid, true);
    assert.equal((await s.server.settlePayment(payment, payment.accepted)).success, true);
    for (const x of [s, t]) {
      const { isValid, invalidReason, invalidMessage } = await tool(x);
      assert.deepEqual([isValid, invalidReason], [false, "payment_already_used"]);
      assert.match(invalidMessage, /already went through/);
    }
    store.get = async () => { throw new Error("down"); };
    const u = await boot({ store });
    try { assert.equal((await tool(u)).isValid, true, "nobody can say: whether it is sent is decided later"); } finally { u.close(); }
  } finally { s.close(); t.close(); }
});

test("a payment that gave its answer on the chain's word is known as used too, also with another id or none", async () => {
  const store = shared(), rail = chain();
  const s = await boot({ store, rail, onSettle: async () => { throw new Error("timed out"); } });
  const t = await boot({ store });
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const header = await pay(url, privateKeyToAccount(generatePrivateKey()), "pay_0123456789abcdef");
    assert.equal((await get(url, header)).status, 409);
    rail.says = { state: "landed", tx: "0xabc" };
    s.retry.forgetLooks();
    assert.equal((await get(url, header)).status, 200);
    const p = JSON.parse(Buffer.from(header, "base64").toString());
    delete p.extensions["payment-identifier"].info.id;
    for (const x of [s, t]) {
      const { served } = x.counts();
      const no = await get(`${x.base}/signal/BTC-USDT`, Buffer.from(JSON.stringify(p)).toString("base64"));
      assert.deepEqual([no.status, (await no.json()).code, x.counts()], [409, "payment_already_used", { settled: 0, served }], "before any work");
    }
  } finally { s.close(); t.close(); }
});

test("the same for a payment that can be sent for some days: known as used until a week after its end", async () => {
  const day = 86_400_000, from = 1_800_000_000_000;
  let clock = from;
  const now = () => clock, store = shared(now), rail = chain();
  const s = await boot({ store, rail, now, onSettle: async () => { throw new Error("timed out"); } });
  let later = null;
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const header = await pay(url, privateKeyToAccount(generatePrivateKey()), "pay_0123456789abcdef", (from + 3 * day) / 1000);
    assert.equal((await get(url, header)).status, 409);
    rail.says = { state: "landed", tx: "0xabc" };
    s.retry.forgetLooks();
    assert.equal((await get(url, header)).status, 200);
    clock = from + 10 * day - 1;
    later = await boot({ store, now });
    const p = JSON.parse(Buffer.from(header, "base64").toString());
    delete p.extensions["payment-identifier"].info.id;
    const no = await get(`${later.base}/signal/ETH-USDT`, Buffer.from(JSON.stringify(p)).toString("base64"));
    assert.deepEqual([no.status, (await no.json()).code, later.counts()], [409, "payment_already_used", { settled: 0, served: 0 }]);
  } finally { s.close(); later?.close(); }
});

test("a payment known as used stays so when the store goes away right after", async () => {
  const store = shared(), s = await boot({ store });
  try {
    const header = await pay(`${s.base}/signal/BTC-USDT`, privateKeyToAccount(generatePrivateKey()));
    assert.equal((await get(`${s.base}/signal/BTC-USDT`, header)).status, 200);
    const looked = new Set(); // everything can be read once
    const t = await boot({ store: { ...store, get: async (k) => { if (looked.has(k)) throw new Error("down"); looked.add(k); return store.get(k); } } });
    try {
      const no = await get(`${t.base}/signal/BTC-USDT`, header);
      assert.deepEqual([no.status, (await no.json()).code, no.headers.get("payment-required"), t.counts().served], [409, "payment_already_used", null, 0]);
    } finally { t.close(); }
  } finally { s.close(); }
});

test("a settlement that failed while another request took the same payment over: that one has it now, so no new payment asked for", async () => {
  // The facilitator's word on it: none, one of its own, or a failure that it gives no reason for.
  const says = { "timed out": {}, "": { settleOk: () => false, reason: "" }, funds: { settleOk: () => false, reason: "funds" } };
  for (const [reason, id] of Object.keys(says).flatMap((r) => [[r, null], [r, "pay_0123456789abcdef"]])) {
    const store = shared();
    let go, busy, failed = false, second = null;
    const held = new Promise((r) => { go = r; }), settling = new Promise((r) => { busy = r; });
    const t = await boot({ store, onSettle: async () => { busy(); await held; } });
    // The other one comes in when the first one's settlement just failed, before its answer goes out.
    const get1 = async (k) => { if (failed && !second) { second = get(`${t.base}/signal/BTC-USDT`, other); await settling; } return store.get(k); };
    const s = await boot({ store: { ...store, get: get1 }, ...says[reason], onSettle: async () => { failed = true; if (reason === "timed out") throw new Error(reason); } });
    let other;
    try {
      const url = `${s.base}/signal/BTC-USDT`, header = await pay(url, privateKeyToAccount(generatePrivateKey()), id);
      const p = JSON.parse(Buffer.from(header, "base64").toString());
      if (id) p.extensions["payment-identifier"].info.id = "pay_fedcba9876543210";
      other = Buffer.from(JSON.stringify(p)).toString("base64");
      const first = await get(url, header);
      const no = await first.json();
      assert.deepEqual([first.status, whyOf(first), no.code], [409, reason, "payment_in_use"]);
      // It did go out for this request: so it doesn't say that it wasn't sent, or what it cost.
      assert.match(no.error, /for this request failed, or it isn't known how that ended/);
      assert.doesNotMatch(no.error, /not sent|charged/);
      go();
      assert.deepEqual([(await second).status, s.counts().settled, t.counts().settled], [200, 0, 1]);
    } finally { go(); s.close(); t.close(); }
    // Alone it says that nobody knows, with the facilitator's reason next to it, and may be sent again.
    const u = await boot({ store: shared(), onSettle: async () => { throw new Error("timed out"); } });
    try {
      const url = `${u.base}/signal/BTC-USDT`, no = await get(url, await pay(url, privateKeyToAccount(generatePrivateKey()), id));
      assert.deepEqual([no.status, whyOf(no), no.headers.get("retry-after"), (await no.json()).reason], [409, "timed out", "10", "settlement_unclear"]);
    } finally { u.close(); }
  }
});

// A route whose 402 is MPP's for who brings an MPP credential (no header of x402), and x402's for anyone else.
const eitherWay = async (use) => {
  const app = express();
  app.use(use);
  app.use((req, res) => (req.get("authorization") ? res.status(402).set("www-authenticate", 'Payment realm="t"').json({ mpp: true })
    : res.status(402).set("payment-required", Buffer.from(JSON.stringify({ x402Version: 2, error: "nonce_already_used" })).toString("base64")).json({})));
  const http = await new Promise((ok) => { const h = app.listen(0, "127.0.0.1", () => ok(h)); });
  return { url: `http://127.0.0.1:${http.address().port}/signal/BTC-USDT`, close: () => http.close() };
};

test("where answers aren't kept, a used payment is told so", async () => {
  const s = await boot(), pack = await eitherWay(s.retry.refusals);
  try {
    const url = `${s.base}/signal/BTC-USDT`, header = await pay(url, privateKeyToAccount(generatePrivateKey()));
    assert.equal((await get(url, header)).status, 200);
    const no = await get(pack.url, header), { code, error } = await no.json();
    assert.deepEqual([no.status, code, no.headers.get("x-payment-retention")], [409, "payment_already_used", KEPT_LESS]);
    assert.equal((await get(pack.url, "x")).headers.get("x-payment-retention"), null, "a header that is no payment");
    assert.match(error, /an answer of this route isn't kept/);
    assert.doesNotMatch((await (await get(`${s.base}/signal/ETH-USDT`, header)).json()).error, /isn't kept/, "where they are");
  } finally { s.close(); pack.close(); }
});

test("a used x402 payment next to an MPP credential: MPP's own 402 stays, and where there is no MPP the credential changes nothing", async () => {
  const s = await boot({ rail: null }), auth = { authorization: "Payment abc" };
  const routes = await Promise.all([s.retry.middleware, s.retry.refusals].map(eitherWay));
  try {
    const url = `${s.base}/signal/BTC-USDT`, plain = await pay(url, privateKeyToAccount(generatePrivateKey())), named = withId(plain, "pay_0123456789abcdef");
    assert.equal((await get(url, plain)).status, 200);
    for (const header of [plain, named]) {
      for (const r of routes) {
        const [both, alone] = [await fetch(r.url, { headers: { "payment-signature": header, ...auth } }), await get(r.url, header)];
        assert.deepEqual([both.status, both.headers.get("www-authenticate"), await both.json()], [402, 'Payment realm="t"', { mpp: true }]);
        assert.deepEqual([alone.status, (await alone.json()).code, alone.headers.get("payment-required")], [409, "payment_already_used", null]);
      }
      const here = await fetch(`${s.base}/signal/ETH-USDT`, { headers: { "payment-signature": header, ...auth } });
      assert.deepEqual([here.status, (await here.json()).code, here.headers.get("payment-required")], [409, "payment_already_used", null], "a route without MPP");
    }
  } finally { s.close(); routes.forEach((r) => r.close()); }
});

test("a payment another request is using, refused by the facilitator with its own reason: a 409 next to an MPP credential too, where there is no MPP", async () => {
  for (const id of [null, "pay_0123456789abcdef"]) {
    const store = shared(), elsewhere = createPaymentLock({ store });
    const s = await boot({ store, onVerify: async () => ({ isValid: false, invalidReason: "invalid_exact_evm_nonce_already_used" }) });
    try {
      const url = `${s.base}/signal/BTC-USDT`, header = await pay(url, privateKeyToAccount(generatePrivateKey()), id);
      assert.equal((await elsewhere.take(keyOf(JSON.parse(Buffer.from(header, "base64").toString())))).refused, null);
      const no = await fetch(url, { headers: { "payment-signature": header, authorization: "Payment abc" } });
      assert.deepEqual([no.status, (await no.json()).code, no.headers.get("retry-after"), no.headers.get("payment-required")], [409, "payment_in_use", "10", null]);
    } finally { s.close(); }
  }
});

test("a store that hangs doesn't hold a new payment up for long", async () => {
  const store = { ...shared(), get: () => new Promise(() => {}) };
  const s = await boot({ store, lookMs: 100 });
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const header = await pay(url, privateKeyToAccount(generatePrivateKey()));
    const from = Date.now();
    assert.equal((await get(url, header)).status, 200);
    assert.ok(Date.now() - from < 1500);
  } finally { s.close(); }
});

test("one payment sent twice at the same moment, with one id, over HTTP and for something else (a paid MCP tool): one answer", async () => {
  for (const httpFirst of [true, false]) {
    const store = shared();
    const spent = new Set();
    const s = await boot({ store, reason: "invalid_exact_evm_nonce_already_used", settleOk: (p) => { const { nonce } = p.payload.authorization; return !spent.has(nonce) && Boolean(spent.add(nonce)); } });
    try {
      const url = `${s.base}/signal/BTC-USDT`;
      const header = await pay(url, privateKeyToAccount(generatePrivateKey()), "pay_0123456789abcdef");
      const payment = JSON.parse(Buffer.from(header, "base64").toString());
      // The other one comes in while the first one's hook waits for the store.
      const { claim } = store;
      let tool = null;
      const settleTool = () => { tool = true; tool = s.server.settlePayment(payment, payment.accepted).catch((err) => ({ success: false, why: err.errorReason })); };
      if (httpFirst) store.claim = async (...a) => { if (!tool) { settleTool(); await new Promise((r) => setTimeout(r, 20)); } return claim(...a); };
      else store.get = async (k) => { if (k.includes("GET ") && !tool) settleTool(); return store.kept.get(k) ?? null; };
      let sent = 0;
      s.server.onBeforeSettle(async () => { sent++; });
      const http = await get(url, header);
      const paid = await tool;
      assert.notEqual(http.status === 200, paid.success);
      assert.equal(sent, 1, "sent once");
      s.rail.says = { state: "landed", tx: "0xabc" };
      s.retry.forgetLooks();
      const again = await get(url, header);
      assert.equal(again.status, paid.success ? 409 : 200, `http first: ${httpFirst}`);
      if (paid.success) assert.equal((await again.json()).code, "payment_already_used");
      else assert.deepEqual([(await again.json()).n, paid.why], [1, "payment_in_use"]);
    } finally { s.close(); }
  }
});

test("a payment that went out next to this service, or that the facilitator calls spent, gives no second answer either", async () => {
  const tx = `0x${"ef".repeat(32)}`;
  // Over MPP: the MPP code settles by itself and says so.
  for (const how of ["mpp", "invalid_exact_evm_nonce_already_used", "insufficient_funds"]) for (const restart of [false, true]) {
    const store = shared();
    const s = await boot({ store, settleOk: () => false, reason: how === "mpp" ? "unexpected_settle_error" : how });
    const t = restart ? await boot({ store }) : s;
    try {
      const url = `${s.base}/signal/BTC-USDT`;
      const buyer = privateKeyToAccount(generatePrivateKey());
      const header = await pay(url, buyer, "pay_0123456789abcdef");
      const { payload, accepted } = JSON.parse(Buffer.from(header, "base64").toString());
      assert.equal((await get(url, header)).status, how === "insufficient_funds" ? 402 : 409);
      if (how === "mpp") s.retry.noteSent({ payload }, accepted);
      t.rail.says = { state: "landed", tx };
      const again = await get(`${t.base}/signal/BTC-USDT`, header);
      assert.equal(again.status, 409, how);
      assert.match((await again.json()).error, /may also have been sent for something else/);
    } finally { s.close(); if (t !== s) t.close(); }
  }
});

test("the same payment again before the first one landed: it is not sent or worked for twice, and its answer is there once it lands", async () => {
  let sent = 0;
  const s = await boot({ onSettle: async () => { sent++; throw new Error("timed out"); } });
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const header = await pay(url, privateKeyToAccount(generatePrivateKey()), "pay_0123456789abcdef");
    assert.equal((await get(url, header)).status, 409);
    assert.equal((await (await get(url, header)).json()).code, "payment_open");
    s.rail.says = { state: "landed", tx: "0xabc" };
    s.retry.forgetLooks();
    const again = await get(url, header);
    assert.equal(again.status, 200);
    assert.deepEqual(await again.json(), { pair: "BTC-USDT", n: 1 });
    assert.deepEqual([sent, s.counts().served], [1, 1]);
  } finally { s.close(); }
});

// Two processes next to each other, as while a new version goes live. Both have read the store before either writes.
const twins = async (store, options = {}) => {
  let reached = 0, go;
  const both = new Promise((r) => { go = r; });
  return Promise.all([1, 2].map(() => boot({ store, onServe: async () => { if (++reached >= 2) go(); await both; }, ...options })));
};

test("two processes at once, with one payment or two for the same id: one is sent, and only the run that sent it has an answer to give", async () => {
  for (const payments of [1, 2]) {
    const store = shared();
    let down = true;
    const s = await twins(store, { onSettle: async () => { if (down) throw new Error("timed out"); } });
    try {
      const url = (x) => `${x.base}/signal/BTC-USDT`;
      const buyer = privateKeyToAccount(generatePrivateKey());
      const one = await pay(url(s[0]), buyer, "pay_0123456789abcdef");
      const two = payments === 1 ? one : await pay(url(s[1]), buyer, "pay_0123456789abcdef");
      const got = await Promise.all([get(url(s[0]), one), get(url(s[1]), two)]);
      assert.deepEqual(got.map((r) => r.status).sort(), [409, 409]);
      const reasons = got.map((r) => r.headers.get("payment-response")).filter(Boolean).map((h) => JSON.parse(Buffer.from(h, "base64").toString()).errorReason);
      assert.equal(reasons.filter((r) => /^payment_(id_)?in_use$/.test(r)).length, 1, "one of the two was not sent");
      assert.equal([...store.kept.keys()].filter((k) => k.startsWith("unpaid ")).length, 1, "and left no answer behind");
      for (const x of s) { x.rail.says = { state: "landed", tx: "0xabc" }; x.retry.forgetLooks(); }
      const answers = await Promise.all(s.map(async (x) => (await get(url(x), one)).json()));
      assert.deepEqual(answers[0], { pair: "BTC-USDT", n: 1 });
      assert.deepEqual(answers[1], answers[0]);
      if (payments === 1) continue;
      // The payment that was not sent is still the buyer's: it pays for something else.
      const lost = JSON.parse(Buffer.from(got.findIndex((r) => whyOf(r) === "payment_id_in_use") ? two : one, "base64").toString());
      delete lost.extensions["payment-identifier"].info.id;
      down = false;
      assert.equal((await get(`${s[0].base}/signal/ETH-USDT`, Buffer.from(JSON.stringify(lost)).toString("base64"))).status, 200);
    } finally { s.forEach((x) => x.close()); }
  }
});

test("a payment that something else stops right before it is sent is free again", async () => {
  const s = await boot();
  let stop = true;
  s.server.onBeforeSettle(async () => (stop ? { abort: true, reason: "not_now", message: "Not now." } : undefined));
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const header = await pay(url, privateKeyToAccount(generatePrivateKey()));
    const no = await get(url, header);
    assert.deepEqual([no.status, whyOf(no)], [402, "not_now"]);
    stop = false;
    assert.equal((await get(url, header)).status, 200);
  } finally { s.close(); }
});

test("the store's answer to the first word about an id gets lost, or never came: it is asked once more, and one payment is sent", async () => {
  for (const written of [false, true]) {
    const store = shared(), buyer = privateKeyToAccount(generatePrivateKey()), id = "pay_0123456789abcdef";
    let failed = 0, other = async () => {};
    const flaky = { ...store, claim: async (k, ...rest) => {
      if (!k.startsWith("id-use") || failed++) return store.claim(k, ...rest);
      if (written) await store.claim(k, ...rest);
      await other(); // the other process buys with this id just then
      throw new Error("reset");
    } };
    const [a, b] = await Promise.all([boot({ store: flaky }), boot({ store })]);
    const send = async (x) => { const url = `${x.base}/signal/BTC-USDT`; return get(url, await pay(url, buyer, id)); };
    try {
      let theirs = null;
      other = async () => { theirs = await send(b); };
      const mine = await send(a);
      assert.ok(failed >= 2, "asked again");
      assert.deepEqual([mine.status, theirs.status], written ? [200, 409] : [409, 200]);
      assert.equal(a.counts().settled + b.counts().settled, 1);
      const answers = [];
      for (const x of [a, b]) { const r = await send(x); answers.push([r.status, await r.json()]); }
      assert.deepEqual(answers, [[200, await (written ? mine : theirs).json()], [200, answers[0][1]]], "both have its answer");
      assert.equal(a.counts().settled + b.counts().settled, 1);
    } finally { a.close(); b.close(); }
  }
});

test("two processes at once after a payment that never landed: only one of them sends the next", async () => {
  const store = shared();
  const buyer = privateKeyToAccount(generatePrivateKey());
  const id = "pay_0123456789abcdef";
  const first = await boot({ store, settleOk: () => false });
  try { assert.equal((await get(`${first.base}/signal/BTC-USDT`, await pay(`${first.base}/signal/BTC-USDT`, buyer, id))).status, 402); } finally { first.close(); }
  const s = await twins(store, { rail: chain({ state: "never", check: checked("expired", "free", 70) }) });
  try {
    const got = await Promise.all(s.map(async (x) => get(`${x.base}/signal/BTC-USDT`, await pay(`${x.base}/signal/BTC-USDT`, buyer, id))));
    assert.deepEqual(got.map((r) => r.status).sort(), [200, 409]);
    for (const r of got) assert.equal(r.headers.get("x-payment-id-check"), r.status === 200 ? field("expired", "free", 70) : null, "the other one has the id now");
    assert.equal(s[0].counts().settled + s[1].counts().settled, 1);
    const paid = await got.find((r) => r.status === 200).json();
    for (const x of s) assert.deepEqual(await (await get(`${x.base}/signal/BTC-USDT`, await pay(`${x.base}/signal/BTC-USDT`, buyer, id))).json(), paid);
    assert.equal(s[0].counts().settled + s[1].counts().settled, 1);
  } finally { s.forEach((x) => x.close()); }
});

test("the store's reply gets lost just when an id goes over to its next payment: the id is free again after that one", async () => {
  const store = shared(), { claim } = store, buyer = privateKeyToAccount(generatePrivateKey()), id = "pay_0123456789abcdef";
  let ok = false, lost = 0;
  store.claim = async (k, ...rest) => {
    const there = await claim(k, ...rest);
    if (k.includes(" after ") && !lost++) throw new Error("reset"); // written, but nobody hears it
    return there;
  };
  const s = await twins(store, { settleOk: () => ok, rail: chain({ state: "never" }), onServe: async () => {} });
  const send = async (x) => { const url = `${x.base}/signal/BTC-USDT`; return (await get(url, await pay(url, buyer, id))).status; };
  try {
    assert.equal(await send(s[0]), 402); // it never landed,
    assert.equal(await send(s[0]), 402); // and neither did the one after it
    assert.equal(lost, 2);
    ok = true;
    assert.deepEqual([await send(s[1]), await send(s[0])], [200, 200]);
    assert.equal(s[0].counts().settled + s[1].counts().settled, 1);
  } finally { s.forEach((x) => x.close()); }
});

test("the same payment and id used for a paid MCP tool while the HTTP request is still being worked on: one answer", async () => {
  // As a request of its own, and from within this one.
  for (const within of [false, true]) {
    const run = within ? (f) => f() : (f) => outside.runInAsyncScope(f);
    const spent = new Set();
    let tool = null, payment;
    const s = await boot({
      store: shared(), reason: "invalid_exact_evm_nonce_already_used", settleOk: (p) => { const { nonce } = p.payload.authorization; return !spent.has(nonce) && Boolean(spent.add(nonce)); },
      onServe: async () => { tool ??= await run(() => s.server.settlePayment(payment, payment.accepted)); },
    });
    try {
      const url = `${s.base}/signal/BTC-USDT`;
      const header = await pay(url, privateKeyToAccount(generatePrivateKey()), "pay_0123456789abcdef");
      payment = JSON.parse(Buffer.from(header, "base64").toString());
      const first = await get(url, header);
      assert.deepEqual([first.status, whyOf(first), tool.success], [409, "payment_already_used", true]);
      s.rail.says = { state: "landed", tx: "0xabc" };
      const again = await get(url, header);
      // From within, the tool's payment counts as this request's own; it had its answer all the same.
      assert.deepEqual([again.status, (await again.json()).code], [409, within ? "payment_landed" : "payment_already_used"]);
    } finally { s.close(); }
  }
});

test("a payment is not sent for something else while this one is being written down, so this one has its answer", async () => {
  const store = shared();
  const { claim } = store;
  const s = await boot({ store, reason: null, settleOk: () => false, rail: chain({ state: "landed", tx: "0xabc" }) });
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const header = await pay(url, privateKeyToAccount(generatePrivateKey()), "pay_0123456789abcdef");
    const { payload, accepted } = JSON.parse(Buffer.from(header, "base64").toString());
    let noted = null;
    store.claim = async (k, v) => { const was = await claim(k, v); if (k.startsWith("sent-payment")) noted ??= await s.retry.noteSent({ payload }, accepted); return was; };
    assert.equal((await get(url, header)).status, 409);
    assert.deepEqual(noted, { refused: "in_use" });
    assert.equal((await get(url, header)).status, 200);
  } finally { s.close(); }
});

test("two processes, and the second can't write down that it sends the same payment too: it does so later, and there is one answer", async () => {
  const store = shared();
  const s = await boot({ store, onSettle: async () => { throw new Error("timed out"); }, rail: chain({ state: "landed", tx: "0xabc" }) });
  let down = 2;
  const t = await boot({ store: { ...store, put: async (k, v) => { if (k.startsWith("sent-payment") && down-- > 0) throw new Error("down"); return store.put(k, v); } }, shareAgainMs: [5, 10] });
  try {
    const header = await pay(`${s.base}/signal/BTC-USDT`, privateKeyToAccount(generatePrivateKey()), "pay_0123456789abcdef");
    assert.equal((await get(`${s.base}/signal/BTC-USDT`, header)).status, 409);
    const { payload, accepted, x402Version } = JSON.parse(Buffer.from(header, "base64").toString());
    assert.equal((await t.server.settlePayment({ x402Version, payload, accepted }, accepted)).success, true, "a paid MCP tool there");
    while (down > -1) await new Promise((r) => setTimeout(r, 2));
    assert.match((await (await get(`${s.base}/signal/BTC-USDT`, header)).json()).error, /may also have been sent for something else/);
  } finally { s.close(); t.close(); }
});

// A facilitator that broadcast a payment, and saw no receipt in time, says "settlement_pending"; once it is mined, and it is
// asked again, it says "settled" for the same authorization: once.
const slowChain = () => {
  const c = { mined: false, told: false, settled: 0, sent: 0 };
  c.settleOk = () => { c.sent++; if (!c.mined || c.told) return false; c.told = true; return true; };
  return c;
};
for (const [name, two] of [["one process", false], ["two processes", true]]) {
  test(`a payment that gave its answer on the chain's word is not sent again for something else, though the facilitator would call it settled: ${name}`, async () => {
    for (const other of ["another id", "no id", "a paid MCP tool", "over MPP"]) {
      const c = slowChain();
      const store = two ? shared() : null;
      const rail = chain();
      let hold = null, there = null;
      const onServe = async () => { if (hold) { there(); await hold; } };
      const s = await boot({ store, rail, settleOk: c.settleOk, reason: "settlement_pending", onServe });
      const t = two ? await boot({ store, rail, settleOk: c.settleOk, reason: "settlement_pending", onServe }) : s;
      try {
        const btc = `${s.base}/signal/BTC-USDT`;
        const signed = JSON.parse(Buffer.from(await pay(btc, privateKeyToAccount(generatePrivateKey())), "base64").toString());
        const withId = (id) => { const p = structuredClone(signed); if (id) appendPaymentIdentifierToExtensions(p.extensions, id); return Buffer.from(JSON.stringify(p)).toString("base64"); };
        const mine = withId("pay_0123456789abcdef");
        assert.equal((await get(btc, mine)).status, 409, "still on its way");
        // Found valid while it is still on its way, and sent after the first one gave its answer.
        let open, second = null;
        if (other === "another id" || other === "no id") {
          const inHandler = new Promise((r) => { there = r; });
          hold = new Promise((r) => { open = r; });
          second = get(`${t.base}/signal/ETH-USDT`, withId(other === "no id" ? null : "pay_fedcba9876543210"));
          await inHandler;
        }
        hold = null;
        c.mined = true;
        rail.says = { state: "landed", tx: "0xabc" };
        s.retry.forgetLooks();
        const answer = await get(btc, mine);
        assert.equal(answer.status, 200, `${other}: the first one gives its answer`);
        const sent = c.sent;
        if (second) {
          open();
          assert.equal((await second).status, 409, `${other}: the second gives none`);
        } else if (other === "over MPP") assert.deepEqual(await t.retry.noteSent({ payload: signed.payload }, signed.accepted), { refused: "used" });
        else assert.equal((await t.server.settlePayment(signed, signed.accepted).catch((err) => ({ success: false, err }))).success, false);
        assert.equal(c.sent, sent, `${other}: not sent again`);
      } finally { s.close(); if (two) t.close(); }
    }
  });

  test(`the other way round: sent for something else before the first one asks for its answer, so that one gets none: ${name}`, async () => {
    const c = slowChain();
    const store = two ? shared() : null;
    const rail = chain();
    const s = await boot({ store, rail, settleOk: c.settleOk, reason: "settlement_pending" });
    const t = two ? await boot({ store, rail, settleOk: c.settleOk, reason: "settlement_pending" }) : s;
    try {
      const btc = `${s.base}/signal/BTC-USDT`;
      const mine = await pay(btc, privateKeyToAccount(generatePrivateKey()), "pay_0123456789abcdef");
      assert.equal((await get(btc, mine)).status, 409);
      c.mined = true;
      const { payload, accepted, x402Version } = JSON.parse(Buffer.from(mine, "base64").toString());
      assert.equal((await t.server.settlePayment({ x402Version, payload, accepted }, accepted)).success, true);
      rail.says = { state: "landed", tx: "0xabc" };
      s.retry.forgetLooks();
      assert.match((await (await get(btc, mine)).json()).error, /may also have been sent for something else/);
    } finally { s.close(); if (two) t.close(); }
  });
}

test("the store can't say who else sent a payment: no answer yet, and the next time there is one", async () => {
  const store = shared();
  const rail = chain();
  const s = await boot({ store, rail, settleOk: () => false, reason: "settlement_pending" });
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const header = await pay(url, privateKeyToAccount(generatePrivateKey()), "pay_0123456789abcdef");
    assert.equal((await get(url, header)).status, 409);
    rail.says = { state: "landed", tx: "0xabc" };
    s.retry.forgetLooks();
    const { put } = store;
    store.put = async (k, v) => { if (k.startsWith("answered-payment")) throw new Error("down"); return put(k, v); };
    const no = await get(url, header);
    assert.equal(no.status, 409);
    assert.equal(no.headers.get("retry-after"), "30");
    assert.match((await no.json()).error, /can't be looked up just now\. Nothing was charged for this request\. Send the same request again in a minute\.$/);
    store.put = put;
    assert.equal((await get(url, header)).status, 200);
  } finally { s.close(); }
});

test("a store that hangs doesn't hold up a payment over MPP for long", async () => {
  const never = () => new Promise(() => {});
  const s = await boot({ store: { get: never, put: never, claim: never, replace: never, del: never } });
  try {
    const { payload, accepted } = JSON.parse(Buffer.from(await pay(`${s.base}/signal/BTC-USDT`, privateKeyToAccount(generatePrivateKey())), "base64").toString());
    const from = Date.now();
    assert.equal((await s.retry.noteSent({ payload }, accepted)).refused, null);
    assert.ok(Date.now() - from < 5000);
  } finally { s.close(); }
});

test("two processes, and one is just writing down the answer: the other finds it, or asks to wait, and never says that it is gone", { timeout: 20_000 }, async () => {
  const store = shared();
  const rail = chain({ state: "landed", tx: `0x${"1".padStart(64, "0")}` });
  const s = await boot({ store, rail });
  const t = await boot({ store, rail });
  try {
    const url = (x) => `${x.base}/signal/BTC-USDT`;
    const header = await pay(url(s), privateKeyToAccount(generatePrivateKey()), "pay_0123456789abcdef");
    const { put } = store;
    let write, writing;
    const slow = new Promise((r) => { writing = r; });
    store.put = async (k, v, o) => { if (k.startsWith("GET ")) { writing(); await new Promise((r) => { write = r; }); } return put(k, v, o); };
    assert.equal((await get(url(s), header)).status, 200);
    await slow;
    store.put = put;
    // It looks for the answer, and only then the first one writes that down, and that the id is paid.
    const { get: read } = store;
    let paid, looked;
    const done = new Promise((r) => { paid = r; }), nothing = new Promise((r) => { looked = r; });
    store.put = async (k, v, o) => { await put(k, v, o); if (!k.startsWith("GET ")) paid(); };
    store.get = async (k) => {
      if (k.startsWith("GET ")) { const was = await read(k); looked(); return was; }
      await nothing; write(); await done;
      return read(k);
    };
    const other = await get(url(t), header);
    assert.equal(other.status, 200);
    assert.deepEqual(await other.json(), { pair: "BTC-USDT", n: 1 });
  } finally { s.close(); t.close(); }
});

test("an id is only written down as paid once its answer is in the store", { timeout: 20_000 }, async () => {
  const store = shared();
  const order = [];
  const { put, del } = store;
  store.put = async (k, v, o) => { if (k.startsWith("GET ")) await new Promise((r) => setTimeout(r, 20)); order.push(k.split(" ")[0]); return put(k, v, o); };
  store.del = async (k) => { order.push(`del ${k.split(" ")[0]}`); return del(k); };
  const s = await boot({ store });
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    assert.equal((await get(url, await pay(url, privateKeyToAccount(generatePrivateKey()), "pay_0123456789abcdef"))).status, 200);
    while (order.filter((k) => k !== "payment-lock").length < 4) await new Promise((r) => setTimeout(r, 5));
    for (let i; (i = order.indexOf("payment-lock")) >= 0;) order.splice(i, 1); // the payment itself: src/payment-lock.js
    const at = (k) => order.lastIndexOf(k);
    assert.ok(at("GET") > at("unpaid"), order.join());
    assert.equal(order.filter((k) => k !== "unpaid" && k !== "del unpaid" && k !== "GET").length, 1, order.join());
    assert.ok(at("GET") < order.findIndex((k) => k !== "unpaid" && k !== "del unpaid" && k !== "GET"), order.join());
  } finally { s.close(); }
});

test("slow nodes don't hold up a new purchase after a request that failed", { timeout: 20_000 }, async () => {
  const rail = chain();
  let broken = true;
  const s = await boot({ rail, lookMs: 30, onServe: async () => broken && "fail" });
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const buyer = privateKeyToAccount(generatePrivateKey());
    const sign = () => pay(url, buyer, "pay_0123456789abcdef");
    assert.equal((await get(url, await sign())).status, 502);
    broken = false;
    rail.outcome = () => new Promise(() => {});
    assert.equal((await get(url, await sign())).status, 200);
  } finally { s.close(); }
});

test("where the chain can't be asked, the same payment settles the second time: what the route did the first time is handed back", { timeout: 20_000 }, async () => {
  const undone = [];
  let ok = false;
  const store = shared();
  const s = await boot({ store, rail: { describe: () => null, outcome: async () => ({ state: "unknown" }) }, settleOk: () => ok, reason: null, onUnpaid: async ({ work }) => { undone.push(work); } });
  try {
    const url = `${s.base}/signal/WORK`;
    const header = await pay(url, privateKeyToAccount(generatePrivateKey()), "pay_0123456789abcdef");
    assert.equal((await get(url, header)).status, 409);
    assert.equal((await get(url, header)).status, 409);
    assert.deepEqual(undone, [], "nothing is taken back while the first one may still land");
    ok = true;
    assert.equal((await get(url, header)).status, 200);
    while (undone.length < 2) await new Promise((r) => setTimeout(r, 2));
    assert.deepEqual(undone, [{ order: 1 }, { order: 2 }]);
  } finally { s.close(); }
});

test("an id that another process used meanwhile: this one hears it from the store, and sends nothing for it", async () => {
  // failsFirst: this process already knows that its own earlier use is over.
  for (const failsFirst of [true, false]) {
    const store = shared();
    const buyer = privateKeyToAccount(generatePrivateKey());
    const id = "pay_0123456789abcdef";
    let ok = false, broken = false;
    const s = await boot({ store, settleOk: () => ok, rail: chain({ state: "never" }), onServe: async () => broken && "fail" });
    const t = await boot({ store, rail: chain({ state: "never" }) });
    try {
      const buy = async (x) => get(`${x.base}/signal/BTC-USDT`, await pay(`${x.base}/signal/BTC-USDT`, buyer, id));
      assert.equal((await buy(s)).status, 402);
      ok = true;
      if (failsFirst) { broken = true; assert.equal((await buy(s)).status, 502); broken = false; }
      assert.equal((await buy(t)).status, 200);
      for (const k of store.kept.keys()) if (k.startsWith("GET ")) store.kept.delete(k); // the answer is gone after a day
      if (!failsFirst) assert.equal((await buy(s)).status, 409, "found out right before sending");
      const no = await buy(s);
      assert.deepEqual([no.status, (await no.json()).code], [409, "already_paid"]);
      assert.deepEqual([s.counts().settled, t.counts().settled], [0, 1]);
    } finally { s.close(); t.close(); }
  }
});

test("the same where the chain can't be asked (not an EVM network): the payment was sent again by another process, and settled", async () => {
  const store = shared();
  const rail = { describe: () => null, outcome: async () => ({ state: "unknown" }) };
  const s = await boot({ store, rail, settleOk: () => false });
  const t = await boot({ store, rail });
  try {
    const header = await pay(`${s.base}/signal/BTC-USDT`, privateKeyToAccount(generatePrivateKey()), "pay_0123456789abcdef");
    const send = (x) => get(`${x.base}/signal/BTC-USDT`, header);
    assert.equal((await send(s)).status, 402);
    assert.equal((await send(t)).status, 200);
    for (const k of store.kept.keys()) if (k.startsWith("GET ")) store.kept.delete(k);
    for (let i = 0; i < 2; i++) assert.equal((await (await send(s)).json()).code, "already_paid");
  } finally { s.close(); t.close(); }
});

test("the chain can't be asked, and another process is still settling the same payment: it is not sent a second time", async () => {
  const store = shared();
  const rail = { describe: () => null, outcome: async () => ({ state: "unknown" }) };
  let end;
  const s = await boot({ store, rail, onSettle: () => new Promise((r) => { end = r; }) });
  const t = await boot({ store, rail });
  try {
    const header = await pay(`${s.base}/signal/BTC-USDT`, privateKeyToAccount(generatePrivateKey()), "pay_0123456789abcdef");
    const send = (x) => get(`${x.base}/signal/BTC-USDT`, header);
    const first = send(s);
    while (!end) await new Promise((r) => setTimeout(r, 2));
    for (let i = 0; i < 2; i++) {
      const early = await send(t);
      assert.deepEqual([early.status, (await early.json()).code, early.headers.get("retry-after")], [409, "payment_open", "10"]);
    }
    assert.equal(t.counts().served, 0);
    end();
    assert.deepEqual(await (await first).json(), { pair: "BTC-USDT", n: 1 });
    await new Promise((r) => setTimeout(r, 20));
    const later = await send(t);
    assert.deepEqual([later.status, await later.json()], [200, { pair: "BTC-USDT", n: 1 }], "the same answer");
    assert.equal(t.counts().settled, 0);
  } finally { s.close(); t.close(); }
});

test("the same, and nobody told how it ended: once that request is over the payment goes again at once", { timeout: 20_000 }, async () => {
  const store = shared();
  const rail = { describe: () => null, outcome: async () => ({ state: "unknown" }) };
  let end;
  const s = await boot({ store, rail, onSettle: () => new Promise((_, no) => { end = () => no(new Error("timed out")); }) });
  const t = await boot({ store, rail });
  try {
    const header = await pay(`${s.base}/signal/BTC-USDT`, privateKeyToAccount(generatePrivateKey()), "pay_0123456789abcdef");
    const send = (x) => get(`${x.base}/signal/BTC-USDT`, header);
    const first = send(s);
    while (!end) await new Promise((r) => setTimeout(r, 2));
    assert.equal((await send(t)).status, 409);
    end();
    assert.equal((await first).status, 409);
    await new Promise((r) => setTimeout(r, 20));
    assert.equal((await send(t)).status, 200);
    assert.deepEqual(t.counts(), { settled: 1, served: 1 });
  } finally { s.close(); t.close(); }
});

test("the same, but that process stopped: after a while the payment may go again", async () => {
  const store = shared();
  const rail = { describe: () => null, outcome: async () => ({ state: "unknown" }) };
  let stopped = false; // from then on nothing it says arrives
  const its = Object.fromEntries(["get", "put", "claim", "replace", "del"].map((what) => [what, (...args) => (stopped ? new Promise(() => {}) : store[what](...args))]));
  const s = await boot({ store: its, rail, onSettle: () => new Promise(() => {}), settleMs: 150 });
  const t = await boot({ store, rail, settleMs: 150 });
  try {
    const header = await pay(`${s.base}/signal/BTC-USDT`, privateKeyToAccount(generatePrivateKey()), "pay_0123456789abcdef");
    const hangUp = new AbortController();
    const first = fetch(`${s.base}/signal/BTC-USDT`, { headers: { "payment-signature": header }, signal: hangUp.signal }).catch(() => null);
    while (![...store.kept.keys()].some((k) => k.startsWith("unpaid "))) await new Promise((r) => setTimeout(r, 2));
    assert.equal((await get(`${t.base}/signal/BTC-USDT`, header)).status, 409);
    await new Promise((r) => setTimeout(r, 200));
    assert.notEqual((await get(`${t.base}/signal/BTC-USDT`, header)).status, 200, "it only takes long");
    stopped = true;
    await new Promise((r) => setTimeout(r, 200));
    assert.equal((await get(`${t.base}/signal/BTC-USDT`, header)).status, 200);
    hangUp.abort(); await first;
  } finally { s.close(); t.close(); }
});

test("a payment that can't land any more: what the route did for it is handed back once, before the next purchase", async () => {
  const store = shared();
  const undone = [];
  const first = await boot({ store, settleOk: () => false });
  const buyer = privateKeyToAccount(generatePrivateKey());
  const id = "pay_0123456789abcdef";
  try { assert.equal((await get(`${first.base}/signal/WORK`, await pay(`${first.base}/signal/WORK`, buyer, id))).status, 402); } finally { first.close(); }
  const s = await boot({ store, rail: chain({ state: "never" }), onUnpaid: async ({ work }) => { undone.push(work); throw new Error("down"); } });
  try {
    const url = `${s.base}/signal/WORK`;
    assert.equal((await get(url, await pay(url, buyer, id))).status, 200, "also when that fails");
    assert.equal((await get(url, await pay(url, buyer, id))).status, 200);
    assert.deepEqual(undone, [{ order: 1 }]);
    assert.deepEqual([...store.kept.keys()].filter((k) => k.startsWith("unpaid ")), []);
  } finally { s.close(); }
});

test("a facilitator that says no without a reason leaves it to the chain; a store that is down just then: try again", async () => {
  const store = shared();
  const s = await boot({ store, reason: null, settleOk: () => false, rail: chain({ state: "landed", tx: "0xabc" }) });
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const header = await pay(url, privateKeyToAccount(generatePrivateKey()), "pay_0123456789abcdef");
    assert.equal((await get(url, header)).status, 409);
    const { get: read } = store;
    store.get = async () => { throw new Error("down"); };
    const no = await get(url, header);
    assert.equal(no.status, 409);
    assert.match((await no.json()).error, /can't be looked up just now\. .* Send the same request again/);
    store.get = read;
    assert.equal((await get(url, header)).status, 200);
  } finally { s.close(); }
});

test("whatever a buyer writes around the payment, the payment is known again", async () => {
  const id = "pay_0123456789abcdef";
  const change = (header, f) => { const p = JSON.parse(Buffer.from(header, "base64").toString()); f(p); return Buffer.from(JSON.stringify(p)).toString("base64"); };
  // The same payment, without an id, next to something this service can't read.
  for (const junk of [{ submittedTransaction: { hash: { toString: 1 } } }, { submittedTransaction: { hash: "ab" } }, { permit2Authorization: null, transaction: 5 }]) {
    let spent = false;
    const s = await boot({ settleOk: () => !spent && (spent = true) });
    try {
      const url = `${s.base}/signal/BTC-USDT`;
      const header = await pay(url, privateKeyToAccount(generatePrivateKey()), id);
      assert.equal((await get(url, change(header, (p) => { delete p.extensions["payment-identifier"].info.id; Object.assign(p.payload, junk); }))).status, 200);
      s.rail.says = { state: "landed", tx: "0xabc" };
      const no = await get(url, header);
      assert.deepEqual([no.status, (await no.json()).code], [409, "payment_already_used"], JSON.stringify(junk));
      assert.equal(s.counts().settled, 1);
    } finally { s.close(); }
  }
  // An authorization that isn't written as everybody writes it can't be told apart from another one: it is not sent.
  const s = await boot();
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const header = await pay(url, privateKeyToAccount(generatePrivateKey()), id);
    for (const f of [(a) => { a.nonce = [a.nonce]; }, (a) => { a.nonce = a.nonce.slice(0, -2); }, (a) => { a.nonce = { toString: 1 }; }, (a) => { a.from = `${a.from}00`; }]) {
      for (const withId of [true, false]) {
        const odd = change(header, (p) => { f(p.payload.authorization); if (!withId) delete p.extensions["payment-identifier"].info.id; });
        // Twice: a request that can't be read leaves nothing behind that a next one would wait for.
        for (let i = 0; i < 2; i++) {
          const r = await fetch(url, { headers: { "payment-signature": odd }, signal: AbortSignal.timeout(5000) });
          assert.equal(r.status, 402);
          assert.equal(whyOf(r), "invalid_payload");
        }
      }
    }
    const both = await get(url, change(header, (p) => { p.payload.permit2Authorization = {}; }));
    assert.deepEqual([both.status, whyOf(both)], [402, "invalid_payload"], "two authorizations: which one counts would be the facilitator's choice");
    assert.equal(s.counts().settled, 0);
    assert.equal((await get(url, header)).status, 200, "the payment itself is still good");
  } finally { s.close(); }
});

test("a slow look on chain does not free an id that was used again meanwhile", async () => {
  for (const store of [null, shared()]) {
    let mode = "refused", slow = null;
    const s = await boot({ store, onSettle: async () => { if (mode === "lost") throw new Error("timed out"); }, settleOk: () => mode === "ok" });
    try {
      const btc = `${s.base}/signal/BTC-USDT`, eth = `${s.base}/signal/ETH-USDT`;
      const buyer = privateKeyToAccount(generatePrivateKey());
      const id = "pay_0123456789abcdef";
      assert.equal((await get(btc, await pay(btc, buyer, id))).status, 402);
      const { outcome } = s.rail;
      s.rail.outcome = () => new Promise((r) => { slow = () => r({ state: "never" }); });
      const other = get(eth, await pay(eth, buyer, id));
      while (!slow) await new Promise((r) => setTimeout(r, 2));
      // The real retry looks again, hears "never", and sends its payment; nobody says how that ended.
      s.retry.forgetLooks();
      s.rail.outcome = async () => ({ state: "never" });
      mode = "lost";
      await get(btc, await pay(btc, buyer, id));
      s.rail.outcome = outcome;
      s.retry.forgetLooks();
      mode = "ok";
      slow();
      assert.equal((await other).status, 409, "the id is for the second payment now");
      const third = await get(btc, await pay(btc, buyer, id));
      assert.equal((await third.json()).code, "payment_open");
      assert.equal(s.counts().settled, 0);
    } finally { s.close(); }
  }
});

test("the chain is asked once for many requests at once, and not again after a final word", async () => {
  const s = await boot({ settleOk: () => false, rail: chain({ state: "landed", tx: "0xabc" }) });
  try {
    const fail = `${s.base}/signal/FAIL`, btc = `${s.base}/signal/BTC-USDT`;
    const buyer = privateKeyToAccount(generatePrivateKey());
    // Never sent by this server, and it landed all the same.
    assert.equal((await get(fail, await pay(fail, buyer, "pay_0123456789abcdef"))).status, 502);
    const others = await Promise.all(Array.from({ length: 12 }, () => pay(fail, buyer, "pay_0123456789abcdef")));
    for (const r of await Promise.all(others.map((h, i) => get(`${fail}?n=${i}`, h)))) assert.equal(r.status, 409);
    assert.equal((await get(fail, others[0])).status, 409);
    assert.equal(s.rail.asked.length, 1);
    // Sent by this server.
    const header = await pay(btc, buyer, "pay_fedcba9876543210");
    assert.equal((await get(btc, header)).status, 402);
    await Promise.all(Array.from({ length: 12 }, (_, i) => get(`${btc}?n=${i}`, header)));
    assert.equal(s.rail.asked.length, 2);
  } finally { s.close(); }
});

test("a route's own work after payment is done for a payment that only the chain knows of, before the buyer hears of it", async () => {
  const store = shared();
  const done = [];
  let broken = true;
  const onLanded = async (what) => { if (broken) throw new Error("down"); done.push(what); };
  const one = await boot({ store, settleOk: () => false, reason: "unexpected_settle_error" });
  const buyer = privateKeyToAccount(generatePrivateKey());
  const header = await pay(`${one.base}/signal/WORK`, buyer, "pay_0123456789abcdef");
  try { assert.equal((await get(`${one.base}/signal/WORK`, header)).status, 409); } finally { one.close(); }
  const two = await boot({ store, onLanded, rail: chain({ state: "landed", tx: "0xabc" }) });
  try {
    const url = `${two.base}/signal/WORK`;
    const no = await get(url, header);
    assert.equal(no.status, 409);
    assert.match((await no.json()).error, /could not be released just now/);
    broken = false;
    for (let i = 0; i < 2; i++) {
      const r = await get(url, header);
      assert.equal(r.status, 200);
      assert.deepEqual(await r.json(), { pair: "WORK", n: 1 });
    }
    assert.deepEqual(done, [{ work: { order: 1 }, tx: "0xabc", payer: buyer.address.toLowerCase() }], "once");
  } finally { two.close(); }
});

test("a request that failed before its payment was sent frees the id, unless that payment went through all the same", async () => {
  const s = await boot({ rail: chain({ state: "landed", tx: "0xabc" }) });
  try {
    const url = `${s.base}/signal/FAIL`;
    const buyer = privateKeyToAccount(generatePrivateKey());
    const sign = () => pay(url, buyer, "pay_0123456789abcdef");
    const first = await sign();
    assert.equal((await get(url, first)).status, 502);
    assert.equal((await get(url, first)).status, 502, "the same payment: nothing to ask");
    assert.equal(s.rail.asked.length, 0);
    const other = await get(url, await sign());
    assert.equal(other.status, 409);
    assert.deepEqual(await other.json().then((b) => [b.code, b.transaction]), ["payment_landed", "0xabc"]);
    for (const says of [{ state: "open" }, { state: "unknown" }, { state: "never" }]) {
      s.rail.says = says;
      s.retry.forgetLooks();
      assert.equal((await get(url, await sign())).status, 502, `${says.state}: never sent by this server`);
    }
    assert.equal(s.counts().settled, 0);
  } finally { s.close(); }
});

test("the same after an earlier payment that never landed", async () => {
  let broken = false;
  const s = await boot({ settleOk: () => false, rail: chain({ state: "never" }), onServe: async () => broken && "fail" });
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const buyer = privateKeyToAccount(generatePrivateKey());
    const sign = () => pay(url, buyer, "pay_0123456789abcdef");
    assert.equal((await get(url, await sign())).status, 402);
    broken = true;
    assert.equal((await get(url, await sign())).status, 502);
    s.rail.says = { state: "landed", tx: "0xabc" };
    s.retry.forgetLooks();
    const other = await get(url, await sign());
    assert.deepEqual([other.status, (await other.json()).code], [409, "payment_landed"], "that second payment went through");
  } finally { s.close(); }
});

test("the earlier payment was cancelled a moment ago: the id is held until the chain can't take that back, and each answer says where it was read", async () => {
  const until = Math.floor(Date.now() / 1000) + 45;
  const s = await boot({ settleOk: () => false, rail: chain({ state: "open", until, check: checked("cancelled", "pending_finality", 15) }) });
  try {
    const url = `${s.base}/signal/BTC-USDT`, eth = `${s.base}/signal/ETH-USDT`;
    const buyer = privateKeyToAccount(generatePrivateKey());
    const id = "pay_0123456789abcdef";
    const first = await get(url, await pay(url, buyer, id));
    assert.deepEqual([first.status, first.headers.get("x-payment-id-check")], [402, null], "nothing was read for it");
    const held = await get(url, await pay(url, buyer, id));
    const body = await held.json();
    assert.deepEqual([held.status, body.code, body.reason, body.check], [409, "payment_open", "pending_finality", checked("cancelled", "pending_finality", 15)]);
    assert.equal(held.headers.get("x-payment-id-check"), field("cancelled", "pending_finality", 15));
    assert.match(body.error, new RegExp(`did not go through, but its last blocks can still change; that is settled at ${new Date(until * 1000).toISOString()}. Nothing was charged`));
    const other = await get(eth, await pay(eth, buyer, id));
    const no = await other.json();
    assert.deepEqual([other.status, no.code, no.check.verdict, other.headers.get("x-payment-id-check")], [409, "request_mismatch", "pending_finality", field("cancelled", "pending_finality", 15)]);
    assert.deepEqual(s.counts(), { settled: 0, served: 1 });
    s.rail.says = { state: "never", check: checked("cancelled", "free", 61) };
    s.retry.forgetLooks();
    const free = await get(url, await pay(url, buyer, id));
    assert.deepEqual([free.status, free.headers.get("x-payment-id-check")], [402, field("cancelled", "free", 61)], "an ordinary purchase again");
    assert.equal(s.counts().served, 2);
  } finally { s.close(); }
});

test("freed for a request that then failed: the next one with that id is told on what it was freed too", async () => {
  let broken = false, settles = false;
  const s = await boot({ settleOk: () => settles, onServe: async () => (broken ? "fail" : null) });
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const buyer = privateKeyToAccount(generatePrivateKey());
    const ask = async () => get(url, await pay(url, buyer, "pay_0123456789abcdef"));
    assert.equal((await ask()).status, 402);
    s.rail.says = { state: "never", check: checked("expired", "free", 70) };
    broken = settles = true;
    const failed = await ask();
    broken = false;
    const next = await ask();
    for (const [r, status] of [[failed, 502], [next, 200]]) assert.deepEqual([r.status, r.headers.get("x-payment-id-check")], [status, field("expired", "free", 70)]);
  } finally { s.close(); }
});

test("the id is free: the answer names both payments, the one that was read and the one in this request, whichever request hears it", async () => {
  let settles = false;
  const s = await boot({ settleOk: () => settles });
  try {
    const url = `${s.base}/signal/BTC-USDT`, buyer = privateKeyToAccount(generatePrivateKey()), sign = () => pay(url, buyer, "pay_0123456789abcdef");
    const first = await sign();
    assert.equal((await ask(url, first)).status, 402);
    s.rail.outcome = async ({ nonce }) => ({ state: "never", check: { ...checked("expired", "free", 70), nonce } });
    const says = (nonce) => `${field("expired", "free", 70).replace(FIRST, nonceIn(first))}, note="${noteFor("free", "expired", nonceIn(first), 1_799_999_930)}"${nonce ? `, nonce-sent="${nonce}"` : ""}`;
    settles = true;
    const second = await sign(), third = await sign();
    for (const header of [second, third, second]) {
      const r = await ask(url, header);
      assert.deepEqual([r.status, r.headers.get("x-payment-id-check")], [200, says(nonceIn(header))], "each hears its own nonce");
    }
    assert.equal(s.counts().settled, 1, "one payment, one answer");
  } finally { s.close(); }
});

test("the buyer signs the same nonce again with a later end: the note is about the one that ran out, by its own end", async () => {
  // Both under one nonce, so that at most one can go through: the second still can, also when its settling fails here.
  const s = await boot({ settleOk: () => false, reason: "unexpected_settle_error" });
  try {
    const url = `${s.base}/signal/BTC-USDT`, buyer = privateKeyToAccount(generatePrivateKey()), first = await pay(url, buyer, "pay_0123456789abcdef");
    assert.equal((await ask(url, first)).status, 409);
    s.rail.outcome = async ({ nonce, validBefore }) => ({ state: "never", check: { ...checked("expired", "free", 70, validBefore + 70), nonce } });
    const again = JSON.parse(Buffer.from(first, "base64"));
    again.payload.authorization.validBefore = String(endIn(first) + 300);
    const r = await ask(url, Buffer.from(JSON.stringify(again)).toString("base64")), says = r.headers.get("x-payment-id-check");
    assert.equal(r.status, 409);
    assert.ok(says.endsWith(`note="${noteFor("free", "expired", nonceIn(first), endIn(first))}", nonce-sent="${nonceIn(first)}"`), says);
    assert.match(says, new RegExp(`valid-before ${endIn(first)} ran out unused.*also not about one with the same nonce`));
  } finally { s.close(); }
});

test("whatever a buyer writes in his payment, the header repeats nothing but his nonce, and the id isn't stuck after it", { timeout: 60_000 }, async () => {
  // In a payment for a freed id, for one that is held, and for an answer that is kept.
  const odd = [
    ...["0x12", `${FIRST}", verdict="paid`, 7, null, { toString: 1 }].map((nonce) => [(p) => { p.payload.authorization.nonce = nonce; }, null]),
    ...[{ toString: 1 }, "x\r\ny", "\u20ac", 'x",verdict="paid', "9".repeat(9000)].map((asset) => [(p) => { p.accepted.asset = asset; }, FIRST]),
    ...["eip155:8453 a b", { toString: 1 }, 'eip155:1", verdict="paid', null].map((network) => [(p) => { p.accepted.network = network; }, FIRST]),
    [(p) => { p.accepted = null; }, FIRST],
  ];
  let settles;
  const s = await boot({ settleOk: () => settles });
  const url = `${s.base}/signal/BTC-USDT`;
  try {
    for (const [i, [change, nonce]] of odd.entries()) {
      settles = false;
      const buyer = privateKeyToAccount(generatePrivateKey()), id = `pay_0123456789abcd${String(i).padStart(2, "0")}`, first = await pay(url, buyer, id);
      const p = JSON.parse(Buffer.from(first, "base64"));
      p.payload.authorization.nonce = `0x${FIRST.slice(2).toUpperCase()}`;
      change(p);
      const bad = Buffer.from(JSON.stringify(p)).toString("base64"), sent = nonce ? `, nonce-sent="${nonce}"` : "";
      const heard = async (header) => { const r = await ask(url, header); return [r.status, undated(r.headers.get("x-payment-id-check")), await r.text()]; };
      s.rail.says = { state: "open", until: Math.floor(Date.now() / 1000) + 300, check: checked("unused", "held", 0) };
      assert.equal((await ask(url, first)).status, 402);
      s.retry.forgetLooks();
      const [held, is, body] = await heard(bad);
      assert.deepEqual([held, is, JSON.parse(body).check], [409, `${field("unused", "held", 0)}${sent}`, { ...checked("unused", "held", 0), ...(nonce && { nonce_sent: nonce }) }], `held ${i}`);
      s.rail.says = { state: "never", check: checked("expired", "free", 70) };
      s.retry.forgetLooks();
      const [free, then] = await heard(bad);
      assert.equal(then, `${field("expired", "free", 70)}, note="${noteFor("free", "expired", FIRST, 1_799_999_930)}"${sent}`, `free ${i}`);
      assert.ok([400, 402, 409].includes(free), `free ${i}: ${free}`);
      s.retry.forgetLooks();
      settles = true;
      assert.equal((await ask(url, await pay(url, buyer, id))).status, 200, `the id works on ${i}`);
      // The second kind names other terms than the purchase had.
      assert.deepEqual((await heard(bad)).slice(0, 2), nonce ? [409, null] : [200, then], `kept ${i}`);
    }
  } finally { s.close(); }
});

test("equal retries at once hear the same, also the ones that waited", async () => {
  const s = await boot({ settleOk: () => false, rail: chain() });
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const buyer = privateKeyToAccount(generatePrivateKey());
    const header = await pay(url, buyer, "pay_0123456789abcdef");
    await get(url, header);
    s.rail.outcome = async () => { await new Promise((r) => setTimeout(r, 100)); return { state: "open", until: Math.floor(Date.now() / 1000) + 200, check: checked("unused", "held", 0) }; };
    for (const r of await Promise.all([1, 2, 3].map(() => get(url, header)))) assert.deepEqual([r.status, r.headers.get("x-payment-id-check"), (await r.json()).check], [409, field("unused", "held", 0), checked("unused", "held", 0)]);
  } finally { s.close(); }
});

test("a request that waited for one whose payment failed: with a payment that was used already it is refused as that, not asked for a new one", async () => {
  const id = "pay_0123456789abcdef", bad = new Set();
  let go, inside, held = null;
  const nonceOf = (p) => p.payload.authorization.nonce;
  const s = await boot({ onVerify: async (p) => { if (!bad.has(nonceOf(p))) return null; inside(); await held; return { isValid: false, invalidReason: "insufficient_funds" }; } });
  try {
    const url = `${s.base}/signal/BTC-USDT`, buyer = privateKeyToAccount(generatePrivateKey());
    const paid = await pay(url, buyer, "pay_fedcba9876543210"), fails = await pay(url, buyer, id), fresh = await pay(url, buyer, id);
    assert.equal((await get(url, paid)).status, 200);
    bad.add(nonceIn(fails));
    held = new Promise((r) => { go = r; });
    const there = new Promise((r) => { inside = r; });
    const first = get(url, fails);
    await there;
    const waited = [withId(paid, id), fresh, fails].map((h) => get(url, h));
    await new Promise((r) => setTimeout(r, 150)); // they wait by now
    go();
    assert.equal((await first).status, 402);
    const [used, other, same] = await Promise.all(waited);
    assert.deepEqual([used.status, (await used.json()).code, used.headers.get("payment-required")], [409, "payment_already_used", null]);
    for (const r of [other, same]) assert.deepEqual([r.status, Boolean(r.headers.get("payment-required"))], [402, true]);
    assert.deepEqual(s.counts(), { settled: 1, served: 1 });
  } finally { go?.(); s.close(); }
});

test("a request that waited for one whose payment was refused as used: its own payment is another, so it is sent", async () => {
  const id = "pay_0123456789abcdef", store = shared(), read = store.get;
  let gate = null, go;
  store.get = async (k) => { await gate; return read(k); };
  const s = await boot({ store });
  try {
    const url = `${s.base}/signal/BTC-USDT`, buyer = privateKeyToAccount(generatePrivateKey());
    const paid = await pay(url, buyer, "pay_fedcba9876543210"), fresh = await pay(url, buyer, id);
    assert.equal((await get(url, paid)).status, 200);
    gate = new Promise((r) => { go = r; });
    const first = get(url, withId(paid, id));
    await new Promise((r) => setTimeout(r, 100));
    const waited = get(url, fresh);
    await new Promise((r) => setTimeout(r, 100)); // it waits by now
    go();
    const no = await first;
    assert.deepEqual([no.status, (await no.json()).code], [409, "payment_already_used"]);
    assert.equal((await waited).status, 200);
    assert.deepEqual(s.counts(), { settled: 2, served: 2 });
  } finally { go?.(); s.close(); }
});

test("while it is looked up whether a request on other terms may have the id: the first request waits for that, and gets its answer", async () => {
  const id = "pay_0123456789abcdef", store = shared();
  const s = await boot({ store, settleOk: () => { throw new Error("facilitator timed out"); } });
  let go;
  try {
    const url = `${s.base}/signal/BTC-USDT`, header = await pay(url, privateKeyToAccount(generatePrivateKey()), id);
    assert.equal((await get(url, header)).status, 409);
    const rail = chain({ state: "landed", tx: `0x${"cd".repeat(32)}`, check: checked("transferred", "paid", 90) }), outcome = rail.outcome;
    const held = new Promise((r) => { go = r; });
    let asked;
    const there = new Promise((r) => { asked = r; });
    rail.outcome = async (terms) => { asked(); await held; return outcome(terms); };
    const restarted = await boot({ store, rail });
    try {
      const again = `${restarted.base}/signal/BTC-USDT`;
      const other = get(again, alter(header, (p) => { p.accepted.amount = "20000"; }));
      await there;
      const same = get(again, header);
      await new Promise((r) => setTimeout(r, 100));
      go();
      const no = await other, body = await no.json();
      assert.deepEqual([no.status, body.code, body.reason], [409, "request_mismatch", "payment_terms"]);
      const yes = await same;
      assert.deepEqual([yes.status, (await yes.json()).n], [200, 1]);
      assert.deepEqual(restarted.counts(), { settled: 0, served: 0 });
    } finally { restarted.close(); }
  } finally { go?.(); s.close(); }
});

test("the id was freed and bought again: another request with it hears nothing about the payment before that", async () => {
  let settles = false;
  const s = await boot({ settleOk: () => settles });
  try {
    const [btc, eth, sol] = ["BTC", "ETH", "SOL"].map((c) => `${s.base}/signal/${c}-USDT`);
    const buyer = privateKeyToAccount(generatePrivateKey());
    const ask = async (url) => get(url, await pay(url, buyer, "pay_0123456789abcdef"));
    assert.equal((await ask(btc)).status, 402);
    settles = true;
    s.rail.says = { state: "never", check: checked("expired", "free", 70) };
    for (let i = 0; i < 2; i++) {
      const bought = await ask(eth);
      assert.deepEqual([bought.status, bought.headers.get("x-payment-id-check")], [200, field("expired", "free", 70)], "the purchase says on what the id was freed, also when it is asked again");
    }
    const other = await ask(sol);
    assert.deepEqual([other.status, (await other.json()).code, other.headers.get("x-payment-id-check")], [409, "request_mismatch", null]);
  } finally { s.close(); }
});

test("the chain was read, but leaves doubt: the refusal says that, and how long the id is held", async () => {
  const s = await boot({ settleOk: () => false, rail: chain({ state: "unknown", unclear: true }) });
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const buyer = privateKeyToAccount(generatePrivateKey());
    await get(url, await pay(url, buyer, "pay_0123456789abcdef"));
    const r = await get(url, await pay(url, buyer, "pay_0123456789abcdef"));
    const body = await r.json();
    assert.deepEqual([r.status, body.code, body.reason, r.headers.get("retry-after")], [409, "payment_unknown", "chain_unclear", "30"]);
    assert.ok(Date.parse(body.held_until) > Date.now() + 6 * 86_400_000);
    assert.match(body.error, /in a minute\. If this stays, look that payment up/);
  } finally { s.close(); }
});

test("nobody can say how the earlier payment ended: the refusal names that payment, not the one that came now", async () => {
  for (const [says, reason] of [[{ state: "unknown", unclear: true }, "chain_unclear"], [{ state: "unknown" }, "chain_not_read"]]) {
    const store = shared();
    const [s, two] = [await boot({ settleOk: () => false, rail: chain(says), store }), await boot({ rail: chain(says), store })];
    try {
      const buyer = privateKeyToAccount(generatePrivateKey()), id = "pay_0123456789abcdef", url = `${s.base}/signal/BTC-USDT`;
      const first = await pay(url, buyer, id), second = await pay(url, buyer, id);
      assert.notEqual(nonceIn(first), nonceIn(second));
      await get(url, first);
      // The same payment, another one with the same id, and that one at another process.
      for (const [at, header] of [[s, first], [s, second], [two, second]]) {
        const r = await get(`${at.base}/signal/BTC-USDT`, header), body = await r.json();
        assert.deepEqual([r.status, body.reason, body.earlier_payment, r.headers.get("x-payment-id-check")], [409, reason, { network: BASE, asset: USDC, nonce: nonceIn(first), valid_before: endIn(first) }, null]);
        assert.ok(!JSON.stringify(body).toLowerCase().includes(buyer.address.slice(2).toLowerCase()), "the buyer knows his own address");
      }
      assert.equal(two.counts().settled, 0);
    } finally { s.close(); two.close(); }
  }
});

test("a payment that landed without an answer to give: the refusal says where that was read", async () => {
  let settles = false;
  const s = await boot({ settleOk: () => settles, rail: chain({ state: "landed", tx: "0xabc", check: checked("this_payment", "paid", 90) }) });
  try {
    const url = `${s.base}/signal/FAIL`;
    const buyer = privateKeyToAccount(generatePrivateKey());
    assert.equal((await get(url, await pay(url, buyer, "pay_0123456789abcdef"))).status, 502, "its payment was not sent");
    const r = await get(url, await pay(url, buyer, "pay_0123456789abcdef"));
    const body = await r.json();
    assert.deepEqual([r.status, body.code, body.check, r.headers.get("x-payment-id-check")], [409, "payment_landed", checked("this_payment", "paid", 90), field("this_payment", "paid", 90)]);
  } finally { s.close(); }
});

test("still valid: the refusal says so, with where that was read", async () => {
  const s = await boot({ settleOk: () => false, rail: chain({ state: "open", until: Math.floor(Date.now() / 1000) + 200, check: checked("unused", "held", 0) }) });
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const buyer = privateKeyToAccount(generatePrivateKey());
    await get(url, await pay(url, buyer, "pay_0123456789abcdef"));
    const body = await (await get(url, await pay(url, buyer, "pay_0123456789abcdef"))).json();
    assert.deepEqual([body.code, body.reason, body.check.verdict], ["payment_open", "still_valid", "held"]);
    assert.match(body.error, /can still go through until/);
  } finally { s.close(); }
});

test("an answer given on a payment in the chain's last blocks says so, also when it is asked again", async () => {
  const tx = `0x${"ab".repeat(32)}`;
  const s = await boot({ settleOk: () => false, reason: "unexpected_settle_error", rail: chain({ state: "landed", tx, check: checked("this_payment", "paid_provisional", 4) }) });
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const buyer = privateKeyToAccount(generatePrivateKey());
    const header = await pay(url, buyer, "pay_0123456789abcdef");
    assert.equal((await get(url, header)).status, 409);
    for (let i = 0; i < 2; i++) {
      const paid = await get(url, header);
      assert.deepEqual([paid.status, paid.headers.get("x-payment-id-check"), await paid.json()], [200, field("this_payment", "paid_provisional", 4), { pair: "BTC-USDT", n: 1 }]);
    }
    assert.equal(s.rail.asked.length, 1);
  } finally { s.close(); }
});

// A payment that landed though nobody said so, and its answer given while the chain could still take it back: read at `clock`,
// 4 s after it landed. at(ms): the same request again, that much later; its two headers. counts: a store for how often each verdict
// was found before.
async function provisional({ counts = null, ...options } = {}) {
  const from = 1_800_000_000_000, tx = `0x${"ab".repeat(32)}`;
  const s = { clock: from, tx, store: shared(() => s.clock), errors: [], decideBy: from / 1000 - 4 + 60 + 3600 };
  const log = { warn() {}, error: (m) => s.errors.push(m) };
  const evidence = () => (s.evidence = counts && createVerdictEvidence({ store: counts, service: "seller", now: () => s.clock }));
  const process = (more = {}) => boot({ settleOk: () => false, reason: "unexpected_settle_error", store: s.store, now: () => s.clock, log, evidence: evidence(), rail: chain({ state: "landed", tx, check: checked("this_payment", "paid_provisional", 4) }), ...options, ...more });
  s.one = await process();
  const url = `${s.one.base}/signal/BTC-USDT`;
  const header = await pay(url, privateKeyToAccount(generatePrivateKey()), "pay_0123456789abcdef");
  const ask = async (ms, at = s.one) => {
    s.clock = from + ms;
    const res = await get(`${at.base}/signal/BTC-USDT`, header);
    return { status: res.status, n: (await res.json()).n, check: res.headers.get("x-payment-id-check"), recheck: res.headers.get("x-payment-id-recheck") };
  };
  assert.equal((await ask(0)).status, 409);
  return Object.assign(s, { ask, another: process, first: { status: 200, n: 1, check: field("this_payment", "paid_provisional", 4) } });
}

test("an answer on a payment in the chain's last blocks is looked at again once they are settled: the first word stays, the second comes next to it", async () => {
  const time = 1_800_000_070, confirmed = checked("this_payment", "paid", 74, time), gone = checked("expired", "free", 61, time);
  const rest = (check) => field(check.branch, check.verdict, check.observed_seconds, time).replace(/verdict=\w+, /, "");
  for (const [says, second, errors] of [
    [{ state: "landed", tx: "0x1234", check: confirmed }, `verdict=paid_confirmed, ${rest(confirmed)}, transaction="0x1234"`, 0],
    [{ state: "never", check: gone }, `verdict=settlement_vanished, ${rest(gone)}`, 1],
  ]) {
    const s = await provisional();
    try {
      const by = `, decide-by=${s.decideBy}`;
      const pending = { ...s.first, recheck: `verdict=pending${by}` };
      assert.deepEqual(await s.ask(1000), pending);
      s.one.rail.says = says;
      // 4 s of the 60 had gone by, and it must be more; 5 s more for a node that is behind.
      assert.deepEqual(await s.ask(62_999), pending);
      assert.equal(s.one.rail.asked.length, 1, "not asked too early");
      const decided = { ...s.first, recheck: second + by };
      assert.deepEqual(await s.ask(63_001), decided);
      assert.equal(s.errors.length, errors, "somebody should know of an answer that nobody paid for");
      // It is decided once: not asked again, whatever the chain says later, and the same at another process.
      const two = await s.another({ rail: chain({ state: "unknown" }) });
      try {
        s.one.rail.says = two.rail.says;
        for (const at of [s.one, two, two]) assert.deepEqual(await s.ask(5_000_000, at), decided);
        assert.deepEqual([s.one.rail.asked.length, two.rail.asked.length, s.one.counts().served, two.counts().served], [2, 0, 1, 0]);
      } finally { two.close(); }
    } finally { s.one.close(); }
  }
});

// The fields next to a verdict that say how often it was found before. From when that count is (live-as-of) is in
// verdict-evidence.test.js: here it depends on when the counts were last written.
const seen = (count, since = 1_800_000_000) => `, evidence=${count ? "live_observed" : "test_only"}, live-count=${count}, live-scope=seller, verdict-version=1, live-since=${since}`;
const undated = (header) => header?.replace(/, live-as-of=\d+/, "") ?? null;

test("next to each verdict goes how often it was found before: 0 the first time, and the same count when it is asked again", async () => {
  const time = 1_800_000_070, gone = checked("expired", "free", 61, time);
  const rest = field("expired", "free", 61, time).replace(/verdict=\w+, /, "");
  const counts = shared(() => 1_800_000_000_000);
  // Two payments that the chain takes back, one after the other.
  for (const before of [0, 1]) {
    const s = await provisional({ counts });
    try {
      const ask = async (...a) => { const r = await s.ask(...a); return { ...r, check: undated(r.check), recheck: undated(r.recheck) }; };
      const by = `, decide-by=${s.decideBy}`, first = field("this_payment", "paid_provisional", 4) + seen(before);
      assert.deepEqual(await ask(1000), { ...s.first, check: first, recheck: `verdict=pending${seen(before)}${by}` });
      assert.deepEqual(await ask(2000), { ...s.first, check: first, recheck: `verdict=pending${seen(before)}${by}` }, "the same payment doesn't count twice");
      s.one.rail.says = { state: "never", check: gone };
      const decided = { ...s.first, check: first, recheck: `verdict=settlement_vanished, ${rest}${seen(before)}${by}` };
      assert.deepEqual(await ask(63_001), decided);
      await s.evidence.refresh();
      const two = await s.another();
      try {
        s.clock = 1_800_005_000_000; // a long time later, so it has read them again
        await s.evidence.refresh();
        assert.deepEqual(await ask(5_000_000, two), decided, "another process says the same");
      } finally { two.close(); }
    } finally { s.one.close(); }
  }
});

test("a refusal and a purchase say it too, in the header and in the JSON; a count that can't be read is unknown, never 0", async () => {
  const at = 1_800_000_000, store = shared();
  let clock = at, away = false;
  const evidence = createVerdictEvidence({ store: { ...store, get: async (k) => { if (away) throw new Error("away"); return store.get(k); } }, service: "seller", now: () => clock * 1000, log: { warn() {} } });
  await evidence.ready;
  const s = await boot({ settleOk: () => false, evidence, rail: chain({ state: "open", until: at + 45, check: checked("cancelled", "pending_finality", 15) }) });
  try {
    const url = `${s.base}/signal/BTC-USDT`, eth = `${s.base}/signal/ETH-USDT`;
    const ask = async (buyer, to = url) => { const r = await get(to, await pay(to, buyer, "pay_0123456789abcdef")); return [r.status, r.headers.get("x-payment-id-check"), (await r.json()).check]; };
    const json = (evidence, live_count) => ({ ...checked("cancelled", "pending_finality", 15), evidence, ...(live_count === undefined ? {} : { live_count }), live_scope: "seller", verdict_version: 1, ...(live_count === undefined ? {} : { live_since: at, live_as_of: at }) });
    const [a, b, c] = [1, 2, 3].map(() => privateKeyToAccount(generatePrivateKey()));
    for (const buyer of [a, b, c]) assert.deepEqual(await ask(buyer), [402, null, undefined], "nothing was read for it");
    const held = field("cancelled", "pending_finality", 15), as = `, live-as-of=${at}`;
    assert.deepEqual(await ask(a), [409, held + seen(0) + as, json("test_only", 0)]);
    assert.deepEqual(await ask(b), [409, held + seen(1) + as, json("live_observed", 1)]);
    assert.deepEqual(await ask(a, eth), [409, held + seen(0) + as, json("test_only", 0)], "also when it is refused for another reason");
    await evidence.refresh();
    away = true;
    clock += 1801;
    assert.deepEqual(await ask(c), [409, `${held}, evidence=unknown, live-scope=seller, verdict-version=1`, json("unknown")]);
    away = false;
    await evidence.refresh();
    s.rail.says = { state: "never", check: checked("cancelled", "free", 61) };
    s.retry.forgetLooks();
    const [status, check] = await ask(a);
    assert.deepEqual([status, undated(check)], [402, field("cancelled", "free", 61) + seen(0)], "an ordinary purchase again");
  } finally { s.close(); }
});

test("one signed payment counts once, whatever ids it comes with", async () => {
  const at = 1_800_000_000, store = shared(), evidence = createVerdictEvidence({ store, service: "seller", now: () => at * 1000 });
  await evidence.ready;
  const s = await boot({ settleOk: () => false, evidence, rail: chain({ state: "never", check: checked("cancelled", "free", 61) }) });
  try {
    const url = `${s.base}/signal/BTC-USDT`, buyer = privateKeyToAccount(generatePrivateKey());
    const ids = ["pay_0123456789abcde1", "pay_0123456789abcde2", "pay_0123456789abcde3"];
    const signed = JSON.parse(Buffer.from(await pay(url, buyer, ids[0]), "base64").toString());
    const under = (id, change = (a) => a) => {
      const p = structuredClone(signed);
      p.extensions["payment-identifier"].info.id = id;
      p.payload.authorization = change(p.payload.authorization);
      return Buffer.from(JSON.stringify(p)).toString("base64");
    };
    const count = (r) => undated(r.headers.get("x-payment-id-check"))?.match(/evidence=.*$/)[0];
    for (const id of ids) {
      assert.equal((await get(url, under(id))).status, 402);
      s.retry.forgetLooks();
      assert.equal(count(await get(url, under(id))), seen(0).slice(2), "nothing was seen before it but the payment itself");
    }
    // Written in another way it is still that payment.
    s.retry.forgetLooks();
    assert.equal(count(await get(url, under(ids[2], (a) => ({ ...a, nonce: a.nonce.toUpperCase().replace("0X", "0x") })))), seen(0).slice(2));
    assert.equal(evidence.status().verdicts.free.live_count, 1);
    const other = privateKeyToAccount(generatePrivateKey());
    await get(url, await pay(url, other, ids[0]));
    assert.equal(count(await get(url, await pay(url, other, ids[0]))), seen(1).slice(2), "another payment is");
  } finally { s.close(); }
});

test("an answer never waits for the counts, and a slow store for them costs nobody an answer", async () => {
  const slow = { get: () => new Promise(() => {}), claim: () => new Promise(() => {}), replace: () => new Promise(() => {}) };
  const tx = `0x${"cd".repeat(32)}`, evidence = createVerdictEvidence({ store: slow, service: "seller" });
  const s = await boot({ settleOk: () => false, reason: "unexpected_settle_error", store: shared(), evidence, rail: chain({ state: "landed", tx, check: checked("this_payment", "paid_provisional", 4) }) });
  try {
    const url = `${s.base}/signal/BTC-USDT`, header = await pay(url, privateKeyToAccount(generatePrivateKey()), "pay_0123456789abcdef");
    assert.equal((await get(url, header)).status, 409);
    const from = performance.now(), r = await get(url, header);
    assert.deepEqual([r.status, (await r.json()).n], [200, 1]);
    assert.ok(performance.now() - from < 1000);
    for (const name of ["x-payment-id-check", "x-payment-id-recheck"]) assert.match(r.headers.get(name) ?? "none yet", /none yet|evidence=unknown, live-scope=seller, verdict-version=1/);
    assert.match(r.headers.get("x-payment-id-check"), /evidence=unknown/);
  } finally { s.close(); }
});

test("an id that is let go after its week, and a payment that somebody else sent, say it too", async () => {
  const from = 1_800_000_000_000, day = 86_400_000, id = "pay_0123456789abcdef";
  let clock = from;
  const now = () => clock, store = shared(now), evidence = createVerdictEvidence({ store, service: "seller", now });
  await evidence.ready;
  const s = await boot({ settleOk: () => false, store, now, evidence, rail: chain({ state: "unknown" }) });
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const ask = async (buyer, header) => { const r = await get(url, header ?? await pay(url, buyer, id)); return [r.status, undated(r.headers.get("x-payment-id-check"))]; };
    for (const before of [0, 1]) {
      const buyer = privateKeyToAccount(generatePrivateKey()), first = await pay(url, buyer, id);
      await ask(buyer, first);
      const until = (clock += 7 * day) / 1000;
      await evidence.refresh();
      assert.deepEqual(await ask(buyer), [402, `verdict=expired_unknown, held-until=${until}, ${named(first)}${seen(before)}`]);
    }
  } finally { s.close(); }
  let work = "fail";
  const two = await boot({ evidence, now, onServe: async () => work, rail: chain({ state: "landed", tx: "0xabc", check: checked("this_payment", "paid", 90) }) });
  try {
    const url = `${two.base}/signal/BTC-USDT`, buyer = privateKeyToAccount(generatePrivateKey());
    assert.equal((await get(url, await pay(url, buyer, id))).status, 502, "not sent by this service");
    work = "";
    const r = await get(url, await pay(url, buyer, id));
    assert.deepEqual([r.status, (await r.json()).code, undated(r.headers.get("x-payment-id-check"))], [409, "payment_landed", field("this_payment", "paid", 90) + seen(0)]);
  } finally { two.close(); }
});

test("not decided yet: the recheck says pending until decide-by, and then unresolved for good", async () => {
  const s = await provisional();
  try {
    const by = `, decide-by=${s.decideBy}`;
    await s.ask(1000);
    // Gone from the chain, but still valid: it may land again. And a node that doesn't answer; and one with doubt.
    for (const [i, says] of [{ state: "open", until: 1_800_000_300, check: checked("unused", "held", 0) }, { state: "unknown" }, { state: "unknown", unclear: true }, { state: "landed", tx: s.tx, check: checked("this_payment", "paid_provisional", 20) }].entries()) {
      s.one.rail.says = says;
      assert.deepEqual(await s.ask(100_000 + i * 10_000), { ...s.first, recheck: `verdict=pending${by}` });
      assert.equal(s.one.rail.asked.length, i + 2);
    }
    const last = s.decideBy * 1000 - 1_800_000_000_000;
    assert.equal((await s.ask(last - 1)).recheck, `verdict=pending${by}`);
    assert.equal((await s.ask(last)).recheck, `verdict=unresolved${by}`);
    s.one.rail.says = { state: "landed", tx: s.tx, check: checked("this_payment", "paid", 5000) };
    assert.deepEqual(await s.ask(last + 60_000), { ...s.first, recheck: `verdict=unresolved${by}` });
    assert.deepEqual(s.errors, []);
  } finally { s.one.close(); }
});

test("nobody asked before decide-by: the first who does still hears what the chain says", async () => {
  const s = await provisional();
  try {
    await s.ask(1000);
    s.one.rail.says = { state: "landed", tx: s.tx, check: checked("this_payment", "paid", 7300, 1_800_007_296) };
    assert.match((await s.ask(7_300_000)).recheck, /^verdict=paid_confirmed, .* block-time=1800007296, /);
  } finally { s.one.close(); }
});

test("the time is up, and this look didn't get to its end: nothing is said or written down, and the next request hears what the chain says", async () => {
  for (const how of ["slow", "skipped", "slow and then no node"]) {
    const s = await provisional({ lookMs: 30 });
    try {
      await s.ask(1000);
      const last = s.decideBy * 1000 - 1_800_000_000_000, by = `, decide-by=${s.decideBy}`;
      let end;
      if (how !== "skipped") s.one.rail.outcome = () => new Promise((resolve) => { end = resolve; });
      else s.one.rail.says = { state: "unknown", skipped: true };
      assert.deepEqual(await s.ask(last - 10_000), { ...s.first, recheck: `verdict=pending${by}` }, how);
      assert.deepEqual(await s.ask(last), { ...s.first, recheck: null }, how);
      assert.deepEqual([...s.store.kept.keys()].filter((k) => k.startsWith("recheck ")), [], how);
      const says = how === "slow and then no node" ? { state: "unknown" } : { state: "landed", tx: s.tx, check: checked("this_payment", "paid", 3660) };
      if (end) end(says); else s.one.rail.says = says;
      assert.match((await s.ask(last + 6000)).recheck, how === "slow and then no node" ? /^verdict=unresolved, decide-by=/ : /^verdict=paid_confirmed, /, how);
    } finally { s.one.close(); }
  }
});

test("two processes give the answer from nodes that aren't equally far: what one found is said by both, also before the other would look", async () => {
  const s = await provisional();
  const two = await s.another({ rail: chain({ state: "landed", tx: s.tx, check: checked("this_payment", "paid_provisional", 34, 1_800_000_030) }) });
  try {
    // Both at the same moment, so that neither finds the other's answer.
    const { put, get: read } = s.store;
    let both, waiting = 0;
    const together = new Promise((resolve) => { both = resolve; });
    s.store.get = async (k) => { const there = await read(k); if (k.startsWith("answered-payment ") || (k.startsWith("sent-payment "))) { if (++waiting === 2) both(); await together; } return there; };
    const [a, b] = await Promise.all([s.ask(1000), s.ask(1000, two)]);
    Object.assign(s.store, { put, get: read });
    assert.deepEqual([a.status, b.status], [200, 200]);
    two.rail.says = { state: "landed", tx: s.tx, check: checked("this_payment", "paid", 66, 1_800_000_062) };
    // two's second look is due 32 s after its first, the other one's after 62 s.
    const word = (await s.ask(40_000, two)).recheck;
    assert.match(word, /^verdict=paid_confirmed, /);
    assert.equal((await s.ask(40_000)).recheck, word);
    assert.equal(s.one.rail.asked.length, 1);
  } finally { s.one.close(); two.close(); }
});

test("by itself: eight looks within the hour, each after twice the time, the last one right when it must be decided; what came of it outlives the answer", async (t) => {
  const s = await provisional();
  const waits = [], { setTimeout: real } = globalThis;
  let next = null;
  // Only the timer of the second look: the test moves the clock and rings it.
  t.mock.method(globalThis, "setTimeout", (fn, ms, ...rest) => {
    if (!/recheck\(/.test(String(fn))) return real(fn, ms, ...rest);
    waits.push(ms); next = fn;
    return { unref() {} };
  });
  try {
    await s.ask(1000);
    s.one.rail.says = { state: "open", until: 1, check: checked("unused", "held", 0) };
    const asked = s.one.rail.asked.length, from = s.clock;
    while (s.clock < s.decideBy * 1000) { s.clock += waits.at(-1); await next(); }
    assert.equal(waits[0], 57_000 + 5000);
    assert.deepEqual(waits.slice(1, 7), [30_000, 60_000, 120_000, 240_000, 480_000, 960_000]);
    assert.equal(s.clock, s.decideBy * 1000);
    assert.equal(waits.length, 8);
    assert.equal(s.one.rail.asked.length - asked, 8);
    const [[, record]] = [...s.store.kept].filter(([k]) => k.startsWith("recheck "));
    assert.equal(JSON.parse(record.body).verdict, "unresolved");
    assert.ok(record.until > from + 86_400_000, "the answer is kept for a day");
  } finally { s.one.close(); }
});

test("nobody could say when the time was up: it is looked at some more times by itself", async (t) => {
  const s = await provisional();
  const { setTimeout: real } = globalThis;
  let next = null, wait = 0;
  t.mock.method(globalThis, "setTimeout", (fn, ms, ...rest) => {
    if (!/recheck\(/.test(String(fn))) return real(fn, ms, ...rest);
    wait = ms; next = fn;
    return { unref() {} };
  });
  const ring = async () => { const fn = next; next = null; s.clock += wait; await fn(); };
  try {
    await s.ask(1000);
    s.one.rail.says = { state: "unknown", skipped: true };
    while (s.clock < s.decideBy * 1000) await ring();
    assert.ok(next, "not decided, so once more");
    s.one.rail.says = { state: "landed", tx: s.tx, check: checked("this_payment", "paid", 5000) };
    await ring();
    assert.equal(next, null);
    assert.match((await s.ask(s.clock - 1_800_000_000_000)).recheck, /^verdict=paid_confirmed, /);
  } finally { s.one.close(); }
});

test("nobody can ever say: it stops looking by itself when the answer is gone", async (t) => {
  const s = await provisional();
  const { setTimeout: real } = globalThis;
  let next = null, wait = 0;
  t.mock.method(globalThis, "setTimeout", (fn, ms, ...rest) => {
    if (!/recheck\(/.test(String(fn))) return real(fn, ms, ...rest);
    wait = ms; next = fn;
    return { unref() {} };
  });
  try {
    await s.ask(1000);
    const gone = s.clock + 86_400_000;
    s.one.rail.says = { state: "unknown", skipped: true };
    let looks = 0;
    for (; next; looks++) { assert.ok(s.clock + wait < gone, `look ${looks + 1} is after the answer is gone`); const fn = next; next = null; s.clock += wait; await fn(); }
    assert.equal(looks, 8 + 4);
  } finally { s.one.close(); }
});

test("two processes look again at the same moment and read something else: both say what was written down first", async () => {
  const s = await provisional();
  const two = await s.another({ rail: chain({ state: "never", check: checked("expired", "free", 61) }) });
  try {
    await s.ask(1000);
    await s.ask(1000, two);
    s.one.rail.says = { state: "landed", tx: s.tx, check: checked("this_payment", "paid", 74) };
    // Neither finds the other's word yet.
    const read = s.store.get;
    let reads = 0, both;
    const together = new Promise((resolve) => { both = resolve; });
    s.store.get = async (name) => { if (name.includes("recheck ")) { if (++reads === 2) both(); await together; } return read(name); };
    const [a, b] = await Promise.all([s.ask(70_000), s.ask(70_000, two)]);
    assert.deepEqual([s.one.rail.asked.length, two.rail.asked.length], [2, 1]);
    assert.equal(a.recheck, b.recheck);
    assert.match(a.recheck, /^verdict=(paid_confirmed|settlement_vanished), /);
  } finally { s.one.close(); two.close(); }
});

test("the store can't say what another process found: the answer comes without a word on the recheck, and later with it", async () => {
  const s = await provisional();
  const up = { get: s.store.get, claim: s.store.claim };
  try {
    await s.ask(1000);
    s.one.rail.says = { state: "never", check: checked("expired", "free", 61) };
    for (const broken of ["get", "claim"]) {
      s.store[broken] = async () => { throw new Error("down"); };
      assert.deepEqual(await s.ask(70_000), { ...s.first, recheck: null }, broken);
      Object.assign(s.store, up);
    }
    assert.match((await s.ask(70_000)).recheck, /^verdict=settlement_vanished, /);
    assert.equal(s.errors.length, 1);
  } finally { s.one.close(); }
});

test("slow nodes don't hold up an answer that is there", async () => {
  const s = await provisional({ lookMs: 50 });
  try {
    await s.ask(1000);
    let end;
    s.one.rail.outcome = () => new Promise((resolve) => { end = resolve; });
    assert.equal((await s.ask(70_000)).recheck, `verdict=pending, decide-by=${s.decideBy}`);
    end({ state: "never", check: checked("expired", "free", 61) });
    assert.match((await s.ask(70_000)).recheck, /^verdict=settlement_vanished, /);
  } finally { s.one.close(); }
});

test("the recheck happens by itself, and goes on until it is decided or its time is over", { timeout: 20_000 }, async () => {
  const until = async (what) => { for (let i = 0; !what(); i++) { assert.ok(i < 400, "in time"); await new Promise((r) => setTimeout(r, 20)); } };
  const tx = `0x${"ab".repeat(32)}`;
  for (const how of ["vanished", "unresolved"]) {
    const store = shared(), said = [];
    const log = { warn: (m) => { if (!/away/.test(m)) said.push(m); }, error: (m) => said.push(m) };
    // The store is away at the first look: that isn't the last one.
    const read = store.get;
    let away = 1;
    store.get = async (k) => { if (k.startsWith("recheck ") && away-- > 0) throw new Error("away"); return read(k); };
    // Exactly 60 s old, which isn't enough: a second later it is.
    const evidence = createVerdictEvidence({ service: "seller" });
    const s = await boot({ settleOk: () => false, reason: "unexpected_settle_error", store, log, evidence, lagMs: 0, recheckAgainMs: 20, decideMs: how === "vanished" ? 60_000 : 2000, rail: chain({ state: "landed", tx, check: checked("this_payment", "paid_provisional", 60, Math.floor(Date.now() / 1000)) }) });
    try {
      const url = `${s.base}/signal/BTC-USDT`;
      const header = await pay(url, privateKeyToAccount(generatePrivateKey()), "pay_0123456789abcdef");
      await get(url, header);
      assert.equal((await get(url, header)).status, 200);
      s.rail.says = { state: "open", until: 1, check: checked("unused", "held", 0) };
      s.retry.forgetLooks();
      const asked = s.rail.asked.length;
      await until(() => s.rail.asked.length > asked);
      assert.ok(away < 1);
      if (how === "vanished") s.rail.says = { state: "never", check: checked("expired", "free", 61) };
      // The chain is asked again 5 s after its last answer, so the deadline comes first in the other case.
      await until(() => said.length);
      assert.match(said[0], how === "vanished" ? /the chain took back \(0xabab/ : /isn't known whether the chain kept it/);
      const records = [...store.kept.keys()].filter((k) => k.startsWith("recheck "));
      assert.equal(records.length, 1);
      const word = how === "vanished" ? "settlement_vanished" : "unresolved";
      assert.equal(JSON.parse(store.kept.get(records[0]).body).verdict, word);
      assert.equal(evidence.status().verdicts[word].live_count, 1, "counted, though nobody asked");
    } finally { s.close(); }
  }
});

test("nothing to look at again: a payment that was settled when it was read, or that the facilitator said was paid", async () => {
  for (const settled of [true, false]) {
    const s = await boot({ settleOk: () => settled, reason: "unexpected_settle_error", rail: chain({ state: "landed", tx: "0xabc", check: checked("this_payment", "paid", 61) }) });
    try {
      const url = `${s.base}/signal/BTC-USDT`;
      const header = await pay(url, privateKeyToAccount(generatePrivateKey()), "pay_0123456789abcdef");
      await get(url, header);
      const again = await get(url, header);
      assert.deepEqual([again.status, again.headers.get("x-payment-id-recheck")], [200, null]);
    } finally { s.close(); }
  }
});

test("a payment whose end nobody knows holds its id for a week; for a week after that a purchase says so, and then the id is forgotten", async () => {
  const day = 86_400_000, from = 1_800_000_000_000;
  for (const rail of [chain({ state: "unknown", unclear: true }), chain({ state: "open", until: 9_999_999_999 }), null]) {
    let clock = from;
    const store = shared(() => clock);
    const start = () => boot({ settleOk: () => false, store, rail, now: () => clock });
    const s = await start();
    try {
      const buyer = privateKeyToAccount(generatePrivateKey()), id = "pay_0123456789abcdef";
      const ask = async (at, pair = "BTC-USDT", header) => { const url = `${at.base}/signal/${pair}`; const res = await get(url, header ?? await pay(url, buyer, id)); return [res.status, res.headers.get("x-payment-id-check"), await res.json()]; };
      const first = await pay(`${s.base}/signal/BTC-USDT`, buyer, id);
      assert.deepEqual((await ask(s, "BTC-USDT", first)).slice(0, 2), [402, null]);
      clock = from + 7 * day - 1;
      const [status, , body] = await ask(s);
      assert.equal(status, 409);
      if (body.held_until) assert.equal(body.held_until, new Date(from + 7 * day).toISOString());
      const free = [402, `verdict=expired_unknown, held-until=${from / 1000 + 7 * 86_400}${rail ? `, ${named(first)}` : ""}`]; // which payment that was, for whoever wants to look himself
      clock = from + 14 * day - 1;
      const asked = rail?.asked.length;
      const two = await start();
      try { assert.deepEqual((await ask(two, "ETH-USDT")).slice(0, 2), free, "another process, for another request"); } finally { two.close(); }
      assert.equal(rail?.asked.length, asked, "the hold is over, whatever the chain would say");
      // That one was sent too, and holds the id again: also here, where the first use was still known.
      assert.equal((await ask(s))[0], 409);
      clock += 14 * day;
      assert.deepEqual((await ask(s)).slice(0, 2), [402, null], "forgotten");
    } finally { s.close(); }
  }
});

test("a request in the week after that which fails before it is paid: the next one still hears that the end is unknown", async () => {
  let clock = 1_800_000_000_000;
  const store = shared(() => clock);
  const [one, two] = [await boot({ settleOk: () => false, rail: null, store, now: () => clock }), await boot({ onServe: async () => "fail", rail: null, store, now: () => clock })];
  try {
    const buyer = privateKeyToAccount(generatePrivateKey());
    const ask = async (at) => { const url = `${at.base}/signal/BTC-USDT`; const res = await get(url, await pay(url, buyer, "pay_0123456789abcdef")); return [res.status, res.headers.get("x-payment-id-check")]; };
    await ask(one);
    for (const day of [8, 9, 13]) {
      clock = 1_800_000_000_000 + day * 86_400_000;
      assert.deepEqual(await ask(two), [502, "verdict=expired_unknown, held-until=1800604800"], `day ${day}`);
      await new Promise((r) => setTimeout(r, 5));
    }
  } finally { one.close(); two.close(); }
});

test("the week in which an id is held is over in the process that sent the payment too, also for another request", async () => {
  let clock = 1_800_000_000_000;
  const s = await boot({ settleOk: () => false, rail: null, now: () => clock });
  try {
    const buyer = privateKeyToAccount(generatePrivateKey());
    const ask = async (pair) => { const url = `${s.base}/signal/${pair}`; const res = await get(url, await pay(url, buyer, "pay_0123456789abcdef")); return [res.status, res.headers.get("x-payment-id-check")]; };
    await ask("BTC-USDT");
    assert.deepEqual(await ask("ETH-USDT"), [409, null]);
    clock += 7 * 86_400_000;
    assert.deepEqual(await ask("ETH-USDT"), [402, "verdict=expired_unknown, held-until=1800604800"]);
  } finally { s.close(); }
});

test("the chain showed that the payment can't land any more: that is all there is to say, also a week later and in another process", async () => {
  const day = 86_400_000, from = 1_800_000_000_000;
  let clock = from, down = 0;
  const store = shared(() => clock), { replace } = store;
  store.replace = async (k, ...args) => { if (k.startsWith("id-use ") && down-- > 0) throw new Error("away"); return replace(k, ...args); };
  for (const failing of [0, 2]) {
    clock = from; down = failing;
    const rail = chain({ state: "never", check: checked("expired", "free", 61) });
    const s = await boot({ settleOk: () => false, onServe: async () => clock > from && "fail", store, rail, now: () => clock, shareAgainMs: [1, 1] });
    const two = await boot({ settleOk: () => false, store, rail, now: () => clock });
    try {
      const buyer = privateKeyToAccount(generatePrivateKey());
      const ask = async (at) => { const url = `${at.base}/signal/BTC-USDT`; const res = await get(url, await pay(url, buyer, "pay_0123456789abcdef")); return [res.status, res.headers.get("x-payment-id-check")]; };
      const kept = () => [...store.kept].find(([k, e]) => k.startsWith("id-use ") && e.until > clock)?.[1].until;
      await ask(s);
      assert.equal(kept(), from + 14 * day);
      clock = from + day;
      // Free, but this request fails before it is paid: the first use is still the last one.
      assert.deepEqual(await ask(s), [502, field("expired", "free", 61)]);
      for (let i = 0; kept() !== from + 7 * day; i++) { assert.ok(i < 200, "written down in the end"); await new Promise((r) => setTimeout(r, 5)); }
      clock = from + 7 * day - 1;
      assert.deepEqual(await ask(s), [502, field("expired", "free", 61)]);
      clock += 1;
      for (const at of [s, two]) assert.equal((await ask(at))[1], null);
    } finally { s.close(); two.close(); store.kept.clear(); }
  }
});

test("a process that remembers a payment, and doesn't know that another one found out how it ended, says nothing of its end", async () => {
  const day = 86_400_000, from = 1_800_000_000_000, id = "pay_0123456789abcdef", never = chain({ state: "never", check: checked("expired", "free", 61) });
  let clock = from, away = false;
  const now = () => clock;
  const ask = async (at, header) => { const res = await get(`${at.base}/signal/BTC-USDT`, header); return [res.status, res.headers.get("x-payment-id-check")]; };
  // one sent it, two found on the chain that it can't land any more.
  for (const down of [false, true]) {
    clock = from; away = false;
    const store = shared(now), { get: read } = store;
    store.get = async (k) => { if (away) throw new Error("away"); return read(k); };
    const one = await boot({ settleOk: () => false, reason: "unexpected_settle_error", store, now, awayMs: 0, rail: chain({ state: "unknown" }) });
    const two = await boot({ onServe: async () => "fail", store, now, rail: never });
    try {
      const buyer = privateKeyToAccount(generatePrivateKey()), fresh = () => pay(`${one.base}/signal/BTC-USDT`, buyer, id);
      await ask(one, await fresh());
      clock += 600_000;
      assert.deepEqual(await ask(two, await fresh()), [502, field("expired", "free", 61)]);
      for (let i = 0; [...store.kept].find(([k]) => k.startsWith("id-use "))[1].until !== from + 7 * day; i++) { assert.ok(i < 200); await new Promise((r) => setTimeout(r, 5)); }
      clock = from + 7 * day; away = down;
      assert.deepEqual(await ask(one, await fresh()), [409, null], down ? "the store can't say" : "the store forgot it");
      assert.equal(one.counts().settled, 0);
    } finally { one.close(); two.close(); }
  }
  // The store is away for a moment: maybe yet another process used the id again.
  {
    clock = from; away = false;
    const store = shared(now), { get: read } = store;
    store.get = async (k) => { if (away) throw new Error("away"); return read(k); };
    const [one, two] = [await boot({ settleOk: () => false, store, now, rail: null }), await boot({ store, now, rail: null })];
    try {
      const buyer = privateKeyToAccount(generatePrivateKey()), other = `${two.base}/signal/ETH-USDT`;
      await ask(one, await pay(`${one.base}/signal/BTC-USDT`, buyer, id));
      // Read while one was still settling: nobody has said that it is over.
      for (const [k, e] of store.kept) if (k.startsWith("id-use ")) { const { ended, ...use } = JSON.parse(e.body); assert.ok(ended); e.body = Buffer.from(JSON.stringify(use)); }
      assert.equal((await get(other, await pay(other, buyer, id))).status, 409);
      clock = from + 7 * day; away = true;
      const wait = await get(other, await pay(other, buyer, id));
      assert.deepEqual([wait.status, (await wait.json()).code], [409, "payment_unknown"]);
      clock += 30_000;
      assert.equal((await get(other, await pay(other, buyer, id))).status, 409);
      clock += 30_000;
      assert.equal((await get(other, await pay(other, buyer, id))).status, 200);
    } finally { one.close(); two.close(); }
  }
  // one is still settling it when the same request comes to two; then it is paid and answered.
  clock = from;
  const store = shared(now);
  let go;
  const hold = new Promise((resolve) => { go = resolve; });
  const one = await boot({ onSettle: () => hold, store, now, rail: chain({ state: "unknown" }) });
  const two = await boot({ store, now, rail: chain({ state: "open", until: from / 1000 + 300, check: checked("unused", "held", 0) }) });
  try {
    const buyer = privateKeyToAccount(generatePrivateKey()), header = await pay(`${one.base}/signal/BTC-USDT`, buyer, id);
    const first = ask(one, header);
    for (let i = 0; ![...store.kept.keys()].some((k) => k.startsWith("id-use ")); i++) { assert.ok(i < 200); await new Promise((r) => setTimeout(r, 5)); }
    assert.equal((await ask(two, header))[0], 409);
    go();
    assert.equal((await first)[0], 200);
    clock = from + 7 * day + 1000;
    assert.deepEqual(await ask(two, await pay(`${two.base}/signal/BTC-USDT`, buyer, id)), [200, null]);
  } finally { go(); one.close(); two.close(); }
});

test("the store can't be written to for longer than that is tried again: the end is written down with the next request", async () => {
  const day = 86_400_000, from = 1_800_000_000_000;
  let clock = from, down = false;
  const store = shared(() => clock), { replace } = store;
  store.replace = async (k, ...args) => { if (k.startsWith("id-use ") && down) throw new Error("away"); return replace(k, ...args); };
  const s = await boot({ settleOk: () => false, onServe: async () => clock > from && "fail", store, rail: chain({ state: "never", check: checked("expired", "free", 61) }), now: () => clock, shareAgainMs: [1, 1] });
  try {
    const buyer = privateKeyToAccount(generatePrivateKey());
    const ask = async () => { const url = `${s.base}/signal/BTC-USDT`; const res = await get(url, await pay(url, buyer, "pay_0123456789abcdef")); return [res.status, res.headers.get("x-payment-id-check")]; };
    const kept = () => [...store.kept].find(([k]) => k.startsWith("id-use "))[1].until;
    await ask();
    clock += 600_000; down = true;
    assert.deepEqual(await ask(), [502, field("expired", "free", 61)]);
    await new Promise((r) => setTimeout(r, 60));
    assert.equal(kept(), from + 14 * day);
    down = false; clock += day;
    assert.deepEqual(await ask(), [502, field("expired", "free", 61)]);
    for (let i = 0; kept() !== from + 7 * day; i++) { assert.ok(i < 200, "written down in the end"); await new Promise((r) => setTimeout(r, 5)); }
    clock = from + 7 * day;
    assert.deepEqual(await ask(), [502, null]);
  } finally { s.close(); }
});

test("two purchases with one id in the moment that its hold runs out: one payment is sent", async () => {
  const from = 1_800_000_000_000;
  for (const how of ["another one was first", "nobody else", "its end was written down", "the store fails"]) {
    let clock = from, between = null, name = null;
    const warned = [];
    const store = shared(() => clock), { claim, replace } = store, mine = { ...store };
    // What happens between two's claim that it comes after the first use, and its writing over that.
    mine.claim = async (k, ...args) => { const there = await claim(k, ...args); if (k.includes(" after ")) await between?.(); return there; };
    const log = { warn: (m) => warned.push(m), error() {} };
    const first = await boot({ settleOk: () => false, rail: null, store, now: () => clock, log });
    // Its use is in the store before its payment is settled, also when that failed at first.
    const written = async () => { for (let i = 0; JSON.parse(store.kept.get(name).body).at !== clock; i++) { assert.ok(i < 200, how); await new Promise((r) => setTimeout(r, 5)); } };
    const [one, two] = [await boot({ rail: null, store, now: () => clock, log }), await boot({ rail: null, store: mine, onSettle: written, now: () => clock, log, shareAgainMs: [1] })];
    try {
      const buyer = privateKeyToAccount(generatePrivateKey());
      const ask = async (at) => { const url = `${at.base}/signal/BTC-USDT`; return (await get(url, await pay(url, buyer, "pay_0123456789abcdef"))).status; };
      await ask(first);
      clock = from + 7 * 86_400_000;
      name = [...store.kept.keys()].find((k) => k.startsWith("id-use "));
      let status = null, left = 1;
      warned.length = 0;
      if (how === "another one was first") between = async () => { between = null; store.kept.delete(name); status = await ask(one); };
      else if (how === "nobody else") between = async () => { store.kept.delete(name); };
      else mine.replace = async (k, ...args) => { if (k !== name || !left) return replace(k, ...args); left = 0; if (how === "the store fails") throw new Error("away"); return false; };
      assert.equal(await ask(two), how === "another one was first" ? 409 : 200, how);
      assert.equal(warned.length, how === "the store fails" ? 1 : 0, `${how}: ${warned}`);
      assert.deepEqual([status, one.counts().settled, two.counts().settled], how === "another one was first" ? [200, 1, 0] : [null, 0, 1], how);
      // Whoever was first holds the id now, for everyone.
      for (let i = 0; JSON.parse(store.kept.get(name).body).state !== "paid"; i++) { assert.ok(i < 200, how); await new Promise((r) => setTimeout(r, 5)); }
      const sent = () => [first, one, two].reduce((n, at) => n + at.counts().settled, 0), before = sent();
      for (const at of [first, one, two]) assert.equal(await ask(at), 200, `${how}: the answer that was paid`);
      assert.equal(sent(), before, how);
    } finally { first.close(); one.close(); two.close(); }
  }
});

test("a payment that landed and gave no answer: no word of an unknown end a week later", async () => {
  const from = 1_800_000_000_000, tx = `0x${"ab".repeat(32)}`;
  let clock = from;
  const store = shared(() => clock), url = "/signal/BTC-USDT";
  const s = await boot({ settleOk: () => false, reason: "unexpected_settle_error", store, now: () => clock, rail: chain({ state: "landed", tx, check: checked("this_payment", "paid", 90) }) });
  try {
    const buyer = privateKeyToAccount(generatePrivateKey());
    const header = await pay(`${s.base}${url}`, buyer, "pay_0123456789abcdef");
    const ask = async (h) => { const res = await get(`${s.base}${url}`, h); return [res.status, res.headers.get("x-payment-id-check"), (await res.json()).code]; };
    await ask(header);
    for (const k of store.kept.keys()) if (k.startsWith("unpaid ")) store.kept.delete(k);
    clock += 86_400_000 + 1; // also gone from memory
    assert.deepEqual(await ask(header), [409, field("this_payment", "paid", 90), "payment_landed"]);
    clock = from + 7 * 86_400_000;
    assert.deepEqual((await ask(await pay(`${s.base}${url}`, buyer, "pay_0123456789abcdef"))).slice(0, 2), [409, null]);
  } finally { s.close(); }
});

test("the store is away when a free id is looked up, and back when its payment goes out: it is sent", async () => {
  const from = 1_800_000_000_000;
  let clock = from, away = false;
  const store = shared(() => clock), { get: read } = store;
  store.get = async (k) => { if (away && k.startsWith("id-use ")) throw new Error("away"); return read(k); };
  const buyer = privateKeyToAccount(generatePrivateKey());
  const ask = async (at, pair = "BTC-USDT") => { const url = `${at.base}/signal/${pair}`; const res = await get(url, await pay(url, buyer, "pay_0123456789abcdef")); return res.status; };
  const one = await boot({ settleOk: () => false, rail: null, store, now: () => clock });
  // None of these has heard of the id before.
  const [two, three, four] = await Promise.all([1, 2, 3].map(() => boot({ rail: null, store, now: () => clock, awayMs: 0 })));
  try {
    await ask(one);
    away = true;
    clock = from + 7 * 86_400_000 - 1;
    assert.equal(await ask(two), 409, "still held by the other one's payment");
    assert.equal(two.counts().settled, 0);
    clock += 1;
    assert.equal(await ask(three), 200);
    assert.equal(three.counts().settled, 1);
    assert.equal(await ask(four, "ETH-USDT"), 409, "and that is the use that holds it now");
    assert.equal(four.counts().settled, 0);
  } finally { for (const s of [one, two, three, four]) s.close(); }
});

test("a payment sent by a way that this doesn't see before it goes: the second week is there too", async () => {
  let clock = 1_800_000_000_000;
  const store = shared(() => clock);
  const s = await boot({ settleOk: () => false, hook: false, store, now: () => clock });
  const two = await boot({ settleOk: () => false, hook: false, store, now: () => clock });
  try {
    const buyer = privateKeyToAccount(generatePrivateKey());
    const ask = async (at) => { const url = `${at.base}/signal/BTC-USDT`; const res = await get(url, await pay(url, buyer, "pay_0123456789abcdef")); return [res.status, res.headers.get("x-payment-id-check")]; };
    await ask(s);
    clock += 14 * 86_400_000 - 1;
    assert.deepEqual(await ask(two), [402, "verdict=expired_unknown, held-until=1800604800"]);
  } finally { s.close(); two.close(); }
});

test("an id that was written down before there was a second week: its hold ends with it", async () => {
  let clock = 1_800_000_000_000;
  const store = shared(() => clock);
  const s = await boot({ settleOk: () => false, store, rail: null, now: () => clock });
  const buyer = privateKeyToAccount(generatePrivateKey());
  const ask = async (at) => { const url = `${at.base}/signal/BTC-USDT`; const res = await get(url, await pay(url, buyer, "pay_0123456789abcdef")); return [res.status, res.headers.get("x-payment-id-check"), await res.json()]; };
  try { await ask(s); } finally { s.close(); }
  const [name] = [...store.kept.keys()].filter((k) => k.includes("id-use "));
  const { held, ...old } = JSON.parse(store.kept.get(name).body);
  store.kept.set(name, { ...store.kept.get(name), body: Buffer.from(JSON.stringify(old)), until: held });
  const two = await boot({ settleOk: () => false, store, rail: null, now: () => clock });
  try {
    clock = held - 1;
    const [status, , body] = await ask(two);
    assert.deepEqual([status, body.held_until], [409, new Date(held).toISOString()]);
    clock = held;
    assert.deepEqual((await ask(two)).slice(0, 2), [402, null]);
  } finally { two.close(); }
});

test("the chain is asked again about a payment in its last blocks, not about a settled one", async () => {
  for (const [verdict, times] of [["paid_provisional", 2], ["paid", 1]]) {
    let clock = 1_000_000;
    const rail = chain({ state: "landed", tx: "0xabc", check: checked("this_payment", verdict, 1) });
    const used = createUsedIds({ rail, now: () => clock, log: { warn() {} } });
    const entry = { terms: { network: BASE }, at: clock };
    for (const later of [0, 1000, 6000]) { clock += later; await used.outcome(entry); }
    assert.equal(rail.asked.length, times, verdict);
  }
});

test("a network this can't read: the refusal says how long the id is held, and that this is the service's own limit", async () => {
  const s = await boot({ settleOk: () => false, hook: false });
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const buyer = privateKeyToAccount(generatePrivateKey());
    const from = Date.now();
    await get(url, await pay(url, buyer, "pay_0123456789abcdef"));
    const r = await get(url, await pay(url, buyer, "pay_0123456789abcdef"));
    const body = await r.json();
    assert.deepEqual([r.status, body.code, body.reason, r.headers.get("x-payment-id-check")], [409, "payment_unknown", "not_readable", null]);
    const held = Date.parse(body.held_until) - from - 7 * 86_400_000;
    assert.ok(held >= 0 && held < 60_000, body.held_until);
    assert.match(body.error, /held until .* this service's own limit, not proof that the payment failed/);
  } finally { s.close(); }
});

test("an authorization that is good for ever: the refusal still names a date and a wait", async () => {
  const s = await boot({ settleOk: () => false, rail: chain({ state: "open", until: Number(2n ** 256n - 1n) }) });
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const buyer = privateKeyToAccount(generatePrivateKey());
    assert.equal((await get(url, await pay(url, buyer, "pay_0123456789abcdef"))).status, 402);
    const r = await get(url, await pay(url, buyer, "pay_0123456789abcdef"));
    assert.deepEqual([r.status, r.headers.get("retry-after")], [409, "30"]);
    assert.match((await r.json()).error, /9999-12-31/);
  } finally { s.close(); }
});

// The middleware alone, with a stub behind it that "settles": bodies, two at once, the store, time and memory.
async function stub(options = {}, hold = null) {
  const seen = [];
  const retry = createPaymentRetry(options);
  const app = express();
  app.use(express.json(), retry.middleware);
  app.post("/buy", async (req, res) => { seen.push(req.body.q); if (hold) await hold; if (req.body.fail) return res.status(502).json({ error: "no" }); res.set("payment-response", "x"); res.json({ q: req.body.q }); });
  const http = await new Promise((resolve) => { const h = app.listen(0, "127.0.0.1", () => resolve(h)); });
  const payment = (from, id) => Buffer.from(JSON.stringify({ x402Version: 2, payload: { authorization: { from } }, extensions: { "payment-identifier": { info: { required: false, id } } } })).toString("base64");
  return { seen, close: () => http.close(), buy: (body, { from = "0xA", id = "pay_0123456789abcdef" } = {}) => fetch(`http://127.0.0.1:${http.address().port}/buy`, { method: "POST", headers: { "content-type": "application/json", "payment-signature": payment(from, id) }, body: JSON.stringify(body) }) };
}

test("another body is another request; while the first still runs it is refused too, and a failed one frees the id", async () => {
  let go;
  const s = await stub({}, new Promise((r) => { go = r; }));
  try {
    const first = s.buy({ q: "a" });
    while (!s.seen.length) await new Promise((r) => setTimeout(r, 5));
    assert.equal((await s.buy({ q: "b" })).status, 409);
    go();
    assert.deepEqual(await (await first).json(), { q: "a" });
    assert.equal((await s.buy({ q: "b" })).status, 409);
    assert.deepEqual(await (await s.buy({ q: "a" })).json(), { q: "a" });
    assert.deepEqual(s.seen, ["a"]);
    const id = "pay_fedcba9876543210";
    assert.equal((await s.buy({ q: "c", fail: true }, { id })).status, 502);
    assert.equal((await s.buy({ q: "d" }, { id })).status, 200);
  } finally { s.close(); }
});

test("what an id was used for survives a restart with a store and outlasts its answer, and a store that is down stops nothing", async () => {
  let clock = 1000;
  const store = shared(() => clock);
  const { kept } = store;
  const options = { store, ttlMs: 5000, holdMs: 35_000, now: () => clock, log: { warn() {} } };
  const one = await stub(options);
  try { assert.equal((await one.buy({ q: "a" })).status, 200); } finally { one.close(); }
  assert.equal(kept.size, 2, "the answer, and what its id was used for");
  const two = await stub(options);
  try {
    assert.equal((await two.buy({ q: "b" })).status, 409);
    assert.deepEqual(await (await two.buy({ q: "a" })).json(), { q: "a" });
    assert.deepEqual(two.seen, []);
    clock = 6001;
    assert.equal((await two.buy({ q: "b" })).status, 409);
    const late = await two.buy({ q: "a" });
    assert.equal(late.status, 409, "a day later its answer is gone, and it is not sold a second time");
    assert.equal((await late.json()).code, "already_paid");
    assert.deepEqual(two.seen, []);
    clock = 36_001;
    assert.equal((await two.buy({ q: "b" })).status, 200, "a week later the id is free");
  } finally { two.close(); }
  const no = async () => { throw new Error("down"); };
  const down = await stub({ store: { get: no, put: no, claim: no, del: no }, awayMs: 0, log: { warn() {} } });
  try {
    assert.equal((await down.buy({ q: "a" })).status, 200);
    assert.equal((await down.buy({ q: "b" })).status, 409, "this process still knows");
  } finally { down.close(); }
});

test("the store doesn't answer for a moment: an id this process doesn't know may have been used already, so it hears 'in a few seconds'; after a while memory decides alone", async () => {
  let clock = 1000, down = false;
  const store = shared(() => clock);
  const options = { store: { ...store, get: async (k) => { if (down) throw new Error("late"); return store.get(k); }, claim: async (k, v) => { if (down) throw new Error("late"); return store.claim(k, v); } }, awayMs: 60_000, now: () => clock, log: { warn() {} } };
  const one = await stub(options);
  try { assert.equal((await one.buy({ q: "a" })).status, 200); } finally { one.close(); }
  const two = await stub(options);
  try {
    const other = { id: "pay_fedcba9876543210" };
    down = true;
    for (let i = 0; i < 2; i++) {
      const again = await two.buy({ q: "a" });
      assert.deepEqual([again.status, (await again.json()).code, again.headers.get("retry-after")], [409, "payment_unknown", "10"]);
    }
    down = false;
    assert.deepEqual(await (await two.buy({ q: "a" })).json(), { q: "a" }, "bought before, at the other one");
    assert.deepEqual(two.seen, []);
    down = true;
    clock += 1000;
    assert.equal((await two.buy({ q: "c" }, other)).status, 409);
    clock += 60_000;
    assert.equal((await two.buy({ q: "c" }, other)).status, 409, "nobody asked in that minute: it isn't known that the store was away all the time");
    for (const wait of [30_000, 29_999]) { clock += wait; assert.equal((await two.buy({ q: "c" }, other)).status, 409); }
    clock += 1;
    assert.equal((await two.buy({ q: "c" }, other)).status, 200, "a store that stays away stops nothing");
    down = false;
    assert.equal((await two.buy({ q: "d" }, { id: "pay_00000000000000000" })).status, 200);
    down = true;
    assert.equal((await two.buy({ q: "e" }, { id: "pay_11111111111111111" })).status, 409, "and it counts from the start again");
  } finally { two.close(); }
});

test("an answer that is there, but can't be read just now, is never called gone", async () => {
  const store = shared();
  const rail = chain();
  let late = null;
  const t = { ...store, get: async (k) => { if (late?.(k)) { late = null; throw new Error("late"); } return store.get(k); } };
  const buyer = privateKeyToAccount(generatePrivateKey());
  const url = (x) => `${x.base}/signal/BTC-USDT`;
  const ask = async (x, header) => { const r = await get(url(x), header); return [r.status, (await r.json()).error ?? ""]; };
  // Settled.
  const one = await boot({ store, rail });
  assert.equal((await get(url(one), await pay(url(one), buyer, "pay_0123456789abcdef"))).status, 200);
  one.close();
  const two = await boot({ store: t, rail });
  try {
    const header = await pay(url(two), buyer, "pay_0123456789abcdef");
    let reads = 0;
    late = (k) => k.startsWith("GET ") && ++reads === 1;
    assert.deepEqual(await ask(two, header), [200, ""], "looked for once more");
    const three = await boot({ store: { ...store, get: async (k) => { if (k.startsWith("GET ")) throw new Error("late"); return store.get(k); } }, rail });
    try {
      const [status, error] = await ask(three, header);
      assert.equal(status, 409);
      assert.match(error, /can't look up right now/);
      assert.equal(three.counts().served, 0);
    } finally { three.close(); }
  } finally { two.close(); }
  // Nobody said that it settled, and it landed.
  for (const which of ["unpaid ", "GET "]) {
    const lost = await boot({ store, rail, onSettle: async () => { throw new Error("timed out"); } });
    const header = await pay(url(lost), privateKeyToAccount(generatePrivateKey()), "pay_0123456789abcdef");
    assert.equal((await get(url(lost), header)).status, 409);
    lost.close();
    const after = await boot({ store: t, rail: chain({ state: "landed", tx: "0xabc" }) });
    try {
      let reads = 0;
      if (which === "GET ") for (const [k, v] of store.kept) if (k.startsWith("unpaid ")) { store.kept.delete(k); store.kept.set(`was ${k}`, v); } // then its own answer is looked for once more
      late = (k) => k.startsWith(which) && (which === "unpaid " || ++reads === 2);
      const [status, error] = await ask(after, header);
      assert.equal(status, 409);
      assert.match(error, /can't be looked up just now/, which);
      if (which === "GET ") for (const [k, v] of store.kept) if (k.startsWith("was unpaid ")) store.kept.set(k.slice(4), v);
      assert.equal((await ask(after, header))[0], 200);
      assert.equal(after.counts().served, 0);
    } finally { after.close(); }
  }
});

test("no room in the store for a paid answer: after a restart it is still there as the one that waited for its payment", async () => {
  const store = shared();
  const one = await boot({ store: { ...store, put: async (k, v) => { if (k.startsWith("GET ")) throw new Error("today's bytes are used up"); return store.put(k, v); } } });
  const url = (x) => `${x.base}/signal/WORK`;
  const buyer = privateKeyToAccount(generatePrivateKey());
  try { assert.equal((await get(url(one), await pay(url(one), buyer, "pay_0123456789abcdef"))).status, 200); await new Promise((r) => setTimeout(r, 20)); } finally { one.close(); }
  const worked = [];
  const two = await boot({ store, onLanded: async (x) => { worked.push(x); } });
  try {
    const again = await get(url(two), await pay(url(two), buyer, "pay_0123456789abcdef"));
    assert.deepEqual([again.status, (await again.json()).n], [200, 1]);
    assert.deepEqual([two.counts(), worked], [{ settled: 0, served: 0 }, []]);
  } finally { two.close(); }
});

test("one failed call while the next use of an id, or that it is paid, is written down: written later, so nobody is locked out", { timeout: 20_000 }, async () => {
  const store = shared();
  const rail = chain({ state: "never" });
  let fail = false, lost = true;
  const flaky = { ...store, put: async (k, v) => { if (fail && k.startsWith("id-use")) { fail = false; throw new Error("late"); } return store.put(k, v); } };
  const s = await boot({ store: flaky, rail, shareAgainMs: [5], onSettle: async () => { if (lost) throw new Error("timed out"); } });
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const buyer = privateKeyToAccount(generatePrivateKey());
    const buy = async () => (await get(url, await pay(url, buyer, "pay_0123456789abcdef"))).status;
    const use = () => JSON.parse([...store.kept].find(([k]) => k.startsWith("id-use") && !k.includes(" after "))[1].body.toString());
    assert.equal(await buy(), 409);
    const first = use();
    fail = true;
    assert.equal(await buy(), 409, "the first one never landed; this one is sent, and lost too");
    while (use().run === first.run) await new Promise((r) => setTimeout(r, 2));
    lost = false;
    fail = false;
    flaky.put = async (k, v) => { if (k.startsWith("id-use") && JSON.parse(v.body.toString()).state === "paid" && !fail) { fail = true; throw new Error("late"); } return store.put(k, v); };
    assert.equal(await buy(), 200);
    while (use().state !== "paid") await new Promise((r) => setTimeout(r, 2));
    assert.equal(fail, true);
  } finally { s.close(); }
});

test("one failed call while a payment is written down: written later, or when it is needed; the buyer gets the answer", async () => {
  for (const later of [false, true]) {
    const store = shared();
    const rail = chain();
    let fail = true;
    const s = await boot({ rail, shareAgainMs: later ? [5] : [60_000], onSettle: async () => { throw new Error("timed out"); }, store: { ...store, claim: async (k, v) => { if (fail && k.startsWith("sent-payment")) { fail = false; throw new Error("late"); } return store.claim(k, v); } } });
    try {
      const url = `${s.base}/signal/BTC-USDT`;
      const header = await pay(url, privateKeyToAccount(generatePrivateKey()), "pay_0123456789abcdef");
      assert.equal((await get(url, header)).status, 409);
      const marks = () => [...store.kept.keys()].filter((k) => k.startsWith("sent-payment")).length;
      if (later) while (!marks()) await new Promise((r) => setTimeout(r, 2));
      assert.equal(marks(), later ? 1 : 0);
      rail.says = { state: "landed", tx: "0xabc" };
      s.retry.forgetLooks();
      assert.equal((await get(url, header)).status, 200);
      assert.equal(marks(), 1);
    } finally { s.close(); }
  }
});

test("the day has no room left for payment ids: a payment that was sent is written down all the same, so its buyer gets the answer, and only once", async () => {
  for (const twice of [false, true]) {
    const store = shared();
    const full = Object.fromEntries(["put", "claim"].map((what) => [what, async (k, v, o) => { if (!o?.always) throw new Error("today's bytes are used up"); return store[what](k, v); }]));
    const rail = chain();
    const s = await boot({ store: { ...store, ...full }, rail, onSettle: async () => { throw new Error("timed out"); } });
    const t = await boot({ store: { ...store, ...full }, rail });
    try {
      const url = `${s.base}/signal/BTC-USDT`;
      const header = await pay(url, privateKeyToAccount(generatePrivateKey()), "pay_0123456789abcdef");
      const { payload, accepted } = JSON.parse(Buffer.from(header, "base64").toString());
      assert.equal((await get(url, header)).status, 409);
      if (twice) assert.equal((await t.retry.noteSent({ payload }, accepted)).refused, null);
      rail.says = { state: "landed", tx: "0xabc" };
      s.retry.forgetLooks();
      assert.equal((await get(url, header)).status, twice ? 409 : 200);
      if (!twice) assert.deepEqual(await t.retry.noteSent({ payload }, accepted), { refused: "used" }, "it gave its answer");
    } finally { s.close(); t.close(); }
  }
});

test("a slow store says first that a payment gave its answer: nobody waits for the rest, and it is not sent", async () => {
  const store = shared();
  const s = await boot({ store, rail: chain(), onSettle: async () => { throw new Error("timed out"); } });
  const never = () => new Promise(() => {});
  const t = await boot({ store: { ...store, claim: never, put: never }, lookMs: 200 });
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const header = await pay(url, privateKeyToAccount(generatePrivateKey()), "pay_0123456789abcdef");
    const { payload, accepted } = JSON.parse(Buffer.from(header, "base64").toString());
    assert.equal((await get(url, header)).status, 409);
    assert.equal((await t.retry.noteSent({ payload }, accepted)).refused, null, "it can't tell yet");
    s.rail.says = { state: "landed", tx: "0xabc" };
    s.retry.forgetLooks();
    assert.equal((await get(url, header)).status, 200);
    const u = await boot({ store: { ...store, claim: never, put: never }, lookMs: 200 });
    try { assert.deepEqual(await u.retry.noteSent({ payload }, accepted), { refused: "used" }); } finally { u.close(); }
  } finally { s.close(); t.close(); }
});

test("one process gives the answer on the chain's word while another sends the same payment: never both, whatever the order of their steps", async () => {
  const NONCE = `0x${"7".repeat(64)}`, FROM = `0x${"5".repeat(40)}`;
  const accepted = { scheme: "exact", network: BASE, amount: "10000", asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", payTo: PAY_TO, extra: { name: "USD Coin", version: "2" } };
  const payment = { x402Version: 2, accepted, payload: { signature: "0x", authorization: { from: FROM, to: PAY_TO, value: "10000", validAfter: "0", validBefore: "9999999999", nonce: NONCE } } };
  const terms = createRail().describe(payment, accepted);
  assert.ok(terms);
  let alone = 0;
  for (let order = 0; order < 256; order++) {
    const store = shared();
    const steps = [];
    const turn = (who) => new Promise((go) => steps.push({ who, go }));
    const slow = (who) => Object.fromEntries(["get", "put", "claim", "del"].map((k) => [k, async (...args) => { await turn(who); return store[k](...args); }]));
    // The run that sent it was in a process that is gone; its two marks are in the store.
    const first = createUsedIds({ store, rail: createRail() });
    const run = first.start("buyer", "request", `auth:${BASE}:${FROM}:${NONCE}`);
    await run.go(() => first.beforeSettle({ paymentPayload: payment, requirements: accepted }));
    for (const k of store.kept.keys()) if (k.startsWith("payment-lock ")) store.kept.delete(k); // it counts for two minutes
    assert.equal(store.kept.size, 2);
    const a = createUsedIds({ store: slow("a"), rail: createRail() }), b = createUsedIds({ store: slow("b"), rail: createRail() });
    let gives, sends, left = 2;
    a.answering({ terms, run: run.run }).then((x) => { gives = x; left--; });
    b.noteSent(payment, accepted).then((x) => { sends = !x.refused; left--; });
    for (let n = 0; left; n++) {
      await new Promise((r) => setImmediate(r));
      if (!steps.length) continue;
      const who = (order >> n % 8) & 1 ? "a" : "b";
      steps.splice(Math.max(0, steps.findIndex((x) => x.who === who)), 1)[0].go();
    }
    assert.ok(!(gives && sends), `order ${order.toString(2)}: two answers`);
    if (gives || sends) alone++;
  }
  assert.ok(alone > 100, "and mostly one of them");
});

test("a payment that gave its answer is known in this process too, also after the facilitator refused it once more", async () => {
  const rail = chain();
  const s = await boot({ rail, onSettle: async () => { throw new Error("timed out"); } });
  try {
    const url = `${s.base}/signal/BTC-USDT`;
    const header = await pay(url, privateKeyToAccount(generatePrivateKey()), "pay_0123456789abcdef");
    assert.equal((await get(url, header)).status, 409);
    rail.says = { state: "landed", tx: "0xabc" };
    s.retry.forgetLooks();
    assert.equal((await get(url, header)).status, 200);
    const { payload, accepted } = JSON.parse(Buffer.from(header, "base64").toString());
    await s.server.onSettleFailureHooks[0]({ paymentPayload: { payload, accepted }, requirements: accepted, result: { errorReason: "insufficient_funds" } });
    for (let i = 0; i < 2; i++) assert.deepEqual(await s.retry.noteSent({ payload }, accepted), { refused: "used" });
  } finally { s.close(); }
});

test("the chain freed the id, but the new payment is being used elsewhere: the refusal doesn't say that the id is free", async () => {
 for (const early of [true, false]) { // before this one is verified, or only while it is worked for
  const store = shared();
  let use = async () => {};
  const s = await boot({ store, rail: chain({ state: "never", check: checked("expired", "free", 400) }), settleOk: () => false, onServe: () => use() });
  const t = await boot({ store });
  try {
    const url = `${s.base}/signal/BTC-USDT`, buyer = privateKeyToAccount(generatePrivateKey()), id = "pay_0123456789abcdef";
    assert.equal((await get(url, await pay(url, buyer, id))).status, 402);
    const next = await pay(url, buyer, id);
    const { payload, accepted } = JSON.parse(Buffer.from(next, "base64").toString());
    let hold;
    use = async () => { hold ??= await t.retry.noteSent({ payload }, accepted); };
    if (early) await use();
    const served = s.counts().served, refused = await get(url, next);
    assert.deepEqual([refused.status, early ? (await refused.json()).code : whyOf(refused), refused.headers.get("x-payment-id-check")], [409, "payment_in_use", null], `early ${early}`);
    assert.equal(s.counts().served - served, early ? 0 : 1);
    hold.done(false);
  } finally { s.close(); t.close(); }
 }
});

test("settled, and the process stopped before its answer left: where the chain can't be asked, another process gives that answer", async () => {
  for (const [route, status] of [["BTC-USDT", 200], ["WORK", 409]]) {
    const store = shared(), rail = { describe: () => null, outcome: async () => ({ state: "unknown" }) };
    const s = await boot({ store, rail }), t = await boot({ store, rail });
    let settled = false;
    s.server.onAfterSettle(() => { settled = true; return new Promise(() => {}); });
    const hangUp = new AbortController();
    try {
      const url = `${s.base}/signal/${route}`;
      const header = await pay(url, privateKeyToAccount(generatePrivateKey()), "pay_0123456789abcdef");
      const first = fetch(url, { headers: { "payment-signature": header }, signal: hangUp.signal }).catch(() => null);
      while (!settled) await new Promise((r) => setTimeout(r, 2));
      await new Promise((r) => setTimeout(r, 20));
      const second = await get(`${t.base}/signal/${route}`, header);
      assert.equal(second.status, status, `${route}: work that comes after a payment is only done once that is known to have landed`);
      if (status === 200) assert.deepEqual(await second.json(), { pair: route, n: 1 });
      assert.deepEqual(t.counts(), { settled: 0, served: 0 });
      hangUp.abort(); await first;
    } finally { s.close(); t.close(); }
  }
});

test("on the chain's word too, an id is written down as paid after its answer; and an answer another process stored meanwhile is found", { timeout: 20_000 }, async () => {
  const store = shared();
  const s = await boot({ store, onSettle: async () => { throw new Error("timed out"); } });
  const rail = chain({ state: "landed", tx: "0xabc" });
  const order = [];
  const t = await boot({ store: { ...store, put: async (k, v) => { if (k.startsWith("GET ")) await new Promise((r) => setTimeout(r, 20)); if (/^(GET|id-use) /.test(k)) order.push(k.split(" ")[0]); return store.put(k, v); } }, rail });
  try {
    const url = (x) => `${x.base}/signal/BTC-USDT`;
    const header = await pay(url(s), privateKeyToAccount(generatePrivateKey()), "pay_0123456789abcdef");
    assert.equal((await get(url(s), header)).status, 409);
    const kept = new Map(store.kept);
    assert.equal((await get(url(t), header)).status, 200);
    while (order.length < 2) await new Promise((r) => setTimeout(r, 5));
    assert.deepEqual(order, ["GET", "id-use"]);
    // The same moment again for a third one, that hears "sent" just before the answer is stored and the one that waited goes.
    const answered = [...store.kept].find(([k]) => k.startsWith("GET "));
    store.kept.clear();
    for (const [k, v] of kept) store.kept.set(k, v);
    const u = await boot({ store: { ...store, get: async (k) => { if (k.startsWith("unpaid ")) { store.kept.delete(k); store.kept.set(...answered); } return store.get(k); } }, rail });
    try {
      const r = await get(url(u), header);
      assert.deepEqual([r.status, (await r.json()).n], [200, 1]);
    } finally { u.close(); }
  } finally { s.close(); t.close(); }
});

test("the ids kept in memory have a limit: the oldest go first", async () => {
  const used = createUsedIds({ max: 2 });
  for (const buyer of ["a", "b", "c"]) used.paid(buyer, { request: "one", payment: "p" });
  assert.equal(used.size(), 2);
  assert.deepEqual(["a", "b", "c"].map((buyer) => used.known(buyer)?.request), [undefined, "one", "one"]);
});

test("an answer of its own in the store always goes before a refusal", async () => {
  const kept = new Map();
  let slow = 0;
  const store = { get: async (k) => { if (slow) await new Promise((r) => setTimeout(r, slow)); return kept.get(k) ?? null; }, put: async (k, v) => { kept.set(k, v); }, claim: async () => null, del: async (k) => { kept.delete(k); } };
  const answersOnly = { ...store, put: async (k, v) => { if (!k.startsWith("id-use ")) kept.set(k, v); } };
  const quiet = { warn() {} };
  // Before ids were remembered, one id could buy two things. After the restart both answers are still there.
  for (const q of ["a", "b"]) {
    const old = await stub({ store: answersOnly, log: quiet });
    try { assert.equal((await old.buy({ q })).status, 200); } finally { old.close(); }
  }
  const s = await stub({ store, log: quiet });
  try {
    for (const q of ["a", "b", "a"]) assert.deepEqual(await (await s.buy({ q })).json(), { q });
    assert.deepEqual(s.seen, [], "nothing bought again");
    assert.equal((await s.buy({ q: "c" })).status, 200, "nothing says what the id was for");
    assert.deepEqual(await (await s.buy({ q: "a" })).json(), { q: "a" }, "still its own answer");
    assert.equal((await s.buy({ q: "d" })).status, 409);
  } finally { s.close(); }
  // The other request is still asking the store when the real retry comes in.
  const id = "pay_fedcba9876543210";
  const first = await stub({ store, log: quiet });
  try { assert.equal((await first.buy({ q: "a" }, { id })).status, 200); } finally { first.close(); }
  slow = 60;
  const later = await stub({ store, log: quiet });
  try {
    const mistake = later.buy({ q: "b" }, { id });
    await new Promise((r) => setTimeout(r, 20));
    assert.deepEqual(await (await later.buy({ q: "a" }, { id })).json(), { q: "a" });
    assert.equal((await mistake).status, 409);
    assert.deepEqual(later.seen, []);
  } finally { later.close(); }
});

test("money that was sent back leaves the id free for the same request once its answer is gone", async () => {
  let clock = 1000, runs = 0;
  const retry = createPaymentRetry({ ttlMs: 5000, holdMs: 35_000, now: () => clock, log: { warn() {} } });
  const app = express();
  app.use(retry.middleware);
  app.get(["/a", "/b"], (_req, res) => { runs++; res.locals.keepForRetry = true; res.status(502).json({ error: "the seller failed; your CCD was sent back" }); });
  const http = await new Promise((resolve) => { const h = app.listen(0, "127.0.0.1", () => resolve(h)); });
  const header = Buffer.from(JSON.stringify({ x402Version: 2, accepted: { network: "ccd:x" }, payload: { submittedTransaction: { hash: "ab".repeat(32) } }, extensions: { "payment-identifier": { info: { required: false, id: "pay_0123456789abcdef" } } } })).toString("base64");
  const ask = async (path) => (await get(`http://127.0.0.1:${http.address().port}${path}`, header)).status;
  try {
    const inEurr = async () => (await get(`http://127.0.0.1:${http.address().port}/a`, alter(header, (p) => { p.accepted.asset = "EURR"; }))).status;
    assert.deepEqual([await ask("/a"), await ask("/a"), await inEurr(), runs], [502, 502, 502, 1]);
    clock = 7000;
    assert.deepEqual([await ask("/b"), runs], [409, 1], "another request");
    assert.deepEqual([await ask("/a"), runs], [502, 2]);
    clock = 14_000; // the money is back, so also in another coin
    assert.deepEqual([await inEurr(), runs], [502, 3]);
  } finally { http.close(); }
});

test("test_only is true of every verdict: each of them comes by in these tests", () => {
  const here = fs.readFileSync(process.argv[1], "utf8").split("test_only is true of every verdict")[0];
  for (const verdict of Object.keys(VERDICTS)) assert.match(here, new RegExp(`verdict=${verdict}\\b|"${verdict}"`), verdict);
});
