// Partner API keys (src/partner-keys.js): a marketplace such as Orthogonal calls the paid routes with one key instead
// of an x402 payment. A good key skips the paywall; a wrong key is a 401; no key gets the usual 402.
import test from "node:test";
import assert from "node:assert/strict";
import express from "express";
import { partnerKeys, parsePartnerKeys, keyOf } from "../src/partner-keys.js";

const KEY = "orthogonal-test-key-0123456789abcdef";
const priceOf = (req) => (req.method === "POST" && req.path === "/v1/check" ? 0.01 : null);

test("parse: name=key pairs; bad names and short keys are left out", () => {
  const p = parsePartnerKeys(`orthogonal=${KEY}, short=abc, Bad Name=${KEY}, other=${"x".repeat(24)}`);
  assert.deepEqual(p.map((x) => x.name), ["orthogonal", "other"]);
  assert.equal(parsePartnerKeys("").length, 0);
});

test("keyOf: X-API-Key first, else Bearer; an MPP Payment credential is not a key", () => {
  assert.equal(keyOf({ headers: { "x-api-key": " k1 ", authorization: "Bearer k2" } }), "k1");
  assert.equal(keyOf({ headers: { authorization: "Bearer k2" } }), "k2");
  assert.equal(keyOf({ headers: { authorization: "Payment abc" } }), null);
  assert.equal(keyOf({ headers: {} }), null);
});

// A tiny app like server.js: partner keys before a fake paywall, then the check.
async function app(value) {
  const a = express();
  a.use(partnerKeys({ value, priceOf }));
  a.use((req, res, next) => (req.fizzlCredits || !priceOf(req) ? next() : res.status(402).json({ error: "payment required" })));
  a.post("/v1/check", (req, res) => res.json({ verdict: "green", partner: req.fizzlCredits?.partner ?? null, usd: req.fizzlCredits?.usd ?? null }));
  a.get("/health", (req, res) => res.json({ ok: true }));
  const server = a.listen(0, "127.0.0.1");
  await new Promise((ok) => server.once("listening", ok));
  return { base: `http://127.0.0.1:${server.address().port}`, close: () => server.close() };
}

test("a good key is answered and billed to the partner; a wrong key 401; no key 402; free routes untouched", async () => {
  const s = await app(`orthogonal=${KEY}`);
  try {
    let r = await fetch(`${s.base}/v1/check`, { method: "POST", headers: { "x-api-key": KEY } });
    assert.equal(r.status, 200);
    assert.deepEqual(await r.json(), { verdict: "green", partner: "orthogonal", usd: 0.01 });
    assert.equal(r.headers.get("cache-control"), "private, no-store");
    r = await fetch(`${s.base}/v1/check`, { method: "POST", headers: { authorization: `Bearer ${KEY}` } });
    assert.equal(r.status, 200);
    r = await fetch(`${s.base}/v1/check`, { method: "POST", headers: { "x-api-key": "wrong-key-wrong-key-wrong-key" } });
    assert.equal(r.status, 401);
    assert.equal((await r.json()).error, "invalid_api_key");
    r = await fetch(`${s.base}/v1/check`, { method: "POST" });
    assert.equal(r.status, 402);
    r = await fetch(`${s.base}/health`, { headers: { "x-api-key": "wrong-key-wrong-key-wrong-key" } });
    assert.equal(r.status, 200, "a free route ignores the key");
    r = await fetch(`${s.base}/v1/check`, { method: "POST", headers: { "x-api-key": KEY, "x-credit-key": "c" } });
    assert.equal(r.status, 402, "a request with a credit key is left to the paywall");
  } finally { s.close(); }
});

test("off without PARTNER_API_KEYS: a key changes nothing", async () => {
  const s = await app("");
  try {
    const r = await fetch(`${s.base}/v1/check`, { method: "POST", headers: { "x-api-key": KEY } });
    assert.equal(r.status, 402);
  } finally { s.close(); }
});
