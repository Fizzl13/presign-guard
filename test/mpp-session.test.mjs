// MPP sessions (src/mpp-session.js): the session challenge rides along on every 402, a session credential is
// checked before the charge middleware and the x402 paywall, and channel state is kept in an atomic store.
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { spawn, spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import express from "express";
import { generatePrivateKey } from "viem/accounts";
import { createMppSession, credentialIntent, redisAtomic, sessionStore } from "../src/mpp-session.js";
import { freePort } from "./fixtures/free-port.mjs";

const require = createRequire(import.meta.url);
const { createMppPay } = require("../src/mpp-pay.cjs");
const RECIPIENT = "0x6B0F4651eD42893ab58139938175E4a69f175F25";
const ROUTES = { "POST /v1/check": "$0.005" };
const quiet = { warn() {} };
const session = (over = {}) => createMppSession({ operatorKey: generatePrivateKey(), recipient: RECIPIENT, secret: "s", realm: "presign.test", publicUrl: "https://presign.test", routes: ROUTES, store: sessionStore(null), log: quiet, ...over });
const encode = (obj) => Buffer.from(JSON.stringify(obj)).toString("base64url");

async function serve(...middleware) {
  const app = express();
  app.use(express.json());
  for (const m of middleware) app.use(m);
  let ran = 0;
  app.post("/v1/check", (req, res) => (req.mppPaid ? (ran++, res.json({ ok: true })) : res.status(402).json({ error: "pay" })));
  const server = await new Promise((r) => { const s = http.createServer(app).listen(0, () => r(s)); });
  return { url: `http://127.0.0.1:${server.address().port}`, ran: () => ran, close: () => new Promise((r) => server.close(r)) };
}

test("off without an operator key, a recipient, a secret or a store", () => {
  for (const missing of ["operatorKey", "recipient", "secret", "store"]) assert.equal(session({ [missing]: undefined }), null, missing);
  assert.throws(() => session({ chainId: 1 }), /unknown Tempo chain/);
  const s = session();
  assert.match(s.operator, /^0x[0-9a-fA-F]{40}$/);
  assert.equal(s.recipient, RECIPIENT);
  assert.equal(s.chainId, 4217);
});

test("credentialIntent reads the intent without verifying anything", () => {
  assert.equal(credentialIntent(`Payment ${encode({ challenge: { intent: "session" } })}`), "session");
  assert.equal(credentialIntent(`Payment ${encode({ challenge: { intent: "charge" } })}`), "charge");
  assert.equal(credentialIntent("Bearer abc"), null);
  assert.equal(credentialIntent("Payment !!!"), null);
  assert.equal(credentialIntent(undefined), null);
});

test("a 402 carries the session challenge next to the MPP charge one", async () => {
  const s = session();
  const charge = createMppPay({ secret: "s", realm: "presign.test", recipient: RECIPIENT, routes: ROUTES, facilitator: { verify() {}, settle() {} }, log: quiet });
  const srv = await serve(s.middleware, (req, res, next) => (req.mppPaid ? next() : charge.middleware(req, res, next)));
  try {
    const res = await fetch(`${srv.url}/v1/check`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
    assert.equal(res.status, 402);
    const www = res.headers.get("www-authenticate");
    assert.match(www, /intent="charge"/);
    assert.match(www, /intent="session"/);
    assert.match(www, /method="tempo"/);
    // The session request names the payee (not the operator) and the price in USDC.e base units.
    const sessionPart = www.split(/,\s*(?=Payment )/).find((p) => /intent="session"/.test(p));
    const request = JSON.parse(Buffer.from(/request="([^"]+)"/.exec(sessionPart)[1], "base64url").toString("utf8"));
    assert.equal(request.recipient.toLowerCase(), RECIPIENT.toLowerCase());
    assert.equal(request.amount, "5000");
    assert.equal(request.suggestedDeposit, "1000000", "a $1 deposit, so a channel covers many calls");
    // Unpaid routes are left alone.
    const free = await fetch(`${srv.url}/healthz`);
    assert.equal(free.headers.get("www-authenticate"), null);
  } finally { await srv.close(); }
});

test("offer: false leaves the session challenge out of the 402 (the MPP charge one stays)", async () => {
  const s = session({ offer: false });
  assert.equal(s.offer, false);
  const charge = createMppPay({ secret: "s", realm: "presign.test", recipient: RECIPIENT, routes: ROUTES, facilitator: { verify() {}, settle() {} }, log: quiet });
  const srv = await serve(s.middleware, (req, res, next) => (req.mppPaid ? next() : charge.middleware(req, res, next)));
  try {
    const res = await fetch(`${srv.url}/v1/check`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
    assert.equal(res.status, 402);
    const www = res.headers.get("www-authenticate");
    assert.match(www, /intent="charge"/);
    assert.doesNotMatch(www, /intent="session"/);
  } finally { await srv.close(); }
});

test("a session credential that doesn't check out is refused before the route runs", async () => {
  const srv = await serve(session().middleware);
  try {
    const bogus = encode({ challenge: { id: "x", realm: "presign.test", method: "tempo", intent: "session", request: "e30" }, payload: { action: "voucher", channelId: `0x${"ab".repeat(32)}`, cumulativeAmount: "5000", signature: "0x00" } });
    const res = await fetch(`${srv.url}/v1/check`, { method: "POST", headers: { "content-type": "application/json", authorization: `Payment ${bogus}` }, body: "{}" });
    assert.equal(res.status, 402);
    assert.equal(srv.ran(), 0);
  } finally { await srv.close(); }
});

// mppx answers a top-up, a close and a voucher without a request itself (withReceipt gives its 204, not the response
// passed in): nothing is charged, so the route must not run. A charged call gets our own response back.
test("a top-up or close is answered by mppx, not with a paid answer", async () => {
  const id = `0x${"ab".repeat(32)}`;
  const store = sessionStore(null);
  const mppx = (managed) => () => ({ session: () => async () => ({ status: 200, withReceipt: (res) => { const r = managed ? new Response(null, { status: 204 }) : res; r.headers.set("payment-receipt", "rcpt"); return r; } }) });
  const call = async (action, managed) => {
    const seen = {};
    const srv = await serve(session({ store, create: mppx(managed) }).middleware, (req, res, next) => { res.on("finish", () => Object.assign(seen, res.locals)); next(); });
    try {
      const credential = encode({ challenge: { intent: "session" }, payload: { action, channelId: id } });
      const res = await fetch(`${srv.url}/v1/check`, { method: "POST", headers: { "content-type": "application/json", authorization: `Payment ${credential}` }, body: "{}" });
      return { status: res.status, receipt: res.headers.get("payment-receipt"), body: await res.text(), ran: srv.ran(), paid: seen.mppPayment ?? null };
    } finally { await srv.close(); }
  };
  for (const action of ["topUp", "close"]) assert.deepEqual(await call(action, true), { status: 204, receipt: "rcpt", body: "", ran: 0, paid: null }, action);
  assert.deepEqual(await store.get("fizzl:channels"), [id], "the channel is still followed for settlement");
  const paid = await call("voucher", false);
  assert.equal(paid.status, 200);
  assert.equal(paid.ran, 1);
  assert.equal(paid.paid.usd, 0.005);
});

test("a top-up or close for a GET route comes as a POST and reaches mppx too; a voucher does not", async () => {
  const asked = [];
  const create = () => ({ session: (o) => async () => { asked.push(o.amount); return { status: 200, withReceipt: () => new Response(null, { status: 204 }) }; } });
  const s = session({ routes: { ...ROUTES, "GET /v1/token/:address": "$0.02" }, create });
  const srv = await serve(s.middleware);
  try {
    const call = async (action, path, method = "POST") => (await fetch(`${srv.url}${path}`, { method, headers: { authorization: `Payment ${encode({ challenge: { intent: "session" }, payload: { action, channelId: `0x${"ab".repeat(32)}` } })}` } })).status;
    for (const action of ["topUp", "close"]) assert.equal(await call(action, "/v1/token/0x1?chain=base"), 204, action);
    assert.deepEqual(asked, ["0.02", "0.02"]);
    assert.equal(await call("voucher", "/v1/token/0x1"), 404, "a call is paid on the route's own method");
    assert.equal(await call("close", "/v1/unknown"), 404);
    assert.equal(asked.length, 2);
  } finally { await srv.close(); }
});

test("sweep: nothing to settle without channels, finalized channels are dropped", async () => {
  const store = sessionStore(null);
  const s = session({ store });
  assert.deepEqual(await s.sweep(), []);
  const id = `0x${"cd".repeat(32)}`;
  await store.put("fizzl:channels", [id]);
  await store.put(id, { channelId: id, finalized: true, highestVoucher: null, highestVoucherAmount: 0n, settledOnChain: 0n });
  assert.deepEqual(await s.sweep(), []);
  assert.deepEqual(await store.get("fizzl:channels"), []);
});

test("redisAtomic: updates to one key run in order, replay markers expire", async () => {
  const data = new Map();
  const sets = [];
  const client = {
    async get(k) { await new Promise((r) => setTimeout(r, Math.random() * 5)); return data.get(k) ?? null; },
    async set(k, v, opts) { sets.push(opts ?? null); await new Promise((r) => setTimeout(r, Math.random() * 5)); data.set(k, v); },
    async del(k) { data.delete(k); },
    async eval(script, { keys: [k], arguments: [there, was, op, value, until] }) { return swap(data, k, there, was, op, value, until); },
  };
  const a = redisAtomic(client);
  const bump = () => a.update("n", (cur) => ({ op: "set", value: String(Number(cur ?? 0) + 1), result: Number(cur ?? 0) + 1 }));
  const results = await Promise.all(Array.from({ length: 20 }, bump));
  assert.deepEqual(results, Array.from({ length: 20 }, (_, i) => i + 1));
  assert.equal(data.get("n"), "20");
  assert.equal(await a.update("n", () => ({ op: "delete", result: "gone" })), "gone");
  assert.equal(data.has("n"), false);
  // A throwing update doesn't block the next one.
  await assert.rejects(a.update("n", () => { throw new Error("boom"); }));
  assert.equal(await bump(), 1);
  sets.length = 0;
  const expires = Date.now() + 60_000;
  await a.set("r", JSON.stringify({ type: "mppx:replay", expires }));
  await a.set("plain", JSON.stringify({ a: 1 }));
  assert.deepEqual(sets, [{ PXAT: expires }, null]);
});

// What the script in src/mpp-session.js does, on a Map.
function swap(data, k, there, was, op, value, until) {
  if (there === "0" ? data.has(k) : data.get(k) !== was) return 0;
  if (op === "delete") data.delete(k); else data.set(k, value);
  if (until) data.until = { ...data.until, [k]: Number(until) };
  return 1;
}

test("redisAtomic: two processes on one store never both spend the same balance", async () => {
  const data = new Map([["c", "0"]]);
  let evals = 0;
  const client = {
    async get(k) { const v = data.get(k) ?? null; await new Promise((r) => setTimeout(r, Math.random() * 3)); return v; },
    async eval(script, { keys: [k], arguments: args }) { evals++; await new Promise((r) => setTimeout(r, Math.random() * 3)); return swap(data, k, ...args); },
  };
  const [a, b] = [redisAtomic(client), redisAtomic(client)];
  // A voucher for 10 calls, 20 requests over both.
  const spend = (p) => p.update("c", (cur) => (Number(cur) < 10 ? { op: "set", value: String(Number(cur) + 1), result: true } : { op: "noop", result: false }));
  const paid = await Promise.all(Array.from({ length: 20 }, (_, i) => spend(i % 2 ? a : b)));
  assert.deepEqual([paid.filter(Boolean).length, data.get("c")], [10, "10"]);
  assert.ok(evals > 10, "some of them came in between");
  // Also for a key that isn't there yet, and one that the other just took away.
  const take = (p) => p.update("one", (cur) => (cur == null ? { op: "set", value: "x", result: true } : { op: "noop", result: false }));
  assert.equal((await Promise.all([take(a), take(b)])).filter(Boolean).length, 1);
  const drop = (p) => p.update("one", (cur) => (cur == null ? { op: "noop", result: false } : { op: "delete", result: true }));
  assert.equal((await Promise.all([drop(a), drop(b)])).filter(Boolean).length, 1);
  assert.equal(data.has("one"), false);
  // A replay marker that an update writes expires as well.
  const expires = Date.now() + 60_000;
  await a.update("r", () => ({ op: "set", value: JSON.stringify({ type: "mppx:replay", expires }), result: null }));
  assert.deepEqual(data.until, { r: expires });
  // Changed by somebody else each time: it gives up, and nothing is written.
  const busy = redisAtomic({ get: async () => "1", eval: async () => 0 });
  await assert.rejects(busy.update("c", () => ({ op: "set", value: "2", result: true })), /changed 32 times/);
});

test("redisAtomic: the same with the script itself, on a real Redis", { skip: spawnSync("redis-server", ["--version"]).status !== 0 && "redis-server not installed", timeout: 20_000 }, async (t) => {
  const port = await freePort();
  const proc = spawn("redis-server", ["--port", String(port), "--save", "", "--appendonly", "no"], { stdio: "ignore" });
  t.after(() => proc.kill());
  const { createClient } = require("redis");
  const clients = await Promise.all([0, 1].map(async () => {
    const c = createClient({ url: `redis://127.0.0.1:${port}` });
    c.on("error", () => {}); // until it is up
    await c.connect();
    t.after(() => c.close());
    return c;
  }));
  const stores = clients.map(redisAtomic), [c] = clients;
  const each = (n, fn) => Promise.all(Array.from({ length: n }, (_, i) => fn(stores[i % 2], i)));
  for (let round = 0; round < 10; round++) {
    // A key that isn't there yet, a balance for 10 of 20 requests, and a key that is taken away.
    const made = await each(4, (s) => s.update("new", (was) => (was == null ? { op: "set", value: "0", result: true } : { op: "noop", result: false })));
    const paid = await each(20, (s) => s.update("new", (was) => (Number(was) < 10 ? { op: "set", value: String(Number(was) + 1), result: true } : { op: "noop", result: false })));
    const left = await c.get("new");
    const gone = await each(4, (s) => s.update("new", (was) => (was == null ? { op: "noop", result: false } : { op: "delete", result: true })));
    assert.deepEqual([made, paid, gone].map((x) => x.filter(Boolean).length), [1, 10, 1]);
    assert.deepEqual([left, await c.get("new")], ["10", null]);
  }
  const expires = Date.now() + 60_000;
  await stores[0].update("r", () => ({ op: "set", value: JSON.stringify({ type: "mppx:replay", expires }), result: null }));
  await stores[0].update("plain", () => ({ op: "set", value: "1", result: null }));
  assert.deepEqual([await c.pExpireTime("r"), await c.pExpireTime("plain")], [expires, -1]);
});
