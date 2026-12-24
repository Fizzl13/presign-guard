import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import express from "express";
import { withCreditsHint, CDP_DESCRIPTION_MAX, creditCosts, creditsRouter, describeRedisUrl, normalizeRedisUrl, hashKey, isKey, memoryStore, newKey, packGate, packRoutes, payWithCredits, redisStore, CREDIT_HEADER, PACKS } from "../src/credits.js";
import { x402Routes } from "../src/presign-guard.js";
import { freePort } from "./fixtures/free-port.mjs";

const PAY_TO = "0x6B0F4651eD42893ab58139938175E4a69f175F25";
const COSTS = creditCosts(x402Routes(PAY_TO));

test("credit costs follow the x402 prices in cents", () => {
  assert.deepEqual(COSTS, { "POST /v1/check": 1, "POST /v1/check/explain": 3, "GET /v1/token": 1, "POST /v1/token/verdict": 1, "GET /v1/approvals": 2, "GET /v1/screen": 1, "GET /v1/screen/batch": 15, "POST /v1/injection": 1 });
});

test("pack routes: 100 for $0.80 and 1000 for $7.00, on Base and Solana", () => {
  const routes = packRoutes("eip155:8453", PAY_TO, { network: "solana:x", payTo: "So1ana" });
  assert.deepEqual(Object.keys(routes), ["GET /v1/credits/100", "GET /v1/credits/1000"]);
  assert.equal(routes["GET /v1/credits/100"].accepts[0].price, "$0.80");
  assert.equal(routes["GET /v1/credits/1000"].accepts[1].price, "$7.00");
  assert.equal(routes["GET /v1/credits/1000"].accepts[1].network, "solana:x");
  assert.equal(PACKS["1000"].credits, 1000);
});

test("keys: random, well-formed, stored only as a hash", () => {
  const a = newKey(), b = newKey();
  assert.ok(isKey(a) && isKey(b) && a !== b);
  assert.ok(!isKey("pgc_short") && !isKey(undefined));
  assert.match(hashKey(a), /^[0-9a-f]{64}$/);
});

// A tiny app like server.js: credits before a fake paywall, then the routes.
function app(store) {
  const a = express();
  a.use(express.json());
  a.use(payWithCredits({ store, costs: COSTS }));
  a.use((req, res, next) => (req.fizzlCredits || !COSTS[`${req.method} ${req.path}`] ? next() : res.status(402).json({ error: "payment required" })));
  a.post("/v1/check", (req, res) => (req.body.bad ? res.status(400).json({ error: "invalid_request" }) : res.json({ verdict: "green" })));
  a.get("/v1/approvals", (_req, res) => res.json({ verdict: "green" }));
  a.use(creditsRouter(express, { store, costs: COSTS, publicUrl: "https://pg.test" }));
  return a;
}

async function withServer(store, fn) {
  const server = app(store).listen(0);
  const base = `http://127.0.0.1:${server.address().port}`;
  try { await fn(base); } finally { server.close(); }
}

async function flow(store) {
  await withServer(store, async (base) => {
    // Buying (the paywall in front is skipped here) returns a key and the pack size.
    const bought = await (await fetch(`${base}/v1/credits/100`)).json();
    assert.equal(bought.credits, 100);
    assert.ok(isKey(bought.credit_key));
    const H = { [CREDIT_HEADER]: bought.credit_key, "content-type": "application/json" };

    let r = await fetch(`${base}/v1/check`, { method: "POST", headers: H, body: "{}" });
    assert.equal(r.status, 200);
    assert.equal(r.headers.get("x-credit-status"), "paid");
    assert.equal(r.headers.get("x-credits-remaining"), "99");

    r = await fetch(`${base}/v1/approvals?chain=base&address=0x1`, { headers: H });
    assert.equal(r.headers.get("x-credits-remaining"), "97");

    // A failed call gives its credits back.
    r = await fetch(`${base}/v1/check`, { method: "POST", headers: H, body: JSON.stringify({ bad: true }) });
    assert.equal(r.status, 400);
    await new Promise((ok) => setTimeout(ok, 50));
    let bal = await (await fetch(`${base}/v1/credits`, { headers: H })).json();
    assert.equal(bal.credits, 97);
    assert.ok(bal.expires_at);

    // No key, a malformed key or an unknown key: the normal 402.
    r = await fetch(`${base}/v1/check`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
    assert.equal(r.status, 402);
    r = await fetch(`${base}/v1/check`, { method: "POST", headers: { ...H, [CREDIT_HEADER]: "nope" }, body: "{}" });
    assert.equal(r.status, 402);
    assert.equal(r.headers.get("x-credit-status"), "invalid");
    r = await fetch(`${base}/v1/check`, { method: "POST", headers: { ...H, [CREDIT_HEADER]: newKey() }, body: "{}" });
    assert.equal(r.headers.get("x-credit-status"), "unknown");

    // Free info without a key; 404 for an unknown key.
    const info = await (await fetch(`${base}/v1/credits`)).json();
    assert.equal(info.packs["1000"].price_usd, "7.00");
    assert.equal((await fetch(`${base}/v1/credits`, { headers: { [CREDIT_HEADER]: newKey() } })).status, 404);
  });
}

test("credits flow with the memory store", () => flow(memoryStore()));

test("only the packs that are sold give a key", async () => {
  await withServer(memoryStore(), async (base) => {
    for (const size of ["constructor", "toString", "__proto__", "hasOwnProperty", "5"]) {
      const res = await fetch(`${base}/v1/credits/${size}`);
      assert.equal(res.status, 404, size);
    }
  });
});

test("too few credits: 402 and the balance stays", async () => {
  const store = memoryStore();
  const key = newKey();
  await store.issue(hashKey(key), 2, 365);
  await withServer(store, async (base) => {
    const H = { [CREDIT_HEADER]: key, "content-type": "application/json" };
    const r = await fetch(`${base}/v1/approvals?chain=base&address=0x1`, { headers: H });
    assert.equal(r.status, 200);
    const r2 = await fetch(`${base}/v1/check`, { method: "POST", headers: H, body: "{}" });
    assert.equal(r2.status, 402);
    assert.equal(r2.headers.get("x-credit-status"), "insufficient");
    assert.equal(r2.headers.get("x-credits-remaining"), "0");
  });
});

test("expired credits are gone", async () => {
  let t = 0;
  const store = memoryStore({ now: () => t });
  await store.issue("h", 10, 1);
  t = 86400_000 + 1;
  assert.equal(await store.balance("h"), null);
});

// Redis as credits.js uses it, with a connection that can drop (up) or hang (answers).
function fakeRedis() {
  const kept = new Map(), redis = { up: true, answers: true, kept, later: [] };
  const answer = (value) => (redis.answers ? Promise.resolve(value) : new Promise(() => {}));
  redis.connect = () => ({
    get isReady() { return redis.up; },
    on() {}, async connect() {},
    ping: () => answer("PONG"),
    set: async (k, v) => { await answer(); kept.set(k, Number(v)); return "OK"; },
    get: (k) => answer(kept.has(k) ? String(kept.get(k)) : null),
    ttl: () => answer(1000),
    // Asked while it is away: node-redis keeps it for later. While it hangs, the answer comes later too.
    eval: (script, { keys: [k], arguments: [n] }) => {
      const run = () => {
        if (/DECRBY/.test(script) && kept.get(k) < n) return -2 - kept.get(k);
        const left = kept.get(k) + (/DECRBY/.test(script) ? -n : Number(n)); kept.set(k, left); return left;
      };
      if (redis.up && redis.answers) return Promise.resolve(run());
      return new Promise((resolve, reject) => { redis.later.push(() => resolve(run())); redis.breaks = () => reject(new Error("Socket closed unexpectedly")); });
    },
  });
  redis.store = (log = { log() {}, warn() {} }) => redisStore("redis://127.0.0.1:1", { connect: redis.connect, log, answerMs: 40 });
  return redis;
}
const quiet = { log() {}, warn() {} };

test("no pack is sold while the store is away or doesn't answer, and none is given that couldn't be stored", async () => {
  const redis = fakeRedis(), store = await redis.store();
  const a = express();
  a.use(packGate(store));
  a.use((req, _res, next) => { if (redis.goes) redis.up = false; if (redis.hangs) redis.answers = false; next(); }); // the paywall
  a.use(creditsRouter(express, { store, costs: COSTS, publicUrl: "https://pg.test", log: quiet }));
  const server = a.listen(0), base = `http://127.0.0.1:${server.address().port}`;
  const get = async (path, headers) => { const res = await fetch(base + path, { headers }); return [res.status, await res.json()]; };
  try {
    const [, { credit_key }] = await get("/v1/credits/100");
    assert.equal((await get("/v1/credits"))[1].on_sale, true);
    redis.answers = false; // still connected, as far as it knows
    for (const path of ["/v1/credits/100", "/V1/Credits/1000", "/v1//credits/100", "/v1/credits%2f100", "/v1/%63redits/100"]) {
      const [status, body] = await get(path);
      assert.deepEqual([status, body.error], [503, "credits_unavailable"], path);
      assert.match(body.message, /not on sale right now/);
    }
    assert.match((await get("/v1/credits/"))[1].packs["100"].buy, /credits\/100$/, "what there is to buy isn't a sale");
    const balance = () => get("/v1/credits", { [CREDIT_HEADER]: credit_key });
    const [unread, why] = await balance();
    assert.deepEqual([unread, why.error], [503, "credits_unavailable"]);
    assert.match(why.message, /can't be read right now/);
    redis.answers = true;
    const { credits, on_sale } = (await balance())[1];
    assert.deepEqual([credits, on_sale], [100, true]);
    redis.hangs = true; // while the buyer's payment is being checked
    const [late, said] = await get("/v1/credits/100");
    assert.deepEqual([late, said.credit_key], [503, undefined]);
    assert.match(said.message, /could not be stored.*nothing was charged/);
    redis.hangs = false; redis.answers = true; redis.goes = true;
    assert.equal((await get("/v1/credits/100"))[0], 503);
    assert.equal(store.ready, false);
    assert.equal((await get("/v1/credits"))[1].on_sale, false);
    redis.goes = false; redis.up = true;
    assert.equal((await get("/v1/credits/100"))[0], 200, "back");
  } finally { server.close(); }
});

test("a store that is away or hangs: nobody waits for it, and credits it takes after all are given back", async () => {
  const redis = fakeRedis(), warned = [];
  const s = await redis.store({ log() {}, warn: (m) => warned.push(m) });
  const soon = () => new Promise((resolve) => setImmediate(resolve));
  const left = () => [...redis.kept.values()][0];
  await s.issue("h", 10, 365);
  redis.up = false;
  await assert.rejects(s.balance("h"), /not connected/);
  await assert.rejects(s.take("h", 5), /not connected/);
  await assert.rejects(s.issue("i", 5, 365), /not connected/);
  await assert.rejects(s.refund("h", 5), /did not answer/); // nobody waits until it is back
  redis.later.forEach((send) => send());
  assert.equal(left(), 15);
  redis.up = true; redis.later = [];
  redis.answers = false;
  await assert.rejects(s.balance("h"), /did not answer/);
  await assert.rejects(s.take("h", 4), /did not answer/);
  redis.answers = true;
  redis.later.forEach((send) => send());
  assert.equal(left(), 11);
  await soon();
  assert.equal(left(), 15, "taken late, and given back");
  // Too few of them: nothing was taken, so nothing is given back.
  redis.answers = false; redis.later = [];
  await assert.rejects(s.take("h", 16), /did not answer/);
  redis.answers = true;
  redis.later.forEach((send) => send());
  await soon();
  assert.equal(left(), 15);
  assert.deepEqual(warned, []);
  // The connection breaks before it said anything: that goes into the log.
  redis.answers = false;
  await assert.rejects(s.take("h", 1), /did not answer/);
  redis.breaks();
  await assert.rejects(s.refund("h", 1), /did not answer/);
  redis.breaks();
  await soon();
  assert.match(warned.join(), /1 of h: taken or not is unknown.*1 of h: given back or not is unknown/);
  // It took them late, and breaks while they are given back.
  warned.length = 0; redis.later = []; redis.answers = false;
  await assert.rejects(s.take("h", 2), /did not answer/);
  redis.later.forEach((send) => send());
  await soon();
  redis.breaks();
  await soon();
  assert.deepEqual(warned, ["[credits] 2 of h: given back or not is unknown (Socket closed unexpectedly)"]);
});

test("nobody waits longer than two seconds for the store", async (c) => {
  const redis = fakeRedis(), s = await redisStore("redis://127.0.0.1:1", { connect: redis.connect, log: quiet });
  redis.answers = false;
  c.mock.timers.enable({ apis: ["setTimeout"] });
  let up;
  s.up().then((is) => { up = is; });
  c.mock.timers.tick(1999);
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(up, undefined);
  c.mock.timers.tick(1);
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(up, false);
});

const hasRedis = spawnSync("redis-server", ["--version"]).status === 0;
test("credits flow against a real Redis", { skip: !hasRedis && "redis-server not installed" }, async () => {
  const port = await freePort();
  const proc = spawn("redis-server", ["--port", String(port), "--save", "", "--appendonly", "no"], { stdio: "ignore" });
  try {
    await new Promise((ok) => setTimeout(ok, 400));
    const store = await redisStore(`redis://127.0.0.1:${port}`);
    await flow(store);
    // Atomic: two parallel takes of 1 on a balance of 1, only one succeeds.
    await store.issue("race", 1, 1);
    const both = await Promise.all([store.take("race", 1), store.take("race", 1)]);
    assert.deepEqual(both.map((x) => x.ok).sort(), [false, true]);
    await store.close?.();
  } finally { proc.kill(); }
});

test("redis URL: forgiving about what gets pasted, never logs the password", () => {
  const good = "rediss://default:abc123@exact-chipmunk-1.upstash.io:6379";
  assert.equal(normalizeRedisUrl(good), good);
  assert.equal(normalizeRedisUrl(` "${good}" \n`), good);
  assert.equal(normalizeRedisUrl(`redis-cli --tls -u redis://default:abc123@exact-chipmunk-1.upstash.io:6379`), good);
  assert.equal(normalizeRedisUrl(`new Redis("${good}")`), good);
  assert.equal(normalizeRedisUrl("redis://127.0.0.1:6399"), "redis://127.0.0.1:6399");
  assert.equal(normalizeRedisUrl("https://exact-chipmunk-1.upstash.io"), null);
  assert.equal(normalizeRedisUrl("gQAAAAtoken"), null);
  assert.equal(describeRedisUrl(good), "rediss://exact-chipmunk-1.upstash.io:6379 (with password)");
  assert.doesNotMatch(describeRedisUrl(good), /abc123/);
});

test("redis store gives up quickly when it cannot connect", async () => {
  const t = Date.now();
  await assert.rejects(redisStore("redis://127.0.0.1:1", { timeoutMs: 1500 }), /no connection|ECONNREFUSED/);
  assert.ok(Date.now() - t < 5000);
});

test("credit hint never pushes a route description over the CDP limit", () => {
  const routes = { ...x402Routes(PAY_TO, "eip155:8453"), ...packRoutes("eip155:8453", PAY_TO) };
  routes["GET /long"] = { description: "x".repeat(470) };
  const hinted = withCreditsHint(routes);
  for (const [k, r] of Object.entries(hinted)) assert.ok([...r.description].length <= CDP_DESCRIPTION_MAX, `${k} is ${r.description.length}`);
  assert.match(hinted["POST /v1/check"].description, /\/v1\/credits/);
  assert.equal(hinted["GET /long"].description, "x".repeat(470));
});
