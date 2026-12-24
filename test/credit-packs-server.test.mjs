// The real server.js with credit packs on: a mock facilitator, a mock pass check and a local Redis, no network.
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { spawn, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { createClient } from "redis";
import { freePort } from "./fixtures/free-port.mjs";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const BUYER = "0x1111111111111111111111111111111111111111";
const b64 = (v) => Buffer.from(JSON.stringify(v)).toString("base64");
const hasRedis = spawnSync("redis-server", ["--version"]).status === 0;
const until = async (fn, ms = 30_000) => { const end = Date.now() + ms; while (Date.now() < end) { try { const r = await fn(); if (r) return r; } catch { /* not up yet */ } await new Promise((r) => setTimeout(r, 100)); } throw new Error("timed out"); };

test("credit packs on the real server: no vault credit and no replayed key, in any letter case", { skip: !hasRedis && "redis-server not installed", timeout: 90_000 }, async () => {
  let settles = 0;
  const mock = http.createServer(async (req, res) => {
    let body = "";
    for await (const chunk of req) body += chunk;
    res.setHeader("content-type", "application/json");
    const network = "eip155:84532";
    if (req.url.endsWith("/supported")) return res.end(JSON.stringify({ kinds: [{ x402Version: 2, scheme: "exact", network }], extensions: [], signers: {} }));
    if (req.url.endsWith("/verify")) return res.end(JSON.stringify({ isValid: true, payer: BUYER }));
    if (req.url.endsWith("/settle")) return res.end(JSON.stringify({ success: true, transaction: `0x${++settles}`, network, payer: BUYER }));
    res.end(JSON.stringify({ pass: { tier: "gold", until: Date.now() + 1e9 } }));
  });
  await new Promise((ok) => mock.listen(0, "127.0.0.1", ok));
  const mockUrl = `http://127.0.0.1:${mock.address().port}`;
  const redisPort = await freePort();
  const startRedis = () => spawn("redis-server", ["--port", String(redisPort), "--save", "", "--appendonly", "no"], { stdio: "ignore" });
  let redis = startRedis();
  const port = await freePort();
  const client = createClient({ url: `redis://127.0.0.1:${redisPort}` });
  client.on("error", () => {});
  await until(async () => { if (!client.isOpen) await client.connect(); return (await client.ping()) === "PONG"; });
  const server = spawn(process.execPath, ["server.js"], { cwd: ROOT, stdio: "ignore", env: { PATH: process.env.PATH, HOME: process.env.HOME, PORT: String(port), PAY_TO: "0x2222222222222222222222222222222222222222", X402_NETWORK: "eip155:84532", FACILITATOR_URL: mockUrl, PASS_STATUS_URL: mockUrl, PASS_JWKS_URL: mockUrl, CREDITS_REDIS_URL: `redis://127.0.0.1:${redisPort}`, BACKGROUND_JOBS: "off", PHISHING_LIST: "off", OFAC_SDN: "off", SIMULATION: "off", XRPL_PAY_TO: "off", PUBLIC_URL: `http://127.0.0.1:${port}` } });
  try {
    const base = `http://127.0.0.1:${port}`;
    await until(async () => (await fetch(`${base}/v1/credits/100`)).status === 402);
    let nonce = 0; // every payment its own, as a wallet does
    const pay = async (path, id, n = ++nonce) => {
      const ask = JSON.parse(Buffer.from((await fetch(base + path)).headers.get("payment-required"), "base64").toString("utf8"));
      const accepted = ask.accepts.find((a) => a.network === "eip155:84532");
      const payment = { x402Version: 2, resource: ask.resource, accepted, payload: { signature: "0x00", authorization: { from: BUYER, to: accepted.payTo, value: accepted.amount, validAfter: "0", validBefore: "99999999999", nonce: `0x${n.toString(16).padStart(64, "0")}` } }, ...(id && { extensions: { "payment-identifier": { info: { required: false, id }, schema: {} } } }) };
      return fetch(base + path, { headers: { "payment-signature": b64(payment) } });
    };
    for (const path of ["/v1/credits/100", "/V1/credits/100", "/v1/Credits/1000"]) {
      const res = await pay(path);
      assert.equal(res.status, 200, path);
      assert.match((await res.json()).credit_key, /./);
    }
    await new Promise((r) => setTimeout(r, 300));
    assert.deepEqual(await client.keys("fizzl-vault:*"), [], "a pack earns no vault credit");

    // The same payment again: no second key, however the route is spelled.
    const paid = settles;
    for (const path of ["/v1/credits/100", "/V1/credits/1000"]) {
      const res = await pay(path, undefined, 1);
      const said = await res.text();
      assert.deepEqual([res.status, JSON.parse(said).code], [409, "payment_already_used"], path);
      assert.match(res.headers.get("x-payment-retention"), /^used-payment=604800, payment-id=0, answer=0$/, "a key isn't kept for a retry");
      assert.match(said, /an answer of this route isn't kept/);
      assert.doesNotMatch(said, /credit_key/);
    }
    assert.equal(settles, paid);

    // The same payment id again: a new payment, a new key, never the first buyer's key.
    const id = "pay_order_0000000000000001";
    const before = settles;
    const first = await (await pay("/v1/credits/100", id)).json();
    const second = await (await pay("/v1/credits/100", id)).json();
    assert.equal(settles, before + 2);
    assert.notEqual(first.credit_key, second.credit_key);

    // Redis goes away: no pack is offered, and one that is paid for all the same is not settled.
    const ask = (await fetch(`${base}/v1/credits/100`)).headers.get("payment-required");
    const accepted = JSON.parse(Buffer.from(ask, "base64").toString("utf8")).accepts.find((a) => a.network === "eip155:84532");
    redis.kill("SIGKILL");
    await until(async () => (await (await fetch(`${base}/v1/credits`)).json()).on_sale === false);
    const settled = settles;
    for (const headers of [{}, { "payment-signature": b64({ x402Version: 2, accepted, payload: { signature: "0x00", authorization: { from: BUYER, to: accepted.payTo, value: accepted.amount, validAfter: "0", validBefore: "99999999999", nonce: `0x${"2".repeat(64)}` } } }) }]) {
      const res = await fetch(`${base}/v1/credits/100`, { headers });
      assert.deepEqual([res.status, (await res.json()).error], [503, "credits_unavailable"]);
    }
    assert.equal(settles, settled);
    redis = startRedis();
    await until(async () => (await fetch(`${base}/v1/credits/100`)).status === 402);
  } finally {
    server.kill();
    client.destroy();
    redis.kill();
    mock.close();
  }
});
