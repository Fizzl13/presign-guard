// presign-guard takes USDC on Polygon, Arbitrum and Avalanche too (src/extra-evm.js), and the 402 stays small.
import { test } from "node:test";
import assert from "node:assert/strict";
import { extraEvmConfig, extraEvmAccept, EXTRA_EVM } from "../src/extra-evm.js";
import { x402Routes } from "../src/presign-guard.js";
import { packRoutes } from "../src/credits.js";

const PAY_TO = "0x6B0F4651eD42893ab58139938175E4a69f175F25";
const OTHER = "0x551faCB18b3f173F300c944a3BDcbe1A2847A6AF";
const NETWORKS = ["eip155:137", "eip155:42161", "eip155:43114"];

test("extraEvmConfig: the three networks to PAY_TO; <NAME>_PAY_TO overrides, off leaves one out", () => {
  assert.deepEqual(Object.values(EXTRA_EVM), NETWORKS);
  assert.deepEqual(extraEvmConfig({}, PAY_TO), NETWORKS.map((network) => ({ network, payTo: PAY_TO })));
  const env = { ARBITRUM_PAY_TO: OTHER, POLYGON_PAY_TO: "off" };
  assert.deepEqual(extraEvmConfig(env, PAY_TO), [{ network: "eip155:42161", payTo: OTHER }, { network: "eip155:43114", payTo: PAY_TO }]);
  assert.deepEqual(extraEvmConfig({}, "not-an-address"), []);
  assert.deepEqual(extraEvmAccept(null, "$0.01"), []);
});

test("every paid route and credit pack offers the three networks at the same dollar price", () => {
  const extra = extraEvmConfig({}, PAY_TO);
  const routes = x402Routes(PAY_TO, "eip155:8453", null, null, null, null, null, null, null, extra);
  for (const [name, route] of Object.entries(routes)) {
    const base = route.accepts.find((a) => a.network === "eip155:8453");
    for (const n of NETWORKS) {
      const a = route.accepts.find((x) => x.network === n);
      assert.ok(a, `${name}: ${n}`);
      assert.equal(a.price, base.price, `${name}: ${n} price`);
      assert.equal(a.payTo, PAY_TO);
    }
    assert.equal(route.accepts[0].network, "eip155:8453", `${name}: Base stays first`);
  }
  for (const [name, pack] of Object.entries(packRoutes("eip155:8453", PAY_TO, null, null, null, null, null, null, extra))) {
    for (const n of NETWORKS) assert.ok(pack.accepts.some((a) => a.network === n), `${name}: ${n}`);
  }
  // Without extraEvm (local and test runs): only Base.
  assert.deepEqual(x402Routes(PAY_TO)["POST /v1/check"].accepts.map((a) => a.network), ["eip155:8453"]);
});

test("the usage log names the three networks", async () => {
  const { createRequire } = await import("node:module");
  const src = (await import("node:fs")).readFileSync(new URL("../src/usage-log.cjs", import.meta.url), "utf8");
  for (const [n, name] of [["eip155:137", "polygon"], ["eip155:42161", "arbitrum"], ["eip155:43114", "avalanche"]]) assert.match(src, new RegExp(`'${n}': '${name}'`));
  const { usdOf } = createRequire(import.meta.url)("../src/usage-log.cjs");
  assert.equal(usdOf({ network: "eip155:43114", amount: "10000" }), 0.01);
});

test("Celo: USDC only with the API key, to PAY_TO or CELO_PAY_TO; its facilitator gets the key, https or local only", async () => {
  const { celoConfig, celoFacilitator, CELO_NETWORK, CELO_FACILITATOR } = await import("../src/extra-evm.js");
  const KEY = { CELO_X402_API_KEY: "k" };
  assert.equal(CELO_NETWORK, "eip155:42220");
  assert.equal(CELO_FACILITATOR, "https://api.x402.celo.org");
  assert.equal(celoConfig({}, PAY_TO), null, "no key: no Celo");
  assert.deepEqual(celoConfig(KEY, PAY_TO), { network: CELO_NETWORK, payTo: PAY_TO });
  assert.deepEqual(celoConfig({ ...KEY, CELO_PAY_TO: OTHER }, PAY_TO), { network: CELO_NETWORK, payTo: OTHER });
  assert.equal(celoConfig({ ...KEY, CELO_PAY_TO: "off" }, PAY_TO), null);
  assert.equal(celoFacilitator({}), null);
  assert.equal(celoFacilitator({ ...KEY, CELO_FACILITATOR_URL: "http://example.com" }), null, "never plain http elsewhere");
  // A local facilitator receives the key on every call.
  const http = await import("node:http");
  const seen = [];
  const server = http.createServer((req, res) => { seen.push(req.headers["x-api-key"]); res.setHeader("content-type", "application/json"); res.end(JSON.stringify({ kinds: [{ x402Version: 2, scheme: "exact", network: CELO_NETWORK }], extensions: [], signers: {} })); });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    const f = celoFacilitator({ ...KEY, CELO_FACILITATOR_URL: `http://127.0.0.1:${server.address().port}` });
    const s = await f.getSupported();
    assert.equal(s.kinds[0].network, CELO_NETWORK);
    assert.deepEqual(seen, ["k"]);
  } finally { server.close(); }
});

test("with Celo every route and pack offers USDC on Celo at the same dollar price, and the 402 header stays under 16 KB", async () => {
  const { celoConfig } = await import("../src/extra-evm.js");
  const pay = [...extraEvmConfig({}, PAY_TO), celoConfig({ CELO_X402_API_KEY: "k" }, PAY_TO)];
  const routes = x402Routes(PAY_TO, "eip155:8453", { network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", payTo: "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin" }, null, null, null, null, null, { network: "eip155:143", payTo: PAY_TO }, pay);
  for (const [name, route] of Object.entries(routes)) {
    const base = route.accepts.find((a) => a.network === "eip155:8453");
    const c = route.accepts.find((a) => a.network === "eip155:42220");
    assert.ok(c, `${name}: Celo`);
    assert.equal(c.price, base.price, `${name}: same dollar price (USDC, the default asset on Celo)`);
    // A rough size of the base64 402 header: every accept with its requirement fields, as the paywall sends them.
    const approx = Buffer.from(JSON.stringify({ x402Version: 2, accepts: route.accepts.map((a) => ({ ...a, asset: "0x" + "0".repeat(40), amount: "1000", maxTimeoutSeconds: 300, extra: { name: "USDC", version: "2" } })), resource: { url: "https://presign-guard.fizzl.eu" + name, description: route.description }, extensions: route.extensions })).toString("base64");
    assert.ok(approx.length < 16000, `${name}: ~${approx.length} bytes`);
  }
  for (const [name, pack] of Object.entries(packRoutes("eip155:8453", PAY_TO, null, null, null, null, null, null, pay))) assert.ok(pack.accepts.some((a) => a.network === "eip155:42220"), name);
});
