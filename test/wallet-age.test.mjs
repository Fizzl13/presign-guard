// The age of a wallet (src/wallet-age.js) against a mocked Alchemy: chains, minimum ages, failures and the key.
import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { walletAge, walletAgeSelfTest, resetWalletAge } from "../src/wallet-age.js";

const A = "0x1111111111111111111111111111111111111111";
const env = { ALCHEMY_API_KEY: "secretkey" };
const ago = (days) => new Date(Date.now() - days * 86_400_000 - 60_000).toISOString();
let calls, logged;
beforeEach(() => { resetWalletAge(); calls = []; logged = []; });
// answers: { "<net>": { to, from, balance } }, each a date, null (none), or a function that makes the response.
const fake = (answers) => async (url, opts) => {
  const net = new URL(url).hostname.split("-")[0];
  const { method, params } = JSON.parse(opts.body);
  calls.push([net, method, params[0]]);
  const a = answers[net] ?? {};
  if (method === "eth_getBalance") return Response.json({ result: a.balance ?? "0x0" });
  if (method === "eth_getBlockByNumber") return Response.json({ result: { timestamp: "0x" + Math.floor(Date.parse(ago(50)) / 1000).toString(16) } });
  const v = params[0].toAddress ? a.to : a.from;
  if (typeof v === "function") return v(params[0]);
  return Response.json({ result: { transfers: v ? [{ blockNum: "0x10", metadata: { blockTimestamp: v } }] : [] } });
};
const down = () => new Response("oops", { status: 503 });
const age = (chainId, answers) => walletAge(A, chainId, { env, fetch: fake(answers), log: { warn: (m) => logged.push(m) } });
const pick = (r) => r && (r.found ? [r.ageDays, r.chain, r.minimum] : "none");

test("the oldest of received and sent counts", async () => {
  assert.deepEqual(pick(await age(8453, { base: { to: ago(90), from: ago(40) } })), [90, "base", false]);
  resetWalletAge();
  assert.deepEqual(pick(await age(8453, { base: { to: ago(40), from: ago(90) } })), [90, "base", true], "sent first: funded earlier, unlisted");
  const [to, from] = [calls.find((c) => c[2].toAddress)[2], calls.find((c) => c[2].fromAddress)[2]];
  assert.deepEqual([to.order, to.maxCount, to.excludeZeroValue], ["asc", "0x1", true]);
  assert.deepEqual(from.category, ["external"], "a token can log a transfer from anybody");
});

test("Ethereum is asked when the wallet looks new, and the older date wins", async () => {
  assert.deepEqual(pick(await age(8453, { base: { to: ago(1) }, eth: { to: ago(900) } })), [900, "ethereum", false]);
  resetWalletAge();
  assert.deepEqual(pick(await age(8453, { base: { to: ago(3) }, eth: { to: ago(2) } })), [3, "base", false]);
  resetWalletAge();
  assert.equal(pick(await age(8453, {})), "none");
  resetWalletAge();
  assert.deepEqual(pick(await age(8453, { base: { to: ago(0.5) }, eth: { to: down, from: down } })), [0.5, "base", true], "it may be older on Ethereum");
  resetWalletAge();
  assert.equal(await age(8453, { eth: { to: down, from: down } }), null, "never \"no history\" while Ethereum is unknown");
});

test("no history is only said when it is sure", async () => {
  assert.equal(await age(1, { eth: { to: down } }), null);
  assert.deepEqual(await age(1, { eth: { balance: "0x5" } }), { found: false, holdsCoins: true }, "coins without a transfer came from a contract or staking");
  resetWalletAge();
  assert.deepEqual(await age(42161, { arb: { balance: "0x1" } }), { found: false, holdsCoins: true }, "a coin from a contract doesn't hide a new wallet");
  resetWalletAge();
  assert.deepEqual(await age(8453, { eth: { balance: "0x1" } }), { found: false, holdsCoins: true });
  resetWalletAge();
  assert.deepEqual(pick(await age(42161, { arb: { balance: "0x1" }, eth: { to: ago(2) } })), [2, "ethereum", true]);
  resetWalletAge();
  assert.equal(pick(await age(1, {})), "none");
});

test("a chain without internal transfers gives a minimum; without dates the block is asked", async () => {
  assert.deepEqual(pick(await age(42161, { arb: { to: ago(30) } })), [30, "arbitrum", true]);
  assert.ok(!calls[0][2].category.includes("internal"));
  const noDate = () => Response.json({ result: { transfers: [{ blockNum: "0x10" }] } });
  assert.deepEqual(pick(await age(56, { bnb: { to: noDate } })), [50, "bsc", false]);
});

test("a refused category: coins and tokens only, as a minimum", async () => {
  const picky = (p) => (p.category.length > 2 ? Response.json({ error: { code: -32602, message: "category not supported" } }) : Response.json({ result: { transfers: [{ blockNum: "0x1", metadata: { blockTimestamp: ago(20) } }] } }));
  assert.deepEqual(pick(await age(8453, { base: { to: picky } })), [20, "base", true]);
});

test("what one chain leaves open stays a minimum in the combined answer", async () => {
  assert.deepEqual(pick(await age(42161, { arb: { to: ago(0.1) }, eth: { to: ago(0.3) } })), [0.3, "ethereum", true]);
  resetWalletAge();
  assert.deepEqual(pick(await age(8453, { base: { to: ago(0.5) }, eth: { to: down, from: ago(0.2) } })), [0.5, "base", true]);
  resetWalletAge();
  assert.deepEqual(pick(await age(8453, { base: { to: ago(0.5) }, eth: { balance: "0x1" } })), [0.5, "base", true]);
  resetWalletAge();
  assert.deepEqual(pick(await age(8453, { base: { to: ago(0.5), from: ago(0.4) }, eth: { to: ago(0.3) } })), [0.5, "base", false], "both complete: red");
});

test("a wallet that sent before it received anything listed is older than that", async () => {
  assert.deepEqual(pick(await age(1, { eth: { from: ago(0.1), balance: "0x5" } })), [0.1, "ethereum", true]);
  resetWalletAge();
  assert.deepEqual(pick(await age(1, { eth: { from: ago(0.4), to: ago(0.1) } })), [0.4, "ethereum", true]);
});

test("a node error isn't a refused category: unavailable, and asked again", async () => {
  const hiccup = () => Response.json({ error: { code: -32000, message: "Request timed out. Client should retry." } });
  assert.equal(await age(1, { eth: { to: hiccup } }), null);
  assert.deepEqual(pick(await age(1, { eth: { to: hiccup, from: ago(2) } })), [2, "ethereum", true]);
  assert.deepEqual(pick(await age(1, { eth: { to: ago(900), from: ago(2) } })), [900, "ethereum", false], "neither answer was kept");
  resetWalletAge();
  const picky = (p) => (p.category.length > 2 ? Response.json({ error: { code: -32602, message: "category not supported" } }) : Response.json({ result: { transfers: [] } }));
  assert.equal(await age(1, { eth: { to: picky } }), null, "an NFT-only wallet would look empty");
});

test("a chain the key isn't enabled for is left alone for an hour; old on Ethereum still counts", async () => {
  const no = () => Response.json({ error: { message: "BNB_MAINNET is not enabled for this app secretkey" } }, { status: 403 });
  assert.deepEqual(pick(await age(56, { bnb: { to: no, from: no }, eth: { to: ago(400) } })), [400, "ethereum", false]);
  assert.ok(logged.length > 0 && !logged.join().includes("secretkey"));
  calls = [];
  await age(56, { eth: { to: ago(400) } });
  assert.deepEqual(calls, []);
  resetWalletAge();
  assert.equal(await age(56, { bnb: { to: no, from: no }, eth: { to: ago(2) } }), null, "new on Ethereum says nothing about BNB Chain");
  assert.equal(await age(143, { eth: {} }), null, "a chain Alchemy isn't used for");
});

test("two checks at once share a lookup; off without a key or with WALLET_AGE=off", async () => {
  const f = fake({ base: { to: ago(40) } });
  await Promise.all([1, 2, 3].map(() => walletAge(A, 8453, { env, fetch: f })));
  assert.equal(calls.length, 2);
  const never = () => { throw new Error("asked"); };
  assert.equal(await walletAge(A, 8453, { env: {}, fetch: never }), null);
  assert.equal(await walletAge(A, 8453, { env: { ...env, WALLET_AGE: "off" }, fetch: never }), null);
});

test("self-test: which chains work, never the key", async () => {
  const s = await walletAgeSelfTest({ env, fetch: async (url, opts) => (/bnb|opt/.test(url) ? Response.json({ error: { message: "not enabled secretkey" } }, { status: 403 }) : fake({ [new URL(url).hostname.split("-")[0]]: { to: ago(9) } })(url, opts)) });
  assert.match(s.selfTest, /^ok: 1, 137, 4663, 8453, 42161, 43114; not: 10 \(/);
  assert.ok(!s.selfTest.includes("secretkey"));
  assert.equal((await walletAgeSelfTest({ env: {} })).selfTest, "off");
});
