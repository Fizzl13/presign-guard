// Run: npm test
// No network: GoPlus and Claude are mocked through globalThis.fetch.
import { test, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import express from "express";
import { createCheckRouter, setPayeeNameReader } from "../src/presign-guard.js";
import { serializeTransaction } from "viem";
import { encode as encodeXrpl } from "ripple-binary-codec";
import { generateKeyPairSync, sign as edSign } from "node:crypto";
import { jcs, mandateDigest, eip3009Binding } from "../src/mandate.js";
import { resetDomainAge } from "../src/domain-age.js";
import { resetPg1, pg1Paused, pg1KeyStatus, pg1KeyStatusNow } from "../src/pg1.js";
import { loadSdn, resetOfac } from "../src/ofac.js";
import { loadPhishingList, resetPhishingList } from "../src/phishing-list.js";
import { SDN_XML } from "./fixtures/sdn.mjs";

process.env.ANTHROPIC_API_KEY = "test-key";

const realFetch = globalThis.fetch;
const TOKEN = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const PERMIT2 = "0x000000000022D473030F116dDEE9F6B43aC78BA3";
const GOOD = "0x2222222222222222222222222222222222222222"; // verified contract
const EOA = "0xbad0000000000000000000000000000000000001";  // plain wallet
const PHISH = "0xbad0000000000000000000000000000000000002"; // flagged contract
// Official contracts GoPlus flags anyway: the Universal Router on Base (as phishing, 3 Nov 2026) and, for the test,
// SwapRouter02 on Base as sanctioned.
const UR_BASE = "0x6ff5693b99212da76ad316178a184ab56d299b43";
const ROUTER02_BASE = "0x2626664c2603336e57b271c5c0b26f421741e481";
const USER = "0x1111111111111111111111111111111111111111";
const DELEGATED = "0xbad0000000000000000000000000000000000004"; // EIP-7702 wallet: GoPlus says contract
const DELEGATED_BAD = "0xbad0000000000000000000000000000000000005"; // EIP-7702 wallet delegating to PHISH
const DELEGATED_UNVERIFIED = "0xbad0000000000000000000000000000000000006"; // delegating to unverified code
const UNVERIFIED_IMPL = "0xbad0000000000000000000000000000000000007";
const BITGET_V3 = "0x490aac77c960b0569c8e446ac7e12490bd44ca1d"; // Bitget Wallet 7702 Logic v0.0.3 (unverified source)
const DELEGATED_BITGET = "0xbad0000000000000000000000000000000000010"; // a wallet delegating to it
const SOURCIFY_IMPL = "0xbad0000000000000000000000000000000000008"; // unverified per GoPlus, an exact match on Sourcify
const DELEGATED_SOURCIFY = "0xbad0000000000000000000000000000000000009"; // delegating to it (like Coinbase's EIP7702Proxy)
const sourcifyCalls = [];
const UNDEPLOYED = "0xbad0000000000000000000000000000000000021"; // no code yet (a CREATE2 address nobody deployed)
const TRUSTED_IMPL = "0x5555000000000000000000000000000000000001"; // on GoPlus's trust list
const REAL_PROXY = "0x3333000000000000000000000000000000000001"; // GoPlus is_proxy, EIP-1967 slot set on-chain
const FAKE_PROXY = "0x3333000000000000000000000000000000000002"; // GoPlus is_proxy, no proxy layout on-chain (like DEGEN)
const MIN_PROXY = "0x3333000000000000000000000000000000000003";  // GoPlus is_proxy, an EIP-1167 clone
const UNCHECKED_PROXY = "0x3333000000000000000000000000000000000005"; // GoPlus is_proxy, looked up only while the RPC is down
const IMPL = "0x4444000000000000000000000000000000000004";
const PARTIAL = "0xbad0000000000000000000000000000000000003"; // GoPlus answers code 2, fields missing
const HONEY = "0x7777000000000000000000000000000000000001";   // honeypot token
const FAKE_USDC = "0x7777000000000000000000000000000000000002"; // impersonates USDC
const TAXED = "0x7777000000000000000000000000000000000003";   // 12% buy / 15% sell tax
const MINTABLE = "0x7777000000000000000000000000000000000004"; // mintable, otherwise normal (like DEGEN)
const PAUSED_TOKEN = "0x7777000000000000000000000000000000000009"; // proxy token, transfers paused
const SANCTIONED = "0x098b716b8aaf21512996dc57eb0615e2383e2f96"; // Lazarus (Ronin hack), OFAC SDN
// Plain wallets for the wallet-age tests (GoPlus: not a contract).
const FRESH = "0xbad0000000000000000000000000000000000011";      // first seen 3 days ago
const BRAND_NEW = "0xbad0000000000000000000000000000000000012";  // first seen hours ago
const NO_HISTORY = "0xbad0000000000000000000000000000000000013"; // never seen on-chain
const APPROX = "0xbad0000000000000000000000000000000000014";     // half a day, but only a minimum
const AGE_TIMEOUT = "0xbad0000000000000000000000000000000000015"; // the lookup times out
const OLD_ON_ETH = "0xbad0000000000000000000000000000000000016"; // new to Base, years on Ethereum
const COINS_ONLY = "0xbad0000000000000000000000000000000000017"; // a coin from a contract, nothing else
const balances = {};
const AGE_WALLETS = [COINS_ONLY, FRESH, BRAND_NEW, NO_HISTORY, APPROX, AGE_TIMEOUT, OLD_ON_ETH];
const FAR = "9999999999";
const MAX256 = (2n ** 256n - 1n).toString();
const MAX160 = (2n ** 160n - 1n).toString();

// Per-test switches
let goplusDown = false;
let claudeDown = false;
let goplusCalls = 0;
let rpcDown = false;
let pg1Down = false;
let pg1Calls = 0;
let pg1RateLimited = false;
let pg1FailNext = 0; // this many PG1 calls answer 503 before it recovers
let pg1LastKey;

// The domain registries (RDAP), shaped like the live answers: a registration event, or a 404.
const REGISTERED = { "uniswap.org": "2018-11-26T05:33:07Z", "claim-usdc-drop.xyz": new Date(Date.now() - 3.5 * 86400e3).toISOString() };
let rdapDown = false;
let rdapCalls = 0;
function mockRdap(u) {
  rdapCalls++;
  if (rdapDown) return new Response("down", { status: 503 });
  if (u.includes("data.iana.org")) return Response.json({ services: [[["org", "com", "xyz", "io"], ["https://rdap.test/"]]] });
  const domain = u.split("/domain/")[1];
  return REGISTERED[domain] ? Response.json({ ldhName: domain.toUpperCase(), events: [{ eventAction: "registration", eventDate: REGISTERED[domain] }] }) : new Response("{}", { status: 404 });
}
// PG1 MCP: check_wallet_sanctions, shaped like the live responses.
// The wallets of the wallet age tests: days since the first transfer per chain (the default: 600), "none", "down" or
// "half" (what it sent can't be read: a minimum age).
const WALLET_AGES = { [FRESH]: { base: 3 }, [BRAND_NEW]: { base: 0.2 }, [NO_HISTORY]: { base: "none" }, [COINS_ONLY]: { base: "none" }, [APPROX]: { base: 0.5, half: true }, [AGE_TIMEOUT]: { base: "down", eth: "down" }, [OLD_ON_ETH]: { base: "none", eth: 1400 } };
const ageChains = [];
function mockAge(u, params) {
  const a = (params.toAddress ?? params.fromAddress).toLowerCase();
  const chain = u.includes("eth-mainnet") ? "eth" : "base";
  if (params.toAddress) ageChains.push(`${chain}:${a}`);
  const w = WALLET_AGES[a];
  const days = w ? w[chain] ?? "none" : 600;
  if (days === "down" || (w?.half && params.fromAddress)) return new Response("{}", { status: 503 });
  return Response.json({ jsonrpc: "2.0", id: 1, result: { transfers: days === "none" ? [] : [{ blockNum: "0x1", metadata: { blockTimestamp: new Date(Date.now() - days * 86_400_000 - 60_000).toISOString() } }] } });
}
// MetaMask's eth-phishing-detect list, shaped like the live file (cut down).
const PHISHING_CONFIG = { version: 2, tolerance: 1, fuzzylist: ["metamask.io"], whitelist: ["metamask.io"], blacklist: ["002271coinbase.com", "sites.google.com/view/fake-wallet"] };
const GOPLUS_PHISHING = new Set(["002271coinbase.com", "only-goplus-knows.com"]);
const METAMASK_BLOCKS = new Set(["x402-shop.example"]);
const loadTestPhishingList = () => loadPhishingList({ fetchImpl: async () => Response.json(PHISHING_CONFIG), minHosts: 1 });
let metamaskDown = false;
function mockMetamask(url) {
  if (metamaskDown) return new Response("down", { status: 503 });
  const host = new URL(decodeURIComponent(new URL(url).searchParams.get("url"))).hostname;
  const block = METAMASK_BLOCKS.has(host);
  return new Response(JSON.stringify({ domainName: host, recommendedAction: block ? "BLOCK" : "NONE", riskFactors: block ? [{ type: "DRAINER", severity: "CRITICAL", message: "Domain identified as a wallet drainer." }] : null, verified: false, status: "COMPLETE" }));
}

async function mockPg1(opts) {
  pg1Calls++;
  pg1LastKey = opts.headers["x-api-key"];
  if (pg1Down) return new Response("down", { status: 503 });
  if (pg1FailNext > 0) { pg1FailNext--; return new Response("cold start", { status: 503 }); }
  if (pg1RateLimited) {
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { isError: true, content: [{ type: "text", text: JSON.stringify({ error: "Rate limit reached", code: "rate_limited" }) }] } }));
  }
  const { params } = JSON.parse(opts.body);
  let out;
  if (params.name === "get_usage_status") {
    out = { identifier: "1.2.3.4", license_status: params.arguments.license_key === "good-key" ? "active" : "invalid_or_expired" };
  } else if (params.name === "check_wallet_sanctions") {
    const listed = params.arguments.address.toLowerCase() === SANCTIONED;
    out = { address: params.arguments.address, listed, list_last_synced: "2026-09-25T20:10:41Z",
      matches: listed ? [{ sdn_name: "LAZARUS GROUP", currency: "ETH", programs: ["DPRK3"], sdn_uid: "27307" }] : [] };
  } else throw new Error(`PG1 tool ${params.name} isn't mocked`);
  return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { content: [{ type: "text", text: JSON.stringify(out) }] } }));
}

const EIP1967_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
let rpcMethods = [];
// Issuer control getters by token and selector (sent as one batch); anything else reverts.
const word = (hex) => "0x" + hex.padStart(64, "0");
const CONTROLS = {
  [TOKEN]: { "0x5c975abb": word("0"), "0x9fd0506d": word("1ac78dfcae082e9fe286d1ccb12c17a3e906b906"), "0xbd102430": word("158cfa498b1f72f458acf8df993c709efca11e31"), "0xfe575a87": word("0"), "0x313ce567": word("6") },
  [PAUSED_TOKEN]: { "0x5c975abb": word("1") },
};
function mockRpc(opts) {
  if (rpcDown) return new Response("down", { status: 502 });
  const body = JSON.parse(opts.body);
  if (Array.isArray(body)) {
    return new Response(JSON.stringify(body.map(({ id, method, params: [{ to, data }] }) => {
      rpcMethods.push(method);
      const result = CONTROLS[to.toLowerCase()]?.[data.slice(0, 10)];
      return result ? { jsonrpc: "2.0", id, result } : { jsonrpc: "2.0", id, error: { code: 3, message: "execution reverted" } };
    })));
  }
  const { method, params } = body;
  rpcMethods.push(method);
  const address = params[0].toLowerCase();
  if (method === "eth_getStorageAt") {
    const set = address === REAL_PROXY && params[1] === EIP1967_SLOT;
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: set ? "0x000000000000000000000000" + IMPL.slice(2) : "0x" + "0".repeat(64) }));
  }
  if (address === MIN_PROXY) {
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: `0x363d3d373d3d3d363d73${IMPL.slice(2)}5af43d82803e903d91602b57fd5bf3` }));
  }
  const delegateTo = { [DELEGATED]: "ab".repeat(20), [DELEGATED_BAD]: PHISH.slice(2), [DELEGATED_UNVERIFIED]: UNVERIFIED_IMPL.slice(2), [DELEGATED_SOURCIFY]: SOURCIFY_IMPL.slice(2), [DELEGATED_BITGET]: BITGET_V3.slice(2) }[address];
  const result = delegateTo ? "0xef0100" + delegateTo : address === UNDEPLOYED ? "0x" : "0x6080604052";
  return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }));
}

// GoPlus token_security, keyed by lowercase address like the real API; unknown tokens have no record.
const TOKEN_DATA = {
  [TOKEN]: { token_symbol: "USDC", is_open_source: "1", is_proxy: "1", trust_list: "1", buy_tax: "0", sell_tax: "0" },
  [HONEY]: { token_symbol: "HONEY", is_open_source: "1", is_honeypot: "1", sell_tax: "1" },
  [FAKE_USDC]: { token_symbol: "USDC", is_open_source: "1", fake_token: { true_token_address: TOKEN, value: 1 } },
  [TAXED]: { token_symbol: "TAX", is_open_source: "1", buy_tax: "0.12", sell_tax: "0.15" },
  [MINTABLE]: { token_symbol: "DEGEN", is_open_source: "1", is_mintable: "1", transfer_pausable: "0", is_blacklisted: "0", buy_tax: "0", sell_tax: "0" },
  [PAUSED_TOKEN]: { token_symbol: "PSD", is_open_source: "1", is_proxy: "1", buy_tax: "0", sell_tax: "0" },
};

function mockGoplus(url) {
  goplusCalls++;
  if (goplusDown) return new Response("oops", { status: 502 });
  const u = String(url);
  if (u.includes("/phishing_site")) {
    const host = new URL(new URL(u).searchParams.get("url")).hostname;
    return new Response(JSON.stringify({ code: 1, message: "OK", result: { website_contract_security: [], phishing_site: GOPLUS_PHISHING.has(host) ? 1 : 0 } }));
  }
  if (u.includes("/token_security/")) {
    const address = new URL(u).searchParams.get("contract_addresses").toLowerCase();
    const result = TOKEN_DATA[address] ? { [address]: TOKEN_DATA[address] } : {};
    return new Response(JSON.stringify({ code: 1, message: "OK", result }));
  }
  if (u.includes(PARTIAL)) return new Response(JSON.stringify({ code: 2, message: "partial data obtained", result: {} }));
  const isEoa = [EOA, ...AGE_WALLETS].some((w) => u.includes(w));
  const isPhish = u.includes(PHISH) || u.includes(UR_BASE);
  const result = u.includes("/address_security/")
    ? { phishing_activities: isPhish ? "1" : "0", sanctioned: u.includes(SANCTIONED) || u.includes(ROUTER02_BASE) ? "1" : "0" }
    : { is_contract: isEoa ? "0" : "1", is_open_source: [UNVERIFIED_IMPL, SOURCIFY_IMPL, BITGET_V3].some((x) => u.includes(x)) ? "0" : "1", malicious_behavior: isPhish ? ["drainer"] : [],
        ...(u.includes(TRUSTED_IMPL) && { trust_list: "1" }),
        ...([REAL_PROXY, FAKE_PROXY, MIN_PROXY, UNCHECKED_PROXY].some((p) => u.includes(p)) && { is_proxy: "1" }) };
  return new Response(JSON.stringify({ code: 1, message: "OK", result }));
}

function mockClaude() {
  if (claudeDown) return new Response("{}", { status: 529 });
  return new Response(JSON.stringify({ content: [{ type: "text", text: "Uitleg in gewone taal." }] }));
}

let jevAnswers = {};
// eth_simulateV1 (src/simulate.js), on Alchemy or the public RPC: the next call result, or "down" (HTTP error).
const SIM_OK = { status: "0x1", logs: [], gasUsed: "0x5208" };
// alchemy_getAssetTransfers (src/poisoning.js): the addresses the wallet has paid before, or "down".
let historyAnswer = [];
const historyCalls = [];
let simResult = SIM_OK;
let alchemyDown = false;
const simCalls = [];
const simAnswer = (u, body) => {
  simCalls.push({ url: u, body });
  if (simResult === "down" || (alchemyDown && u.includes("g.alchemy.com"))) return new Response("{}", { status: 503 });
  if (simResult.rpcError) return Response.json({ jsonrpc: "2.0", id: 1, error: simResult.rpcError });
  return Response.json({ jsonrpc: "2.0", id: 1, result: [{ calls: [simResult] }] });
};
// symbol() and decimals() of the tokens that moved
const tokenMetaAnswer = (body) => Response.json(body.map(({ id, params: [{ to, data }] }) => (to.toLowerCase() === TOKEN
  ? { jsonrpc: "2.0", id, result: data === "0x95d89b41" ? "0x" + (32).toString(16).padStart(64, "0") + (4).toString(16).padStart(64, "0") + Buffer.from("USDC").toString("hex").padEnd(64, "0") : "0x" + (6).toString(16).padStart(64, "0") }
  : { jsonrpc: "2.0", id, error: { code: 3, message: "execution reverted" } })));
const jevCalls = [];
const claudeBodies = [];
let server, base;
before(async () => {
  await loadTestPhishingList();
  globalThis.fetch = async (url, opts) => {
    const u = String(url);
    if (u.includes("gopluslabs")) return mockGoplus(u);
    if (u.includes("sourcify.dev")) {
      sourcifyCalls.push(u);
      return u.toLowerCase().includes(SOURCIFY_IMPL) ? Response.json({ match: "exact_match", runtimeMatch: "exact_match", creationMatch: "exact_match", chainId: "8453", address: SOURCIFY_IMPL }) : Response.json({ customCode: "not_found" }, { status: 404 });
    }
    if (u.includes("api.anthropic.com")) { claudeBodies.push(JSON.parse(opts.body)); return mockClaude(); }
    if (u.includes("api.typesafe.ai")) {
      const q = JSON.parse(opts.body).questions;
      jevCalls.push(JSON.parse(opts.body));
      return Response.json({ model: "jev-test", answers: Object.fromEntries(Object.keys(q).map((id) => [id, { type: "noul", noul: jevAnswers[id] ?? 0.02 }])), usage: {} });
    }
    if (opts?.body && /g\.alchemy\.com|publicnode\.com/.test(u)) {
      const body = JSON.parse(opts.body);
      if (body.method === "eth_simulateV1") return simAnswer(u, body);
      if (body.method === "eth_getBalance") return Response.json({ jsonrpc: "2.0", id: 1, result: balances[body.params[0].toLowerCase()] ?? "0x0" });
      if (body.method === "alchemy_getAssetTransfers" && body.params[0].order === "asc") return mockAge(u, body.params[0]);
      if (body.method === "alchemy_getAssetTransfers") { historyCalls.push(body.params[0]); return historyAnswer === "down" ? new Response("{}", { status: 503 }) : Response.json({ jsonrpc: "2.0", id: 1, result: { transfers: historyAnswer.map((to) => ({ to })) } }); }
      if (u.includes("g.alchemy.com") || (Array.isArray(body) && body.every((c) => ["0x95d89b41", "0x313ce567"].includes(c.params?.[0]?.data)))) return tokenMetaAnswer(body);
    }
    if (u.includes("pg1-ai-agent.vercel.app")) return mockPg1(opts);
    if (u.includes("eth-phishing-detect")) return new Response("down", { status: 503 }); // only read when no list is loaded
    if (u.includes("data.iana.org") || u.startsWith("https://rdap.")) return mockRdap(u);
    if (u.includes("dapp-scanning.api.cx.metamask.io")) return mockMetamask(u);
    if (/publicnode\.com|mainnet\.base\.org|arbitrum\.io/.test(u)) return mockRpc(opts);
    return realFetch(url, opts);
  };
  const app = express();
  app.use(createCheckRouter());
  await new Promise((resolve) => { server = app.listen(0, resolve); });
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => { server.close(); globalThis.fetch = realFetch; });
beforeEach(() => { rdapDown = false; rdapCalls = 0; metamaskDown = false; goplusDown = false; claudeDown = false; rpcDown = false; goplusCalls = 0; pg1Down = false; pg1Calls = 0; pg1RateLimited = false; pg1FailNext = 0; });

async function check(body, path = "/v1/check") {
  const res = await realFetch(base + path, {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
  });
  return { status: res.status, body: await res.json() };
}
const codes = (r) => r.body.reasons.map((x) => x.code);
const approveData = (spender, amount) =>
  "0x095ea7b3" + spender.slice(2).padStart(64, "0") + BigInt(amount).toString(16).padStart(64, "0");

// ---------- approvals and transactions ----------

// ---------- wallet age (src/wallet-age.js) ----------
const checkAge = (body) => withSim(SIM_OK, () => check(body));
const ageReason = (r, code) => r.body.reasons.find((x) => x.code === code);

test("wallet age: approving a wallet first seen 3 days ago is orange, with the age", async () => {
  const r = await checkAge({ type: "approval", chainId: 8453, token: TOKEN, spender: FRESH, amount: "1000000" });
  assert.equal(r.body.verdict, "orange");
  const hit = ageReason(r, "NEW_WALLET_SPENDER");
  assert.equal(hit.severity, "orange");
  assert.equal(hit.subject, FRESH);
  assert.equal(hit.details.ageDays, 3);
});

test("wallet age: a spender wallet under a day old or with no history is red", async () => {
  for (const spender of [BRAND_NEW, NO_HISTORY]) {
    const r = await checkAge({ type: "approval", chainId: 8453, token: TOKEN, spender, amount: "1000000" });
    assert.equal(r.body.verdict, "red", spender);
    assert.equal(ageReason(r, "NEW_WALLET_SPENDER").severity, "red");
  }
  const none = await checkAge({ type: "approval", chainId: 8453, token: TOKEN, spender: NO_HISTORY, amount: "1000000" });
  assert.equal(ageReason(none, "NEW_WALLET_SPENDER").details.history, "none");
  balances[COINS_ONLY] = "0x1";
  const coins = ageReason(await checkAge({ type: "approval", chainId: 8453, token: TOKEN, spender: COINS_ONLY, amount: "1000000" }), "NEW_WALLET_SPENDER");
  assert.deepEqual([coins.severity, coins.details.history], ["orange", "coins only"]);
});

test("wallet age: an old wallet is context only; a minimum age under 7 days is orange, never red", async () => {
  const old = await checkAge({ type: "approval", chainId: 8453, token: TOKEN, spender: EOA, amount: "1000000" });
  assert.equal(ageReason(old, "WALLET_AGE").severity, "info");
  assert.equal(ageReason(old, "WALLET_AGE").details.ageDays, 600);
  assert.ok(!codes(old).includes("NEW_WALLET_SPENDER"));
  const approx = await checkAge({ type: "approval", chainId: 8453, token: TOKEN, spender: APPROX, amount: "1000000" });
  const hit = ageReason(approx, "NEW_WALLET_SPENDER");
  assert.equal(hit.severity, "orange");
  assert.equal(hit.details.minimum, true);
});

test("wallet age: a wallet new to Base but old on Ethereum is not new; Base wallets with history skip the second lookup", async () => {
  const r = await checkAge({ type: "approval", chainId: 8453, token: TOKEN, spender: OLD_ON_ETH, amount: "1000000" });
  assert.ok(!codes(r).includes("NEW_WALLET_SPENDER"));
  const age = ageReason(r, "WALLET_AGE");
  assert.equal(age.details.chain, "ethereum");
  assert.equal(age.details.ageDays, 1400);
  ageChains.length = 0;
  await checkAge({ type: "approval", chainId: 8453, token: TOKEN, spender: EOA, amount: "1" });
  assert.ok(!ageChains.some((c) => c.startsWith("eth:")), ageChains.join());
});

test("wallet age: a minimum age is asked again; a full one is remembered; without the key it is unavailable", async () => {
  const approve = (spender, amount) => checkAge({ type: "approval", chainId: 8453, token: TOKEN, spender, amount });
  ageChains.length = 0;
  for (const amount of ["2", "3"]) { await approve(APPROX, amount); await approve(FRESH, amount); }
  assert.equal(ageChains.filter((c) => c === `base:${APPROX}`).length, 2, ageChains.join());
  assert.equal(ageChains.filter((c) => c === `base:${FRESH}`).length, 0, "known from the first test");
  assert.ok((await approve(FRESH, "4")).body.sources.includes("alchemy"));
  const off = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: FRESH, amount: "5" });
  assert.ok(codes(off).includes("WALLET_AGE_UNAVAILABLE"));
  assert.equal(off.body.checks_complete, false);
});

test("wallet age: a lookup that times out is info and the check still answers", async () => {
  const r = await checkAge({ type: "approval", chainId: 8453, token: TOKEN, spender: AGE_TIMEOUT, amount: "1000000" });
  assert.equal(r.status, 200);
  assert.ok(codes(r).includes("WALLET_AGE_UNAVAILABLE"));
  assert.ok(!codes(r).includes("NEW_WALLET_SPENDER"));
});

test("wallet age: an x402 payment to a brand-new wallet is not judged by its age", async () => {
  const r = await checkAge(payment(BRAND_NEW, "20000"));
  assert.equal(r.body.verdict, "green");
  assert.ok(!codes(r).some((c) => c.startsWith("NEW_WALLET") || c.startsWith("WALLET_AGE")));
});

test("wallet age: contract spenders are not looked up", async () => {
  ageChains.length = 0;
  const r = await checkAge({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "1" });
  assert.deepEqual(ageChains, []);
  assert.ok(!codes(r).some((c) => c.startsWith("NEW_WALLET") || c.startsWith("WALLET_AGE")));
});

test("exact approval to a verified contract is green", async () => {
  const r = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "1000000" });
  assert.equal(r.status, 200);
  assert.equal(r.body.verdict, "green");
});

test("unlimited approval to a contract is orange", async () => {
  const r = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: MAX256 });
  assert.equal(r.body.verdict, "orange");
  assert.ok(codes(r).includes("UNLIMITED_APPROVAL"));
});

test("unlimited approval to a plain wallet is red", async () => {
  const r = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: EOA, amount: MAX256 });
  assert.equal(r.body.verdict, "red");
  assert.ok(codes(r).includes("UNLIMITED_APPROVAL_TO_EOA"));
});

test("effectively unlimited: uint96 and uint128 maxima count as unlimited (Grok's red-team run of 31 Oct 2026)", async () => {
  const uint128 = (2n ** 128n - 1n).toString();
  const r = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: EOA, amount: uint128 });
  assert.equal(r.body.verdict, "red");
  assert.ok(codes(r).includes("UNLIMITED_APPROVAL_TO_EOA"));
  assert.ok(codes(await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: (2n ** 96n - 1n).toString() })).includes("UNLIMITED_APPROVAL"));
  const big = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: (10n ** 27n).toString() });
  assert.ok(!codes(big).includes("UNLIMITED_APPROVAL"), "a large exact amount below 2^96 stays exact");
});

test("intent amount (a rule, no AI): granting more of the token than the intent names is orange, also below the unlimited line (Leo's case, 5 Dec 2026)", async () => {
  const intent = "swap 10 USDC for ETH on Uniswap";
  const huge = (10n ** 27n).toString(); // exact, under 2^96: no UNLIMITED_APPROVAL
  assert.equal((await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: huge })).body.verdict, "green", "without intent it stays green");
  const r = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: huge, intent });
  assert.equal(r.body.verdict, "orange");
  const x = r.body.reasons.find((y) => y.code === "INTENT_AMOUNT_EXCEEDED");
  assert.equal(x.severity, "orange");
  assert.deepEqual([x.details.symbol, x.details.intent_amount, x.details.granted, x.details.decidedBy], ["USDC", "10", huge, "rule"]);
  assert.equal(x.fix.retry, "change");
  const unl = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: MAX256, intent });
  assert.equal(unl.body.verdict, "orange");
  assert.equal(unl.body.reasons.find((y) => y.code === "INTENT_AMOUNT_EXCEEDED").details.granted, "unlimited");
  // The amount the intent names (or within 5%) is fine, and a dollar amount counts for USDC.
  for (const [amount, said] of [["10000000", intent], ["10400000", intent], ["10000", "pay $0.01 for a price API"]]) {
    const ok = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount, intent: said });
    assert.ok(!codes(ok).includes("INTENT_AMOUNT_EXCEEDED"), `${amount} for "${said}"`);
    assert.equal(ok.body.verdict, "green");
  }
  // An intent without an amount of this token isn't read by the rule.
  assert.ok(!codes(await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: huge, intent: "swap 10 ETH for something" })).includes("INTENT_AMOUNT_EXCEEDED"));
});

test("the check gives a fix per orange or red reason: an unlimited approval says approve the exact amount; a flagged spender says don't sign", async () => {
  const r = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: (2n ** 256n - 1n).toString() });
  const unl = r.body.reasons.find((x) => x.code === "UNLIMITED_APPROVAL");
  assert.equal(unl.fix.retry, "change");
  assert.deepEqual(unl.fix.set, { amount: "the exact amount needed" });
  for (const x of r.body.reasons) if (x.severity === "info") assert.equal(x.fix, undefined, x.code);
  const bad = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: PHISH, amount: "1" });
  assert.equal(bad.body.reasons.find((x) => x.code === "MALICIOUS_CONTRACT_BEHAVIOR").fix.retry, "never");
  assert.equal(bad.body.fixable, false);
});

test("every answer says what it checked and what it didn't: an approval without from or origin names the fields to send", async () => {
  const r = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "1000000" });
  assert.equal(r.body.verdict, "green");
  const checked = r.body.checked.map((x) => x.check);
  for (const c of ["permissions", "reputation", "tokens"]) assert.ok(checked.includes(c), c);
  const sends = Object.fromEntries(r.body.not_checked.filter((x) => x.send).map((x) => [x.check, x.send]));
  assert.equal(sends.simulation, "from");
  assert.equal(sends.site, "origin");
  assert.equal(sends.intent, "intent");
  assert.equal(typeof r.body.checks_complete, "boolean");
});

test("approval to a flagged contract is red", async () => {
  const r = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: PHISH, amount: "1" });
  assert.equal(r.body.verdict, "red");
  assert.ok(codes(r).includes("MALICIOUS_CONTRACT_BEHAVIOR"));
});

test("an official contract GoPlus flags anyway: its reputation flags are info on its own chain; a sanctions hit stays red", async () => {
  const r = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: UR_BASE, amount: "1" });
  assert.notEqual(r.body.verdict, "red");
  assert.ok(!codes(r).includes("MALICIOUS_CONTRACT_BEHAVIOR") && !codes(r).includes("PHISHING_ACTIVITIES"));
  const note = r.body.reasons.find((x) => x.code === "GOPLUS_FLAGS_ON_OFFICIAL_CONTRACT");
  assert.equal(note.severity, "info");
  assert.deepEqual(note.details, { contract: "Uniswap Universal Router", flags: ["phishing_activities", "malicious_contract_behavior"] });
  // The same address on a chain where it is not the official router: red as before.
  const elsewhere = await check({ type: "approval", chainId: 1, token: TOKEN, spender: UR_BASE, amount: "1" });
  assert.equal(elsewhere.body.verdict, "red");
  assert.ok(codes(elsewhere).includes("MALICIOUS_CONTRACT_BEHAVIOR"));
  const sanctioned = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: ROUTER02_BASE, amount: "1" });
  assert.equal(sanctioned.body.verdict, "red");
  assert.ok(codes(sanctioned).includes("SANCTIONED"));
});

test("revoking a flagged spender is not red", async () => {
  const r = await check({ type: "transaction", chainId: 8453, to: TOKEN, data: approveData(PHISH, 0) });
  assert.equal(r.body.verdict, "green");
  assert.ok(codes(r).includes("REVOKES_APPROVAL"));
});

test("approve calldata is decoded like an approval", async () => {
  const r = await check({ type: "transaction", chainId: 8453, to: TOKEN, data: approveData(EOA, MAX256) });
  assert.equal(r.body.subject.kind, "token_approve");
  assert.equal(r.body.verdict, "red");
});

test("unknown calldata reports its selector", async () => {
  const r = await check({ type: "transaction", chainId: 8453, to: GOOD, data: "0xdeadbeef" });
  assert.equal(r.body.subject.selector, "0xdeadbeef");
  assert.ok(codes(r).includes("UNDECODED_CALL"));
});

// ---------- signatures ----------

const sig = (primaryType, message, domain = {}) => ({
  type: "signature", chainId: 8453,
  typedData: { primaryType, domain: { chainId: 8453, verifyingContract: PERMIT2, ...domain }, message },
});

test("exact EIP-2612 permit to a contract is green", async () => {
  const r = await check(sig("Permit", { owner: USER, spender: GOOD, value: "1000000", nonce: 0, deadline: FAR }, { verifyingContract: TOKEN }));
  assert.equal(r.body.verdict, "green");
  assert.equal(r.body.subject.offchain, true);
});

test("any permit to a plain wallet is red", async () => {
  const r = await check(sig("Permit", { owner: USER, spender: EOA, value: "5", nonce: 0, deadline: FAR }, { verifyingContract: TOKEN }));
  assert.equal(r.body.verdict, "red");
  assert.ok(codes(r).includes("SIGNATURE_GRANT_TO_EOA"));
});

test("DAI-style permit is treated as unlimited", async () => {
  const r = await check(sig("Permit", { holder: USER, spender: GOOD, nonce: 0, expiry: 0, allowed: true }, { verifyingContract: TOKEN }));
  assert.ok(codes(r).includes("UNLIMITED_APPROVAL"));
});

test("Permit2 batch checks every token and flags long expirations", async () => {
  const r = await check(sig("PermitBatch", {
    details: [
      { token: TOKEN, amount: MAX160, expiration: FAR, nonce: 0 },
      { token: GOOD, amount: "10", expiration: "0", nonce: 0 },
    ],
    spender: GOOD, sigDeadline: FAR,
  }));
  assert.equal(r.body.subject.grants.length, 2);
  assert.equal(r.body.subject.grants[0].tokenSymbol, "USDC");
  assert.equal(r.body.subject.grants[1].tokenSymbol, undefined); // no GoPlus token record
  assert.equal(r.body.verdict, "orange");
  assert.ok(codes(r).includes("LONG_LIVED_PERMISSION"));
});

test("Permit2 domain that is not the canonical contract is flagged", async () => {
  const r = await check(sig("PermitSingle",
    { details: { token: TOKEN, amount: "10", expiration: "0", nonce: 0 }, spender: GOOD, sigDeadline: FAR },
    { verifyingContract: GOOD }));
  assert.ok(codes(r).includes("NONCANONICAL_PERMIT2"));
});

test("Permit2 signature transfer is at least orange", async () => {
  const r = await check(sig("PermitTransferFrom", { permitted: { token: TOKEN, amount: "10" }, spender: GOOD, nonce: 0, deadline: FAR }));
  assert.equal(r.body.verdict, "orange");
  assert.ok(codes(r).includes("SIGNATURE_TRANSFER"));
});

test("Seaport listing that pays the offerer nothing is red", async () => {
  const r = await check({
    type: "signature", chainId: 1,
    typedData: {
      primaryType: "OrderComponents",
      domain: { name: "Seaport", chainId: 1, verifyingContract: "0x0000000000000068F116a894984e2DB1123eB395" },
      message: { offerer: USER, offer: [{ itemType: 2 }], consideration: [{ recipient: EOA }], endTime: FAR },
    },
  });
  assert.equal(r.body.verdict, "red");
  assert.ok(codes(r).includes("ORDER_PAYS_YOU_NOTHING"));
});

const payment = (to, value, validBefore = String(Math.floor(Date.now() / 1000) + 300)) =>
  sig("TransferWithAuthorization", { from: USER, to, value, validAfter: "0", validBefore, nonce: "0x" + "00".repeat(32) },
    { name: "USD Coin", version: "2", verifyingContract: TOKEN });

test("x402 payment (EIP-3009) to a plain wallet is green", async () => {
  const r = await check(payment(EOA, "20000"));
  assert.equal(r.body.verdict, "green");
  assert.equal(r.body.subject.kind, "transfer_authorization");
  assert.equal(r.body.subject.grants[0].mode, "payment");
  assert.ok(codes(r).includes("PAYMENT_AUTHORIZATION"));
  assert.ok(!codes(r).includes("SIGNATURE_GRANT_TO_EOA"));
});

test("x402 payment to a flagged recipient is red", async () => {
  const r = await check(payment(PHISH, "20000"));
  assert.equal(r.body.verdict, "red");
});

test("x402 payment to an EIP-7702 wallet is green, not an unverified contract", async () => {
  const r = await check(payment(DELEGATED, "20000"));
  assert.equal(r.body.verdict, "green");
  assert.ok(codes(r).includes("EIP7702_DELEGATED_WALLET"));
  assert.ok(!codes(r).includes("UNVERIFIED_CONTRACT"));
});

test("payment authorization valid for months is orange", async () => {
  const r = await check(payment(EOA, "20000", FAR));
  assert.equal(r.body.verdict, "orange");
  assert.ok(codes(r).includes("LONG_LIVED_PERMISSION"));
});

test("payment authorization valid for 30 days is orange too; an hour is fine", async () => {
  const days = (n) => String(Math.floor(Date.now() / 1000) + n * 86400);
  const month = await check(payment(EOA, "20000", days(30)));
  assert.equal(month.body.verdict, "orange");
  assert.ok(codes(month).includes("LONG_LIVED_PERMISSION"));
  const hour = await check(payment(EOA, "20000", String(Math.floor(Date.now() / 1000) + 3600)));
  assert.equal(hour.body.verdict, "green");
});

test("unrecognized typed data is orange, not green", async () => {
  const r = await check(sig("SomethingNew", { foo: "bar" }, { verifyingContract: GOOD }));
  assert.equal(r.body.verdict, "orange");
  assert.ok(codes(r).includes("UNRECOGNIZED_SIGNATURE"));
});

// TapeRelay (TapeOut containers' relay servers): keys signed by the circuit holder's wallet (src/taperelay.js)
const tapeRelay = (primaryType, message, chainId = 196) => ({
  type: "signature", chainId,
  typedData: { primaryType, domain: { name: "TapeRelay", version: "1", chainId }, message },
});
const SESSION_KEY = "0x3333333333333333333333333333333333333333";
const nowSec = () => Math.floor(Date.now() / 1000);
const delegation = (over = {}) => ({ account: "7.2.1.tape", sessionKey: SESSION_KEY, servers: ["relay1.taperelay.com:4246"], notBefore: nowSec(), expires: nowSec() + 3600, app: "", scopes: ["objects"], ...over });

test("TapeRelay session key for an hour, objects only: green, with what it may do", async () => {
  const r = await check(tapeRelay("ScopedDelegation", delegation()));
  assert.equal(r.body.verdict, "green");
  const k = r.body.reasons.find((x) => x.code === "TAPERELAY_SESSION_KEY");
  assert.equal(k.severity, "info");
  assert.equal(k.subject, SESSION_KEY);
  assert.deepEqual(k.details.can, ["store and read files"]);
  assert.ok(!codes(r).includes("UNRECOGNIZED_SIGNATURE"));
});

test("TapeRelay developer key with release: orange, with fixes", async () => {
  const r = await check(tapeRelay("DeveloperKey", { ...delegation({ expires: nowSec() + 90 * 86400, scopes: ["objects", "release"] }), note: "ci" }));
  assert.equal(r.body.verdict, "orange");
  assert.ok(codes(r).includes("TAPERELAY_DEVELOPER_KEY"));
  assert.ok(codes(r).includes("TAPERELAY_DELETE_SCOPE"));
  const dk = r.body.reasons.find((x) => x.code === "TAPERELAY_DEVELOPER_KEY");
  assert.equal(dk.details.note, "ci");
  assert.equal(dk.details.days, 90);
  assert.equal(dk.fix.retry, "ask");
});

test("TapeRelay session key: release, a week, or a circuit on another chain are orange", async () => {
  const rel = await check(tapeRelay("ScopedDelegation", delegation({ scopes: ["objects", "release"] })));
  assert.ok(codes(rel).includes("TAPERELAY_UNKNOWN_SCOPE"), "release is for developer keys only");
  const week = await check(tapeRelay("ScopedDelegation", delegation({ expires: nowSec() + 7 * 86400 })));
  assert.ok(codes(week).includes("TAPERELAY_LIFETIME"));
  const bsc = await check(tapeRelay("ScopedDelegation", delegation({ account: "7.1.tape" })));
  assert.ok(codes(bsc).includes("TAPERELAY_ACCOUNT_MISMATCH"), "7.1.tape is on BNB Smart Chain, signed for X Layer");
  const ok = await check(tapeRelay("ScopedDelegation", delegation({ account: "7.1.tape" }), 56));
  assert.ok(!codes(ok).includes("TAPERELAY_ACCOUNT_MISMATCH"));
});

test("TapeRelay revocation and a single request are info", async () => {
  const rev = await check(tapeRelay("Revocation", { account: "7.2.1.tape", sessionKey: SESSION_KEY, revokedAt: nowSec() }));
  assert.equal(rev.body.verdict, "green");
  assert.ok(codes(rev).includes("TAPERELAY_REVOCATION"));
  const req = await check(tapeRelay("Request", { account: "7.2.1.tape", server: "relay1.taperelay.com:4246", method: "POST", path: "/v1/objects", query: "", bodyHash: "0x" + "ab".repeat(32), timestamp: nowSec(), nonce: "0x" + "cd".repeat(16) }));
  assert.equal(req.body.verdict, "green");
  assert.ok(codes(req).includes("TAPERELAY_MESSAGE"));
});

test("typedData may be sent as a JSON string", async () => {
  const body = sig("Permit", { owner: USER, spender: GOOD, value: "1", nonce: 0, deadline: FAR }, { verifyingContract: TOKEN });
  body.typedData = JSON.stringify(body.typedData);
  assert.equal((await check(body)).status, 200);
});

test("GoPlus partial data still gives a verdict, marked, and a missing is_contract counts as a plain wallet", async () => {
  const r = await check(sig("Permit", { owner: USER, spender: PARTIAL, value: "5", nonce: 0, deadline: FAR }, { verifyingContract: TOKEN }));
  assert.equal(r.status, 200);
  assert.equal(r.body.verdict, "red");
  assert.ok(codes(r).includes("SIGNATURE_GRANT_TO_EOA"));
  assert.ok(codes(r).includes("PARTIAL_SOURCE_DATA"));
});

test("EIP-7702 wallet: the delegate contract is named and screened; a clean one adds nothing", async () => {
  const r = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: DELEGATED, amount: "1000000" });
  const d = r.body.reasons.find((x) => x.code === "EIP7702_DELEGATED_WALLET");
  assert.equal(d.details.delegate, "0x" + "ab".repeat(20));
  assert.ok(!codes(r).includes("MALICIOUS_DELEGATE"));
  assert.ok(!codes(r).includes("UNVERIFIED_DELEGATE"));
});

test("EIP-7702 wallet delegating to a flagged contract is red, with the delegate and flags", async () => {
  const r = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: DELEGATED_BAD, amount: "1000000" });
  assert.equal(r.body.verdict, "red");
  const m = r.body.reasons.find((x) => x.code === "MALICIOUS_DELEGATE");
  assert.equal(m.subject, DELEGATED_BAD);
  assert.equal(m.details.delegate, PHISH);
  assert.deepEqual(m.details.flags, ["phishing_activities", "drainer"]);
});

test("EIP-7702 wallet delegating to unverified code is orange", async () => {
  const r = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: DELEGATED_UNVERIFIED, amount: "1000000" });
  assert.equal(r.body.verdict, "orange");
  const u = r.body.reasons.find((x) => x.code === "UNVERIFIED_DELEGATE");
  assert.equal(u.details.delegate, UNVERIFIED_IMPL);
});

test("EIP-7702 authorization to a clean, verified contract is orange: the contract gets the whole wallet", async () => {
  const r = await check({ type: "authorization", chainId: 8453, address: GOOD, origin: "app.uniswap.org" });
  assert.equal(r.status, 200);
  assert.equal(r.body.verdict, "orange", JSON.stringify(r.body.reasons));
  const a = r.body.reasons.find((x) => x.code === "EIP7702_AUTHORIZATION");
  assert.deepEqual([a.severity, a.subject, a.details], ["orange", GOOD, { chains: [8453] }]);
  assert.deepEqual(r.body.subject, { kind: "authorization", chainId: 8453, delegate: GOOD, authorizationChainId: 8453, origin: "app.uniswap.org" });
  assert.ok(!r.body.reasons.some((x) => x.severity === "red"));
});

test("code GoPlus calls unverified but Sourcify has verified is verified: a delegate, a contract, an authorization", async () => {
  // A wallet delegating to it (like Coinbase Smart Wallet's 7702 upgrade to its EIP7702Proxy): no orange.
  const d = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: DELEGATED_SOURCIFY, amount: "1000000" });
  assert.ok(!codes(d).includes("UNVERIFIED_DELEGATE"), JSON.stringify(d.body.reasons));
  assert.ok(d.body.reasons.some((x) => x.code === "VERIFIED_ON_SOURCIFY" && x.subject === SOURCIFY_IMPL));
  // The contract itself as a spender: no UNVERIFIED_CONTRACT.
  const c = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: SOURCIFY_IMPL, amount: "1000000" });
  assert.ok(!codes(c).includes("UNVERIFIED_CONTRACT"));
  assert.ok(codes(c).includes("VERIFIED_ON_SOURCIFY"));
  // An authorization to it: orange like any verified delegate (it gets the whole wallet), not red.
  const a = await check({ type: "authorization", chainId: 8453, address: SOURCIFY_IMPL });
  assert.equal(a.body.verdict, "orange", JSON.stringify(a.body.reasons));
  assert.ok(!codes(a).includes("AUTHORIZATION_TO_UNVERIFIED_CONTRACT"));
  assert.ok(codes(a).includes("VERIFIED_ON_SOURCIFY"));
  // Code neither GoPlus nor Sourcify has verified stays unverified; GoPlus-verified code isn't asked about.
  const u = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: DELEGATED_UNVERIFIED, amount: "1000000" });
  assert.ok(codes(u).includes("UNVERIFIED_DELEGATE"));
  assert.ok(sourcifyCalls.some((x) => x.toLowerCase().includes(UNVERIFIED_IMPL)));
  assert.ok(!sourcifyCalls.some((x) => x.toLowerCase().includes(GOOD.toLowerCase())), "GoPlus said verified: Sourcify not asked");
});

test("EIP-7702 authorization: red for a flagged contract, unverified code, no contract yet or a delegated wallet", async () => {
  const flagged = await check({ type: "authorization", chainId: 8453, address: PHISH });
  assert.equal(flagged.body.verdict, "red");
  assert.deepEqual(flagged.body.reasons.find((x) => x.code === "AUTHORIZATION_TO_FLAGGED_CONTRACT").details, { flags: ["phishing_activities", "drainer"] });
  const unverified = await check({ type: "authorization", chainId: 8453, address: UNVERIFIED_IMPL });
  assert.equal(unverified.body.verdict, "red");
  assert.ok(codes(unverified).includes("AUTHORIZATION_TO_UNVERIFIED_CONTRACT"));
  const empty = await check({ type: "authorization", chainId: 8453, address: UNDEPLOYED });
  assert.equal(empty.body.verdict, "red");
  assert.ok(codes(empty).includes("AUTHORIZATION_TO_NO_CONTRACT"));
  assert.ok(!codes(empty).includes("AUTHORIZATION_TO_UNVERIFIED_CONTRACT"), "no code: nothing to verify");
  const wallet = await check({ type: "authorization", chainId: 8453, address: DELEGATED });
  assert.equal(wallet.body.reasons.find((x) => x.code === "AUTHORIZATION_TO_DELEGATED_WALLET").details.delegate, "0x" + "ab".repeat(20));
});

test("EIP-7702 authorization to a contract on GoPlus's trust list is green, unless it is valid on every chain", async () => {
  const r = await check({ type: "authorization", chainId: 8453, address: TRUSTED_IMPL });
  assert.equal(r.body.verdict, "green", JSON.stringify(r.body.reasons));
  assert.equal(r.body.reasons.find((x) => x.code === "EIP7702_AUTHORIZATION").severity, "info");
  assert.ok(codes(r).includes("ON_TRUST_LIST"));
  const all = await check({ type: "authorization", chainId: 8453, address: TRUSTED_IMPL, authorizationChainId: 0 });
  assert.equal(all.body.verdict, "orange");
  assert.ok(codes(all).includes("AUTHORIZATION_ALL_CHAINS"));
  assert.deepEqual(all.body.reasons.find((x) => x.code === "EIP7702_AUTHORIZATION").details, { chains: "all" });
});

test("EIP-7702 authorization: clearing a delegation is green; with from, the wallet's current delegation is shown", async () => {
  const calls = goplusCalls;
  const clear = await check({ type: "authorization", chainId: 8453, address: "0x0000000000000000000000000000000000000000", from: DELEGATED });
  assert.equal(clear.body.verdict, "green", JSON.stringify(clear.body.reasons));
  assert.ok(codes(clear).includes("REVOKES_DELEGATION"));
  assert.equal(goplusCalls, calls, "nothing to look up");
  const cur = clear.body.reasons.find((x) => x.code === "CURRENT_DELEGATION");
  assert.deepEqual([cur.subject, cur.details], [DELEGATED, { delegate: "0x" + "ab".repeat(20) }]);
  const same = await check({ type: "authorization", chainId: 8453, address: "0x" + "ab".repeat(20), from: DELEGATED, nonce: "7" });
  assert.equal(same.body.reasons.find((x) => x.code === "CURRENT_DELEGATION").details.unchanged, true);
  assert.equal(same.body.subject.nonce, "7");
});

test("EIP-7702 authorization: chain RPC down is orange (code unknown); bad input is a 400", async () => {
  rpcDown = true;
  try {
    const r = await check({ type: "authorization", chainId: 8453, address: "0x2222222222222222222222222222222222222277" });
    assert.equal(r.status, 200);
    assert.ok(codes(r).includes("DELEGATE_CODE_UNKNOWN"));
    assert.equal(r.body.verdict, "orange");
  } finally {
    rpcDown = false;
  }
  for (const body of [
    { type: "authorization", chainId: 8453 },
    { type: "authorization", chainId: 8453, address: GOOD, authorizationChainId: 1 },
    { type: "authorization", address: GOOD },
  ]) {
    const bad = await check(body);
    assert.equal(bad.status, 400, JSON.stringify(body));
    assert.equal(bad.body.verdict, null);
  }
});

test("UPGRADEABLE_PROXY only when the chain confirms it: EIP-1967 slot or EIP-1167 clone, naming what it points to", async () => {
  const real = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: REAL_PROXY, amount: "1000000" });
  const r = real.body.reasons.find((x) => x.code === "UPGRADEABLE_PROXY" && x.subject === REAL_PROXY);
  assert.deepStrictEqual(r.details, { kind: "eip1967", points_to: IMPL });
  const clone = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: MIN_PROXY, amount: "1000000" });
  assert.deepStrictEqual(clone.body.reasons.find((x) => x.code === "UPGRADEABLE_PROXY").details, { kind: "eip1167", points_to: IMPL });
});

test("a GoPlus is_proxy with no proxy layout on-chain (like DEGEN) is not shown", async () => {
  const r = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: FAKE_PROXY, amount: "1000000" });
  assert.strictEqual(r.status, 200);
  assert.ok(!r.body.reasons.some((x) => x.code === "UPGRADEABLE_PROXY"), JSON.stringify(r.body.reasons));
});

test("a source is named only when it said something", async () => {
  const LIST = "0x5eeded0000000000000000000000000000000006";
  const sources = async (body) => (await check(body)).body.sources;
  const delegate = (address) => ({ type: "authorization", chainId: 8453, address });
  rpcDown = true;
  assert.ok(!(await sources(delegate(LIST))).includes("chain-rpc"));
  rpcDown = false;
  for (const again of [1, 2]) assert.ok((await sources(delegate(LIST))).includes("chain-rpc"), again === 2 ? "also when it was asked a moment ago" : "asked");
  const transfer = { type: "approval", chainId: 8453, token: TOKEN, spender: REAL_PROXY, amount: "1000000" };
  assert.ok((await sources(transfer)).includes("chain-rpc"));
  // Typed data that names no contract: nothing to ask GoPlus.
  const nameless = { type: "signature", chainId: 8453, typedData: { primaryType: "Order", types: { Order: [{ name: "id", type: "uint256" }] }, domain: { name: "Foo" }, message: { id: 1 } } };
  assert.deepEqual((await sources(nameless)).filter((s) => s === "goplus"), []);
  // A message is judged by rules; GoPlus is only asked about the site.
  const message = (origin) => ({ type: "message", message: "Sign in", ...(origin && { origin }) });
  assert.deepEqual((await sources(message())).filter((s) => s === "goplus"), []);
  assert.ok((await sources(message("app-one.example.com"))).includes("goplus"));
  goplusDown = true;
  assert.ok(!(await sources(message("app-two.example.com"))).includes("goplus"));
});

test("chain RPC down: the GoPlus proxy flag stays, marked unconfirmed, and the check still answers", async () => {
  rpcDown = true;
  try {
    const FRESH = UNCHECKED_PROXY; // the approved token (the check's target), never looked up before (lookups are cached)
    const r = await check({ type: "approval", chainId: 8453, token: FRESH, spender: EOA, amount: "1000000" });
    assert.strictEqual(r.status, 200);
    const p = r.body.reasons.find((x) => x.code === "UPGRADEABLE_PROXY" && x.subject === FRESH);
    assert.deepStrictEqual(p && p.details, { confirmed: false });
  } finally {
    rpcDown = false;
  }
});

test("contracts GoPlus doesn't call a proxy cost no storage reads", async () => {
  rpcMethods = [];
  await check({ type: "approval", chainId: 8453, token: TOKEN, spender: "0x2222222222222222222222222222222222222299", amount: "1000000" });
  assert.ok(!rpcMethods.includes("eth_getStorageAt"), rpcMethods.join(","));
});

test("permit to an EIP-7702 wallet is red, not an unverified contract", async () => {
  const r = await check(sig("Permit", { owner: USER, spender: DELEGATED, value: "5", nonce: 0, deadline: FAR }, { verifyingContract: TOKEN }));
  assert.equal(r.body.verdict, "red");
  assert.ok(codes(r).includes("SIGNATURE_GRANT_TO_EOA"));
  assert.ok(codes(r).includes("EIP7702_DELEGATED_WALLET"));
  assert.ok(!codes(r).includes("UNVERIFIED_CONTRACT"));
});

test("chain RPC outage returns 503 and no verdict", async () => {
  rpcDown = true;
  const r = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: "0x4444444444444444444444444444444444444444", amount: "1" });
  assert.equal(r.status, 503);
  assert.equal(r.body.verdict, null);
});

// ---------- validation and fail-closed ----------

test("domain chainId mismatch is rejected", async () => {
  const r = await check(sig("Permit", {}, { chainId: 1, verifyingContract: TOKEN }));
  assert.equal(r.status, 400);
  assert.equal(r.body.verdict, null);
});

for (const [name, body] of Object.entries({
  "unsupported chain": { type: "approval", chainId: 999, token: TOKEN, spender: GOOD, amount: "1" },
  "bad address": { type: "approval", chainId: 8453, token: "0x123", spender: GOOD, amount: "1" },
  "negative amount": { type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "-1" },
  "boolean amount": { type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: true },
  "bad calldata": { type: "transaction", chainId: 8453, to: TOKEN, data: "hello" },
  "unknown type": { type: "vibes", chainId: 8453 },
})) {
  test(`validation: ${name} → 400`, async () => {
    const r = await check(body);
    assert.equal(r.status, 400);
    assert.equal(r.body.verdict, null);
  });
}

test("GoPlus outage returns 503 and no verdict", async () => {
  goplusDown = true;
  const r = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: "0x3333333333333333333333333333333333333333", amount: "1" });
  assert.equal(r.status, 503);
  assert.equal(r.body.verdict, null);
});

test("Claude outage on /explain returns 503, never a bare verdict", async () => {
  claudeDown = true;
  const r = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "1" }, "/v1/check/explain");
  assert.equal(r.status, 503);
  assert.equal(r.body.verdict, null);
});

test("/explain returns the explanation in the requested language", async () => {
  const r = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "1", lang: "nl" }, "/v1/check/explain");
  assert.equal(r.status, 200);
  assert.equal(r.body.explanation.lang, "nl");
  assert.ok(r.body.explanation.text.length > 0);
  const sent = claudeBodies.at(-1);
  assert.equal(sent.model, "claude-haiku-5-5");
  assert.deepEqual([sent.thinking, sent.output_config, sent.max_tokens], [{ type: "disabled" }, { effort: "low" }, 400]);
});

// ---------- token security ----------

test("USDC-like token: issuer controls are reported as info, the verdict stays green", async () => {
  const r = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "1000000" });
  assert.equal(r.body.verdict, "green");
  assert.ok(codes(r).includes("TOKEN_ON_TRUST_LIST"));
  assert.ok(codes(r).includes("TOKEN_UPGRADEABLE"));
  assert.equal(r.body.reasons.find((x) => x.code === "TOKEN_UPGRADEABLE").severity, "info");
  // GoPlus has no control fields for this proxy token, so the chain is asked.
  const pausable = r.body.reasons.find((x) => x.code === "TOKEN_PAUSABLE");
  assert.deepEqual(pausable, { code: "TOKEN_PAUSABLE", severity: "info", subject: TOKEN, details: { source: "onchain", pauser: "0x1ac78dfcae082e9fe286d1ccb12c17a3e906b906" } });
  assert.equal(r.body.reasons.find((x) => x.code === "TOKEN_BLACKLIST").details.blacklister, "0x158cfa498b1f72f458acf8df993c709efca11e31");
});

test("paying or approving a token whose transfers are paused right now is orange", async () => {
  const r = await check({ type: "approval", chainId: 8453, token: PAUSED_TOKEN, spender: GOOD, amount: "1000000" });
  assert.equal(r.body.verdict, "orange");
  assert.equal(r.body.reasons.find((x) => x.code === "TOKEN_PAUSED").subject, PAUSED_TOKEN);
});

test("a token GoPlus answers for costs no eth_call", async () => {
  rpcMethods = [];
  await check({ type: "approval", chainId: 8453, token: MINTABLE, spender: GOOD, amount: "1000000" });
  assert.ok(!rpcMethods.includes("eth_call"), rpcMethods.join(","));
});

test("approving a honeypot token is red, even for an exact amount to a verified contract", async () => {
  const r = await check({ type: "approval", chainId: 8453, token: HONEY, spender: GOOD, amount: "1000000" });
  assert.equal(r.body.verdict, "red");
  assert.ok(codes(r).includes("TOKEN_HONEYPOT"));
  assert.equal(r.body.reasons.find((x) => x.code === "TOKEN_HONEYPOT").subject, HONEY);
});

test("an x402 payment in a fake USDC is red and names the real token", async () => {
  const fake = sig("TransferWithAuthorization", { from: USER, to: EOA, value: "20000", validAfter: "0", validBefore: String(Math.floor(Date.now() / 1000) + 300), nonce: "0x" + "00".repeat(32) },
    { name: "USD Coin", version: "2", verifyingContract: FAKE_USDC });
  const r = await check(fake);
  assert.equal(r.body.verdict, "red");
  const reason = r.body.reasons.find((x) => x.code === "TOKEN_IMPERSONATION");
  assert.equal(reason.details.realToken, TOKEN);
  // The real USDC payment stays green.
  assert.equal((await check(payment(EOA, "20000"))).body.verdict, "green");
});

test("a 10%+ buy or sell tax is orange; a mintable token alone is only info", async () => {
  const taxed = await check({ type: "approval", chainId: 8453, token: TAXED, spender: GOOD, amount: "1000000" });
  assert.equal(taxed.body.verdict, "orange");
  assert.deepEqual(taxed.body.reasons.find((x) => x.code === "TOKEN_HIGH_TAX").details, { buyTax: 0.12, sellTax: 0.15 });
  const mint = await check({ type: "approval", chainId: 8453, token: MINTABLE, spender: GOOD, amount: "1000000" });
  assert.equal(mint.body.verdict, "green");
  assert.equal(mint.body.reasons.find((x) => x.code === "TOKEN_MINTABLE").severity, "info");
});

test("a token GoPlus does not know is reported, not guessed", async () => {
  const unknown = "0x7777000000000000000000000000000000000099";
  const r = await check({ type: "approval", chainId: 8453, token: unknown, spender: GOOD, amount: "1000000" });
  assert.equal(r.body.verdict, "green");
  assert.ok(codes(r).includes("TOKEN_NO_SECURITY_DATA"));
});

test("revoking needs no token lookup", async () => {
  const r = await check({ type: "approval", chainId: 8453, token: HONEY, spender: PHISH, amount: "0" });
  assert.ok(!codes(r).includes("TOKEN_HONEYPOT"));
});

test("repeated checks are served from cache", async () => {
  const spender = "0x4444444444444444444444444444444444444444";
  await check({ type: "approval", chainId: 8453, token: TOKEN, spender, amount: "1" });
  const first = goplusCalls;
  await check({ type: "approval", chainId: 8453, token: TOKEN, spender, amount: "1" });
  assert.equal(goplusCalls, first);
});

// ---------- PG1: OFAC sanctions and domain age ----------

test("a sanctioned spender is red, with the SDN entry; PG1 is credited", async () => {
  const r = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: SANCTIONED, amount: "1000000" });
  assert.equal(r.body.verdict, "red");
  const hit = r.body.reasons.find((x) => x.code === "SANCTIONED_ADDRESS");
  assert.equal(hit.subject, SANCTIONED);
  assert.deepEqual(hit.details.matches, [{ name: "LAZARUS GROUP", programs: ["DPRK3"] }]);
  assert.equal(hit.details.list, "OFAC SDN");
  assert.ok(r.body.sources.includes("pg1"));
  // GoPlus flags it too: one sanctions reason, crediting both sources.
  assert.ok(!codes(r).includes("SANCTIONED"));
  assert.equal(r.body.reasons.filter((x) => x.code === "SANCTIONED_ADDRESS").length, 1);
  assert.deepEqual(hit.details.alsoFlaggedBy, ["goplus"]);
});

test("a clean address says which list version it was screened against (info, signed)", async () => {
  const CLEAN = "0x5eeded0000000000000000000000000000000002";
  const r = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: CLEAN, amount: "1" });
  const s = r.body.reasons.find((x) => x.code === "SANCTIONS_SCREENED" && x.subject === CLEAN);
  assert.equal(s.severity, "info");
  assert.deepEqual(s.details, { list: "OFAC SDN", listed: false, listSynced: "2026-09-25T20:10:41Z" });
  assert.ok(!r.body.reasons.some((x) => x.code === "SANCTIONS_SCREENED" && x.subject === SANCTIONED));
});

test("PG1 down: GoPlus's SANCTIONED flag still makes a sanctioned spender red", async () => {
  resetPg1(); // forget the cached PG1 answer from the test above
  pg1Down = true;
  try {
    const r = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: SANCTIONED, amount: "1000000" });
    assert.equal(r.body.verdict, "red");
    assert.ok(codes(r).includes("SANCTIONED"));
    assert.ok(!codes(r).includes("SANCTIONED_ADDRESS"));
  } finally {
    pg1Down = false;
  }
});

test("with our own copy of the Treasury list loaded, it screens instead of PG1 (credited as ofac-sdn)", async () => {
  await loadSdn({ fetchImpl: async () => new Response(SDN_XML) });
  try {
    const r = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: SANCTIONED, amount: "1000000" });
    const hit = r.body.reasons.find((x) => x.code === "SANCTIONED_ADDRESS");
    assert.deepEqual(hit.details.matches, [{ name: "LAZARUS GROUP", programs: ["DPRK3"] }]);
    assert.equal(hit.details.listSynced, "2026-10-09", "the list's publish date");
    assert.ok(r.body.sources.includes("ofac-sdn"));
    const CLEAN = "0x5eeded0000000000000000000000000000000003";
    const clean = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: CLEAN, amount: "1" });
    assert.deepEqual(clean.body.reasons.find((x) => x.code === "SANCTIONS_SCREENED" && x.subject === CLEAN).details, { list: "OFAC SDN", listed: false, listSynced: "2026-10-09" });
  } finally {
    resetOfac();
  }
});

test("a Treasury list that couldn't be refreshed for days is still used, but the sanctions check doesn't count as complete", async () => {
  const CLEAN = "0x5eeded0000000000000000000000000000000004";
  const ask = async (body = { type: "approval", token: TOKEN, spender: CLEAN, amount: "1" }) => (await check({ chainId: 8453, ...body })).body;
  const said = (b) => b.not_checked.find((n) => n.check === "sanctions");
  try {
    await loadSdn({ fetchImpl: async () => new Response(SDN_XML), now: () => Date.now() - 4 * 86400_000 });
    for (const old of [await ask(), await ask({ type: "authorization", address: CLEAN })]) {
      assert.equal(old.reasons.find((x) => x.code === "SANCTIONS_SCREENED").details.stale, true);
      assert.match(said(old).why, /couldn't be refreshed for days.*published 2026-10-09/);
      assert.deepEqual([said(old).because, old.checks_complete], ["unavailable", false]);
    }
    for (const body of [{ type: "approval", token: TOKEN, spender: SANCTIONED, amount: "1" }, { type: "authorization", address: SANCTIONED }]) {
      const listed = await ask(body);
      assert.deepEqual([listed.verdict, listed.reasons.find((x) => x.code === "SANCTIONED_ADDRESS").details.stale], ["red", true]);
      assert.match(said(listed).why, /couldn't be refreshed for days/);
    }
    await loadSdn({ fetchImpl: async () => new Response(SDN_XML) });
    assert.equal(said(await ask()), undefined);
  } finally { resetOfac(); }
});

test("a sanctioned payment recipient in an x402 signature is red", async () => {
  const typedData = {
    primaryType: "TransferWithAuthorization",
    domain: { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: TOKEN },
    message: { from: USER, to: SANCTIONED, value: "10000", validAfter: "0", validBefore: FAR, nonce: "0x" + "00".repeat(32) },
  };
  const r = await check({ type: "signature", chainId: 8453, typedData });
  assert.equal(r.body.verdict, "red");
  assert.ok(codes(r).includes("SANCTIONED_ADDRESS"));
});

test("PG1 and the registries down: the check still answers, the gap is info, not charged as an error", async () => {
  pg1Down = true;
  rdapDown = true;
  resetDomainAge();
  const FRESH = "0x5eeded0000000000000000000000000000000001"; // not screened before (results are cached)
  const r = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: FRESH, amount: "1000000", origin: "uniswap.org" });
  assert.equal(r.status, 200);
  assert.equal(r.body.verdict, "green");
  assert.ok(codes(r).includes("SANCTIONS_SCREEN_UNAVAILABLE"));
  assert.ok(codes(r).includes("DOMAIN_AGE_UNAVAILABLE"));
});

test("origin: a 3-day-old domain is orange; an old one is context", async () => {
  resetDomainAge(); // the test above left IANA alone for a minute
  const fresh = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "1000000", origin: "https://claim-usdc-drop.xyz/connect?ref=1" });
  assert.equal(fresh.body.verdict, "orange");
  const hit = fresh.body.reasons.find((x) => x.code === "NEW_DOMAIN");
  assert.deepEqual([hit.subject, hit.details.ageDays], ["claim-usdc-drop.xyz", 3]);
  assert.equal(fresh.body.subject.origin, "claim-usdc-drop.xyz");
  const old = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "1000000", origin: "uniswap.org" });
  assert.equal(old.body.verdict, "green");
  assert.ok(codes(old).includes("DOMAIN_AGE"));
  assert.ok(old.body.sources.includes("rdap"));
});

test("origin: the domain age doesn't need PG1", async () => {
  pg1Down = true;
  resetPg1(); // forget PG1's cached answers
  resetDomainAge();
  const r = await check({ type: "message", message: "Sign in", origin: "https://claim-usdc-drop.xyz" });
  assert.equal(r.body.verdict, "orange");
  assert.ok(codes(r).includes("NEW_DOMAIN"));
  assert.ok(r.body.sources.includes("rdap") && !r.body.sources.includes("pg1"));
});

test("origin: an unregistered domain is orange; a TLD without RDAP is unknown, not a warning", async () => {
  const gone = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "1000000", origin: "no-such-site-3k2.com" });
  assert.equal(gone.body.verdict, "orange");
  assert.ok(codes(gone).includes("DOMAIN_NOT_REGISTERED"));
  const eu = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "1000000", origin: "fizzl.eu" });
  assert.equal(eu.body.verdict, "green");
  assert.ok(codes(eu).includes("DOMAIN_AGE_UNKNOWN"));
  assert.ok(!eu.body.sources.includes("rdap"), "no registry was asked");
});

test("origin reputation: a listed phishing site is red, credited to every list that has it", async () => {
  const r = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "1000000", origin: "https://002271coinbase.com/claim" });
  assert.equal(r.body.verdict, "red");
  const hit = r.body.reasons.find((x) => x.code === "PHISHING_SITE");
  assert.deepEqual(hit.details.flaggedBy, ["eth-phishing-detect", "goplus"]);
  assert.equal(hit.details.matchType, "exact");
  assert.equal(hit.details.lookalikeOf, "coinbase.com");
  assert.ok(r.body.sources.includes("eth-phishing-detect"));
  // GoPlus alone is enough for red.
  const gp = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "1000000", origin: "only-goplus-knows.com" });
  assert.equal(gp.body.verdict, "red");
  assert.deepEqual(gp.body.reasons.find((x) => x.code === "PHISHING_SITE").details.flaggedBy, ["goplus"]);
});

test("origin reputation: a lookalike is orange and names the brand; the real brand is allowlisted context", async () => {
  const fake = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "1000000", origin: "metamask-login.com" });
  assert.equal(fake.body.verdict, "orange");
  assert.equal(fake.body.reasons.find((x) => x.code === "LOOKALIKE_SITE").details.lookalikeOf, "metamask.io");
  const real = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "1000000", origin: "metamask.io" });
  assert.ok(codes(real).includes("SITE_ALLOWLISTED"));
  assert.ok(!codes(real).includes("LOOKALIKE_SITE"));
});

test("origin reputation: the MetaMask scanner is off by default", async () => {
  const r = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "1000000", origin: "x402-shop.example" });
  assert.ok(!codes(r).includes("WALLET_BLOCKS_SITE"));
  assert.ok(!r.body.sources.includes("metamask"));
  assert.ok(!codes(r).includes("SITE_REPUTATION_UNAVAILABLE"), "off is not unavailable");
});

test("origin reputation: with METAMASK_SCAN=on a MetaMask block is orange (scanner false positives), not red", async () => {
  process.env.METAMASK_SCAN = "on";
  try {
    const r = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "1000000", origin: "x402-shop.example" });
    const hit = r.body.reasons.find((x) => x.code === "WALLET_BLOCKS_SITE");
    assert.equal(hit.severity, "orange");
    assert.deepEqual(hit.details, { wallet: "MetaMask", action: "BLOCK", risks: [{ type: "DRAINER", severity: "CRITICAL" }] });
    assert.notEqual(r.body.verdict, "red");
    assert.ok(r.body.sources.includes("metamask"));
  } finally {
    delete process.env.METAMASK_SCAN;
  }
});

test("origin reputation: an unavailable source is info, never a clean result; ORIGIN_REPUTATION=off skips it", async () => {
  process.env.METAMASK_SCAN = "on";
  metamaskDown = true;
  resetPhishingList(); // and GitHub is down
  const r = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "1000000", origin: "sourcesdown.example" });
  assert.equal(r.status, 200);
  assert.deepEqual(r.body.reasons.find((x) => x.code === "SITE_REPUTATION_UNAVAILABLE").details.sources, ["eth-phishing-detect", "metamask"]);
  assert.ok(!r.body.sources.includes("eth-phishing-detect"));
  // A look-alike name needs no list.
  assert.ok(codes(await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "1000000", origin: "metamask-login.com" })).includes("LOOKALIKE_SITE"));
  process.env.ORIGIN_REPUTATION = "off";
  try {
    const off = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "1000000", origin: "002271coinbase.com" });
    assert.ok(!codes(off).some((c) => /PHISHING_SITE|LOOKALIKE_SITE|WALLET_BLOCKS_SITE|SITE_REPUTATION/.test(c)));
  } finally {
    delete process.env.ORIGIN_REPUTATION;
    delete process.env.METAMASK_SCAN;
    await loadTestPhishingList();
  }
});

test("origin: localhost and IPs are not looked up; junk is a 400 before any lookup", async () => {
  const local = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "1000000", origin: "http://localhost:3000" });
  assert.equal(local.status, 200);
  assert.equal(local.body.subject.origin, undefined);
  assert.ok(!codes(local).some((c) => c.startsWith("DOMAIN")));
  pg1Calls = 0;
  goplusCalls = 0;
  const bad = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "1", origin: "not a url" });
  assert.equal(bad.status, 400);
  assert.equal(pg1Calls + goplusCalls + rdapCalls, 0);
});

test("PG1: the membership key goes along as x-api-key when set, and only then", async () => {
  resetPg1();
  process.env.PG1_API_KEY = " test-member-key \n";
  await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "1" });
  assert.equal(pg1LastKey, "test-member-key");
  delete process.env.PG1_API_KEY;
  resetPg1();
  await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "1" });
  assert.equal(pg1LastKey, undefined);
});

test("PG1 rate_limited: the check answers, and PG1 is left alone for a while", async () => {
  resetPg1();
  pg1RateLimited = true;
  const r = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "1" });
  assert.equal(r.status, 200);
  assert.ok(codes(r).includes("SANCTIONS_SCREEN_UNAVAILABLE"));
  assert.ok(pg1Paused());
  const calls = pg1Calls;
  const again = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "2" });
  assert.equal(again.status, 200);
  assert.equal(pg1Calls, calls, "no PG1 calls while paused");
  resetPg1();
});

// Collects console.warn lines while fn runs.
async function warnings(fn) {
  const lines = [];
  const orig = console.warn;
  console.warn = (...a) => lines.push(a.join(" "));
  try { await fn(); } finally { console.warn = orig; }
  return lines;
}

test("PG1 slow start: one 503 is tried again, the address is still screened, and the reason is logged", async () => {
  resetPg1();
  process.env.PG1_API_KEY = "secret-member-key";
  pg1FailNext = 1;
  let r;
  const lines = await warnings(async () => {
    r = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: SANCTIONED, amount: "1" });
  });
  delete process.env.PG1_API_KEY;
  assert.equal(r.body.verdict, "red");
  assert.ok(codes(r).includes("SANCTIONED_ADDRESS"));
  assert.ok(!codes(r).includes("SANCTIONS_SCREEN_UNAVAILABLE"));
  // The 503 hits whichever PG1 call goes first: the sanctions screen or the wallet age.
  assert.ok(lines.some((l) => /^PG1 check_wallet_(sanctions|age): HTTP 503, retry ok$/.test(l)), lines.join("\n"));
  assert.ok(!lines.some((l) => l.includes("secret-member-key")), "the key is never logged");
  resetPg1();
});

test("PG1 down: tried twice, then the gap is info and both reasons are logged", async () => {
  resetPg1();
  pg1Down = true;
  let r;
  const lines = await warnings(async () => {
    r = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "1" });
  });
  assert.ok(codes(r).includes("SANCTIONS_SCREEN_UNAVAILABLE"));
  const failed = lines.filter((l) => l === "PG1 check_wallet_sanctions: HTTP 503, retry HTTP 503");
  assert.ok(failed.length >= 1, lines.join("\n"));
  assert.equal(pg1Calls, 2 * lines.length, "each screened address: one call and one retry");
  resetPg1();
});

test("PG1 rate_limited is not tried again", async () => {
  resetPg1();
  pg1RateLimited = true;
  const lines = await warnings(() => check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "1" }));
  assert.ok(lines.length >= 1 && lines.every((l) => /^PG1 check_wallet_(sanctions|age): rate_limited, paused 5 min$/.test(l)), lines.join("\n"));
  assert.equal(pg1Calls, lines.length, "one call per screened address, no retry");
  resetPg1();
});

test("PG1 key status for /health: unset, PG1's verdict on the key, never the key", async () => {
  resetPg1();
  delete process.env.PG1_API_KEY;
  assert.equal(await pg1KeyStatus(), "unset");
  process.env.PG1_API_KEY = "good-key";
  assert.equal(await pg1KeyStatus(), "active");
  resetPg1();
  process.env.PG1_API_KEY = "wrong-key";
  assert.equal(await pg1KeyStatus(), "invalid_or_expired");
  resetPg1();
  pg1Down = true;
  assert.equal(await pg1KeyStatus(), "unknown");
  pg1Down = false;
  resetPg1();
  process.env.PG1_API_KEY = "good-key";
  assert.equal(pg1KeyStatusNow(), "checking", "never waits on PG1");
  await new Promise((r) => setTimeout(r, 50));
  assert.equal(pg1KeyStatusNow(), "active");
  delete process.env.PG1_API_KEY;
  resetPg1();
});

test("/health doesn't ask PG1 again at every call while PG1 is down", async () => {
  resetPg1();
  process.env.PG1_API_KEY = "good-key";
  pg1Down = true;
  await warnings(async () => {
    pg1KeyStatusNow();
    await new Promise((r) => setTimeout(r, 50));
    const calls = pg1Calls;
    for (let i = 0; i < 5; i++) { assert.equal(pg1KeyStatusNow(), "unknown"); await new Promise((r) => setTimeout(r, 5)); }
    assert.equal(pg1Calls, calls);
  });
  delete process.env.PG1_API_KEY;
  resetPg1();
});

test("Jev second opinion: adds orange for a brand-imitating site name the lists miss; off without TYPESAFE_API_KEY", async () => {
  try {
    jevAnswers = { site_imitates_brand: 0.96 };
    const before = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "1000000", origin: "uniswap.org" });
    assert.ok(!codes(before).includes("AI_LOOKALIKE_SITE")); // no key: no Jev
    process.env.TYPESAFE_API_KEY = "ts-test";
    const r = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "1000000", origin: "uniswap.org" });
    const hit = r.body.reasons.find((x) => x.code === "AI_LOOKALIKE_SITE");
    assert.equal(hit.severity, "orange");
    assert.equal(hit.details.decidedBy, "jev");
    assert.equal(r.body.verdict, "orange");
    assert.ok(r.body.sources.includes("typesafe-jev"));
    // A site a phishing list already names gets no extra AI reason.
    const listed = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "1000000", origin: "metamask-login.com" });
    assert.ok(codes(listed).includes("LOOKALIKE_SITE"));
    assert.ok(!codes(listed).includes("AI_LOOKALIKE_SITE"));
    // The real USDC is never asked about: no AI token reason.
    assert.ok(!codes(r).includes("AI_TOKEN_IMPERSONATION"));
    // Nor is an opinion on that site missed when it doesn't come; one on another site is.
    jevAnswers = { site_imitates_brand: "?", site_lure: "?" }; // nothing usable
    const missed = async (origin, spender = GOOD) => (await check({ type: "approval", chainId: 8453, token: TOKEN, spender, amount: "1000000", origin })).body.reasons.find((x) => x.code === "SECOND_OPINION_UNAVAILABLE")?.details.not_judged;
    assert.equal(await missed("metamask-login2.com"), undefined);
    assert.deepEqual(await missed("a-new-app.example.com"), ["AI_LOOKALIKE_SITE", "AI_LURE_SITE"]);
    jevAnswers = { site_imitates_brand: "?" }; // one of the two
    assert.deepEqual(await missed("another-new-app.example.com"), ["AI_LOOKALIKE_SITE"]);
  } finally { delete process.env.TYPESAFE_API_KEY; jevAnswers = {}; }
});

test("Jev second opinion: a signature whose contract calls itself Uniswap is orange; the real token's permit is not asked", async () => {
  try {
    process.env.TYPESAFE_API_KEY = "ts-test";
    jevAnswers = { domain_impersonates: 0.95 };
    const fake = await check(sig("Permit", { owner: USER, spender: GOOD, value: "1000000", nonce: 0, deadline: FAR }, { verifyingContract: GOOD, name: "Uniswap V3" }));
    const hit = fake.body.reasons.find((x) => x.code === "AI_SIGNATURE_IMPERSONATION");
    assert.equal(hit.severity, "orange");
    assert.equal(hit.subject, GOOD.toLowerCase());
    assert.equal(fake.body.verdict, "orange");
    const real = await check(sig("Permit", { owner: USER, spender: GOOD, value: "1000000", nonce: 0, deadline: FAR }, { verifyingContract: TOKEN, name: "USD Coin" }));
    assert.ok(!codes(real).includes("AI_SIGNATURE_IMPERSONATION"));
  } finally { delete process.env.TYPESAFE_API_KEY; jevAnswers = {}; }
});

test("intent check: signing that does more than the agent says is orange INTENT_MISMATCH; a match is info; without a key the answer says so", async () => {
  try {
    const plain = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "1000000", intent: "pay 1 USDC for a price API" });
    assert.deepEqual(codes(plain).filter((c) => c.startsWith("INTENT_")), ["INTENT_UNAVAILABLE"], "no key: not asked");
    assert.deepEqual(plain.body.not_checked.filter((n) => n.check === "intent").map((n) => n.because), ["unavailable"]);
    process.env.TYPESAFE_API_KEY = "ts-test";
    jevAnswers = { intent_mismatch: 0.93 };
    jevCalls.length = 0;
    const bad = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: MAX256, intent: "pay 1 USDC for a price API" });
    const hit = bad.body.reasons.find((x) => x.code === "INTENT_MISMATCH");
    assert.equal(hit.severity, "orange");
    assert.equal(hit.details.intent, "pay 1 USDC for a price API");
    assert.equal(hit.details.decidedBy, "jev");
    assert.notEqual(bad.body.verdict, "green");
    const asked = jevCalls.find((c) => c.questions.intent_mismatch);
    assert.equal(asked.state.intent, "pay 1 USDC for a price API");
    assert.match(asked.state.effects.action, /allowance/);
    assert.match(asked.state.effects.grants[0]["may spend"], /^UNLIMITED/);
    jevAnswers = { intent_mismatch: 0.05 };
    const ok = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "1000000", intent: "approve 1 USDC for the swap" });
    assert.equal(ok.body.reasons.find((x) => x.code === "INTENT_MATCHES").severity, "info");
    assert.ok(!codes(ok).includes("INTENT_MISMATCH"));
    // Too long an intent is a 400; no intent, no question.
    assert.equal((await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "1", intent: "x".repeat(501) })).status, 400);
    jevCalls.length = 0;
    await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "1000000" });
    assert.ok(!jevCalls.some((c) => c.questions.intent_mismatch));
  } finally { delete process.env.TYPESAFE_API_KEY; jevAnswers = {}; }
});

// x402 requirements (src/x402-requirements.js): the signature against the 402 entry the agent is paying.
const accepted = (over = {}) => ({ accepted: { scheme: "exact", network: "eip155:8453", amount: "20000", asset: TOKEN, payTo: EOA, maxTimeoutSeconds: 300, extra: { name: "USD Coin", version: "2" }, ...over } });

// ENS payee-name (src/payee-name.js): a fake ENS reader, so no Ethereum call.
function ensFake({ origins = "https://weather.example.com", addr = EOA, fail = false } = {}) {
  return {
    now: async () => { if (fail) throw new Error("429 Too Many Requests"); return 1_796_000_000n; },
    text: async (n, key) => (key === "org.x402.origins" ? origins : null),
    addr: async (n, ct) => (ct === 2147492101n ? addr : null),
    registryOwner: async () => "0x000000000000000000000000000000000000dEaD",
    wrapperData: async () => null,
    secondLevel: async () => ({ expiry: 1_900_000_000n, grace: 0n }),
    extendedResolver: async () => false,
  };
}
const named = (name = "weather.402api.eth") => ({ ...accepted(), extensions: { "payee-name": { info: { name } } } });
const payeeName = (r) => r.body.reasons.find((x) => x.code.startsWith("X402_PAYEE_NAME_"));

test("x402 with an ENS payee-name: bound is info; a name that doesn't list the site or payTo, or a lookalike, is orange; a failed lookup is info", async () => {
  try {
    setPayeeNameReader(ensFake());
    let r = await check({ ...payment(EOA, "20000"), x402: named(), origin: "https://weather.example.com/v1/forecast" });
    assert.deepEqual([payeeName(r).code, payeeName(r).severity, payeeName(r).details.matchedBy], ["X402_PAYEE_NAME_BOUND", "info", "addr"]);
    r = await check({ ...payment(EOA, "20000"), x402: named(), origin: "weather-example.com" });
    assert.deepEqual([payeeName(r).code, payeeName(r).severity], ["X402_PAYEE_NAME_ORIGIN_NOT_LISTED", "orange"]);
    assert.equal(payeeName(r).details.detail.expected, "https://weather-example.com", "a bare hostname is taken as https");
    setPayeeNameReader(ensFake({ addr: GOOD }));
    r = await check({ ...payment(EOA, "20000"), x402: named(), origin: "https://weather.example.com" });
    assert.deepEqual([payeeName(r).code, payeeName(r).severity], ["X402_PAYEE_NAME_PAYTO_NOT_LISTED", "orange"]);
    assert.notEqual(r.body.verdict, "green");
    r = await check({ ...payment(EOA, "20000"), x402: named("Weather.402api.eth"), origin: "https://weather.example.com" });
    assert.equal(payeeName(r).code, "X402_PAYEE_NAME_NOT_NORMALIZED");
    setPayeeNameReader(ensFake({ fail: true }));
    r = await check({ ...payment(EOA, "20000"), x402: named(), origin: "https://weather.example.com" });
    assert.deepEqual([payeeName(r).code, payeeName(r).severity], ["X402_PAYEE_NAME_INCONCLUSIVE", "info"]);
    assert.ok(r.body.not_checked.some((n) => n.check === "payee_name" && n.because === "unavailable"));
    assert.equal(r.body.checks_complete, false);
    r = await check({ ...payment(EOA, "20000"), x402: named("weather.example"), origin: "https://weather.example.com" });
    assert.deepEqual([payeeName(r).code, payeeName(r).details.reason], ["X402_PAYEE_NAME_INCONCLUSIVE", "unsupported-name"]);
    assert.deepEqual(r.body.not_checked.filter((n) => n.check === "payee_name").map((n) => n.because), ["out_of_scope"]);
    r = await check({ ...payment(EOA, "20000"), x402: named() });
    assert.equal(payeeName(r).code, "X402_PAYEE_NAME_NO_ORIGIN", "without the site there is nothing to compare");
    r = await check({ ...payment(EOA, "20000"), x402: accepted(), origin: "https://weather.example.com" });
    assert.equal(payeeName(r), undefined, "no name declared, nothing asked");
    assert.equal((await check({ ...payment(EOA, "20000"), x402: named("x".repeat(300)) })).status, 400);
  } finally { setPayeeNameReader(null); }
});

test("x402 payment that matches what the seller asked: green with X402_REQUIREMENTS_MATCH", async () => {
  const r = await check({ ...payment(EOA, "20000"), x402: accepted() });
  assert.equal(r.body.verdict, "green");
  assert.ok(codes(r).includes("X402_REQUIREMENTS_MATCH"));
});

test("x402 payment for more, to someone else, in another token or on another chain than asked is red", async () => {
  const more = await check({ ...payment(EOA, "2000000"), x402: accepted() });
  assert.equal(more.body.verdict, "red");
  const r = more.body.reasons.find((x) => x.code === "X402_AMOUNT_ABOVE_REQUIRED");
  assert.equal(r.severity, "red");
  assert.equal(r.details.required, "20000");
  assert.equal(r.details.signing, "2000000");
  assert.ok(codes(await check({ ...payment(EOA, "20000"), x402: accepted({ payTo: "0x2222222222222222222222222222222222222222" }) })).includes("X402_RECIPIENT_MISMATCH"));
  assert.ok(codes(await check({ ...payment(EOA, "20000"), x402: accepted({ asset: "0x3333333333333333333333333333333333333333" }) })).includes("X402_ASSET_MISMATCH"));
  assert.ok(codes(await check({ ...payment(EOA, "20000"), x402: { accepted: { ...accepted().accepted, network: "eip155:1" } } })).includes("X402_NETWORK_MISMATCH"));
  assert.ok(!codes(await check({ ...payment(EOA, "20000"), x402: { ...accepted().accepted, network: "base", maxAmountRequired: "20000", amount: undefined } })).includes("X402_NETWORK_MISMATCH"), "v1 network names and maxAmountRequired, without the accepted wrapper");
});

// upto / auth-capture / exact through Permit2 (src/x402-schemes.js): the agent signs to the canonical x402 proxy or
// collector, and the seller is bound through the witness or the nonce.
const UPTO_PROXY = "0x4020A4f3b7b90ccA423B9fabCc0CE57C6C240002";
const UPTO_FAC = "0x4f1d5c3a8e2b7f9061d3e5a7c9b2f4e6a8d0c1b3";
const uptoPermit2Sig = (witness = {}) => sig("PermitWitnessTransferFrom", {
  permitted: { token: TOKEN, amount: "5000000" }, spender: UPTO_PROXY, nonce: "1", deadline: String(Math.floor(Date.now() / 1000) + 300),
  witness: { to: EOA, facilitator: UPTO_FAC, validAfter: "0", ...witness },
}, { name: "Permit2" });
const uptoAccepted = () => ({ accepted: { scheme: "upto", network: "eip155:8453", amount: "5000000", asset: TOKEN, payTo: EOA, maxTimeoutSeconds: 300, extra: { name: "USD Coin", version: "2", facilitatorAddress: UPTO_FAC } } });

test("x402 upto through Permit2 that pays the seller what it asked is green: an x402 payment, not an open signature transfer", async () => {
  const r = await check({ ...uptoPermit2Sig(), x402: uptoAccepted() });
  assert.equal(r.body.verdict, "green", JSON.stringify(r.body.reasons));
  assert.ok(codes(r).includes("X402_PERMIT2_PAYMENT"));
  assert.ok(codes(r).includes("X402_UPTO_MAXIMUM"));
  assert.ok(codes(r).includes("X402_REQUIREMENTS_MATCH"));
  assert.ok(!codes(r).includes("SIGNATURE_TRANSFER"));
});

test("x402 upto through Permit2 to another recipient is red; without the 402 it stays an orange signature transfer", async () => {
  const bad = await check({ ...uptoPermit2Sig({ to: GOOD }), x402: uptoAccepted() });
  assert.equal(bad.body.verdict, "red");
  assert.ok(codes(bad).includes("X402_RECIPIENT_MISMATCH"));
  assert.ok(codes(bad).includes("SIGNATURE_TRANSFER"), "not verified, so the transfer warning stays");
  const bare = await check(uptoPermit2Sig());
  assert.ok(codes(bare).includes("SIGNATURE_TRANSFER"));
  assert.ok(!codes(bare).includes("X402_PERMIT2_PAYMENT"));
});

test("x402 batch-settlement deposit: orange 'not checked', not a false recipient mismatch", async () => {
  const r = await check({ ...payment(GOOD, "5000000"), x402: { accepted: { ...uptoAccepted().accepted, scheme: "batch-settlement" } } });
  assert.ok(codes(r).includes("X402_SCHEME_NOT_CHECKED"));
  assert.ok(!codes(r).includes("X402_RECIPIENT_MISMATCH"));
  assert.equal(r.body.verdict, "orange");
});

test("x402 on a Permit2 allowance (PermitSingle) is refused: it is not an x402 payment", async () => {
  const r = await check({ ...sig("PermitSingle", { details: { token: TOKEN, amount: "5000000", expiration: FAR, nonce: "0" }, spender: GOOD, sigDeadline: FAR }), x402: uptoAccepted() });
  assert.equal(r.status, 400);
});

test("x402: a signature valid far beyond the seller's timeout, or another EIP-712 domain, is orange", async () => {
  const long = await check({ ...payment(EOA, "20000", String(Math.floor(Date.now() / 1000) + 7 * 86400)), x402: accepted() });
  assert.equal(long.body.verdict, "orange");
  assert.ok(codes(long).includes("X402_VALIDITY_TOO_LONG"));
  assert.ok(!codes(long).includes("LONG_LIVED_PERMISSION"), "judged once, against the seller's timeout");
  const dom = await check({ ...payment(EOA, "20000"), x402: accepted({ extra: { name: "USDC", version: "2" } }) });
  assert.ok(codes(dom).includes("X402_DOMAIN_MISMATCH"));
  const less = await check({ ...payment(EOA, "10000"), x402: accepted() });
  assert.equal(less.body.verdict, "green");
  assert.ok(codes(less).includes("X402_AMOUNT_BELOW_REQUIRED"));
});

test("x402 field: only on EIP-3009 payments, and malformed values are a 400", async () => {
  assert.equal((await check({ type: "approval", chainId: 8453, token: TOKEN, spender: EOA, amount: "1", x402: accepted() })).status, 400);
  assert.equal((await check({ ...payment(EOA, "20000"), x402: accepted({ amount: "1.5" }) })).status, 400);
  assert.equal((await check({ ...payment(EOA, "20000"), x402: accepted({ payTo: "nope" }) })).status, 400);
});

// Mandate check (x402 `authority` extension draft, src/mandate.js): the payment against the grant.
const edKeys = generateKeyPairSync("ed25519");
const mandateFor = (over = {}) => {
  const issuer = edKeys.publicKey.export({ format: "jwk" }).x;
  return { v: "x402-mandate/1", issuer, subject: USER, asset: TOKEN, cap: "100000", perPayment: "50000", recipients: [EOA], accountant: issuer, purpose: "test", notAfter: "2030-01-01T00:00:00Z", nonce: "n1", ...over };
};
const withMandate = (m, value, paymentId = "p1") => {
  const body = sig("TransferWithAuthorization", { from: USER, to: EOA, value, validAfter: "0", validBefore: String(Math.floor(Date.now() / 1000) + 300), nonce: eip3009Binding(mandateDigest(m), "p1") },
    { name: "USD Coin", version: "2", verifyingContract: TOKEN });
  return { ...body, mandate: { mandate: m, alg: "Ed25519", sig: edSign(null, Buffer.from("x402-mandate/1\n" + jcs(m)), edKeys.privateKey).toString("base64url"), paymentId } };
};

test("x402 payment inside its mandate: green with MANDATE_OK", async () => {
  const r = await check(withMandate(mandateFor(), "20000"));
  assert.equal(r.body.verdict, "green");
  assert.ok(codes(r).includes("MANDATE_OK"));
  assert.equal(r.body.mandate.ok, true);
});

test("x402 payment over its mandate's per-payment bound is red", async () => {
  const r = await check(withMandate(mandateFor(), "60000"));
  assert.equal(r.body.verdict, "red");
  assert.ok(codes(r).includes("MANDATE_OVER_LIMIT"));
  assert.equal(r.body.mandate.ok, false);
});

test("a nonce that is not the mandate binding is red", async () => {
  const r = await check(withMandate(mandateFor(), "20000", "p2"));
  assert.ok(codes(r).includes("MANDATE_BINDING_MISMATCH"));
  assert.equal(r.body.verdict, "red");
});

test("a mandate on something other than an EIP-3009 payment is refused before payment", async () => {
  const r = await check({ ...payment(EOA, "20000"), type: "approval", token: TOKEN, spender: EOA, amount: "1", mandate: {} });
  assert.equal(r.status, 400);
});

// ---------- simulation (src/simulate.js, eth_simulateV1) ----------
const SENDER = USER;
const ROUTER = "0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD"; // a contract (Uniswap's universal router)
const T = { transfer: "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef", approval: "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925", approvalAll: "0x17307eab39ab6107e8899845ad3d59bd9653c200f220920489ca2b5937696c31" };
const topic = (a) => "0x" + a.slice(2).toLowerCase().padStart(64, "0");
const simWord = (n) => "0x" + BigInt(n).toString(16).padStart(64, "0");
const logs = {
  erc20: (token, from, to, amount) => ({ address: token, topics: [T.transfer, topic(from), topic(to)], data: simWord(amount) }),
  native: (from, to, amount) => ({ address: "0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE", topics: [T.transfer, topic(from), topic(to)], data: simWord(amount) }),
  nft: (token, from, to, id) => ({ address: token, topics: [T.transfer, topic(from), topic(to), simWord(id)], data: "0x" }),
  approve: (token, owner, spender, amount) => ({ address: token, topics: [T.approval, topic(owner), topic(spender)], data: simWord(amount) }),
  approveAll: (token, owner, operator) => ({ address: token, topics: [T.approvalAll, topic(owner), topic(operator)], data: simWord(1) }),
};
const withSim = async (result, fn, { key = "test-key" } = {}) => {
  const before = process.env.ALCHEMY_API_KEY;
  if (key) process.env.ALCHEMY_API_KEY = key; else delete process.env.ALCHEMY_API_KEY;
  simResult = result;
  simCalls.length = 0;
  try { return await fn(); } finally { if (before === undefined) delete process.env.ALCHEMY_API_KEY; else process.env.ALCHEMY_API_KEY = before; simResult = SIM_OK; alchemyDown = false; }
};
const swap = (extra = {}) => check({ type: "transaction", chainId: 8453, from: SENDER, to: ROUTER, data: "0x3593564c", ...extra });

test("simulation: a transaction with from is simulated; what leaves and arrives is in the answer and an info line", async () => {
  const result = { status: "0x1", gasUsed: "0x1", logs: [logs.erc20(TOKEN, SENDER, ROUTER, 10000000), logs.native(ROUTER, SENDER, 3000000000000000n)] };
  const r = await withSim(result, () => swap({ value: "0" }));
  assert.equal(simCalls.length, 1);
  assert.match(simCalls[0].url, /base-mainnet\.g\.alchemy\.com\/v2\/test-key/);
  assert.equal(simCalls[0].body.method, "eth_simulateV1");
  assert.deepEqual(simCalls[0].body.params[0].blockStateCalls[0].calls[0], { from: SENDER.toLowerCase(), to: ROUTER.toLowerCase(), data: "0x3593564c", value: "0x0" });
  assert.equal(simCalls[0].body.params[0].traceTransfers, true);
  assert.equal(r.body.simulation.ok, true);
  assert.equal(r.body.simulation.source, "alchemy");
  assert.equal(r.body.simulation.changes.length, 2);
  const info = r.body.reasons.find((x) => x.code === "SIMULATED");
  assert.deepEqual(info.details.leaves, [{ to: ROUTER.toLowerCase(), asset: "erc20", symbol: "USDC", amount: "10" }]);
  assert.deepEqual(info.details.arrives, [{ from: ROUTER.toLowerCase(), asset: "native", symbol: "ETH", amount: "0.003" }]);
  assert.ok(r.body.sources.includes("alchemy"));
  assert.match(r.body.scope, /simulated/);
});

test("simulation: without an Alchemy key, or when Alchemy fails, the chain's public RPC simulates", async () => {
  const result = { status: "0x1", logs: [logs.erc20(TOKEN, SENDER, EOA, 5000000)] };
  const noKey = await withSim(result, () => swap(), { key: null });
  assert.equal(simCalls.length, 1);
  assert.match(simCalls[0].url, /base-rpc\.publicnode\.com/);
  assert.equal(noKey.body.simulation.source, "rpc");
  assert.equal(noKey.body.simulation.changes[0].amount, "5");
  assert.ok(!noKey.body.sources.includes("alchemy"));
  alchemyDown = true;
  const fallback = await withSim(result, () => swap());
  assert.deepEqual(simCalls.map((c) => new URL(c.url).hostname), ["base-mainnet.g.alchemy.com", "base-rpc.publicnode.com"]);
  assert.equal(fallback.body.simulation.source, "rpc");
  alchemyDown = false; rpcDown = true; // it simulates, and answers nothing else about an address it never saw
  try {
    const only = await withSim(result, () => check({ type: "transaction", chainId: 8453, from: SENDER, to: "0x5eeded0000000000000000000000000000000007", data: "0x12345678" }), { key: null });
    assert.deepEqual([only.body.simulation?.source, only.body.sources.includes("chain-rpc")], ["rpc", true]);
  } finally { rpcDown = false; }
});

test("simulation: an approval the call doesn't show, an NFT leaving, or a failing transaction is orange", async () => {
  const hidden = await withSim({ status: "0x1", logs: [logs.approve(TOKEN, SENDER, EOA, 2n ** 256n - 1n)] }, () => swap());
  assert.equal(hidden.body.verdict, "orange");
  assert.equal(hidden.body.reasons.find((x) => x.code === "HIDDEN_APPROVAL").subject, EOA);
  const all = await withSim({ status: "0x1", logs: [logs.approveAll(ROUTER, SENDER, EOA)] }, () => swap());
  assert.equal(all.body.reasons.find((x) => x.code === "HIDDEN_APPROVAL").details.asset, "nft_all");
  const nft = await withSim({ status: "0x1", logs: [logs.nft(ROUTER, SENDER, EOA, 7)] }, () => swap());
  assert.ok(nft.body.reasons.some((x) => x.code === "SIMULATION_NFT_OUT" && x.details.tokenId === "7"));
  const fails = await withSim({ status: "0x0", logs: [], error: { code: 3, message: "execution reverted: ERC20: transfer amount exceeds balance" } }, () => swap());
  assert.equal(fails.body.verdict, "orange");
  assert.equal(fails.body.reasons.find((x) => x.code === "SIMULATION_FAILS").details.error, "execution reverted: ERC20: transfer amount exceeds balance");
  assert.equal(fails.body.simulation.ok, false);
  const broke = await withSim({ rpcError: { code: -38014, message: "insufficient funds for gas * price + value: have 0 want 1000000000000000000" } }, () => swap({ value: "1000000000000000000" }));
  assert.equal(broke.body.verdict, "orange");
  assert.match(broke.body.reasons.find((x) => x.code === "SIMULATION_FAILS").details.error, /^insufficient funds/);
});

test("simulation: approve(spender, 0) on an NFT contract hands over token id 0; on a token it revokes", async () => {
  const call = { type: "transaction", chainId: 8453, from: SENDER, to: TOKEN, data: approveData(EOA, 0) };
  const id0 = { address: TOKEN, topics: [T.approval, topic(SENDER), topic(EOA), simWord(0)], data: "0x" };
  const nft = await withSim({ status: "0x1", logs: [id0] }, () => check(call));
  assert.deepEqual([nft.body.verdict, nft.body.reasons.find((x) => x.code === "HIDDEN_APPROVAL")?.subject], ["orange", EOA]);
  const revoke = await withSim({ status: "0x1", logs: [logs.approve(TOKEN, SENDER, EOA, 0)] }, () => check(call));
  assert.deepEqual([revoke.body.verdict, revoke.body.reasons.some((x) => x.code === "HIDDEN_APPROVAL")], ["green", false]);
});

test("simulation: a plain approve call is not a hidden approval; no from, SIMULATION=off or every RPC down: no simulation", async () => {
  const approve = await withSim({ status: "0x1", logs: [logs.approve(TOKEN, SENDER, ROUTER, 1000000)] },
    () => check({ type: "transaction", chainId: 8453, from: SENDER, to: TOKEN, data: approveData(ROUTER, 1000000) }));
  assert.ok(!approve.body.reasons.some((x) => x.code === "HIDDEN_APPROVAL"));
  const noFrom = await withSim(SIM_OK, () => check({ type: "transaction", chainId: 8453, to: ROUTER, data: "0x3593564c" }));
  assert.equal(noFrom.body.simulation, undefined);
  assert.equal(simCalls.length, 0);
  const down = await withSim("down", () => swap());
  assert.equal(down.body.simulation, undefined);
  assert.ok(!down.body.reasons.some((x) => x.code.startsWith("SIMULAT")));
  process.env.SIMULATION = "off";
  try {
    const off = await withSim(SIM_OK, () => swap());
    assert.equal(off.body.simulation, undefined);
    assert.equal(simCalls.length, 0);
    assert.match(off.body.scope, /transaction simulation/);
  } finally { delete process.env.SIMULATION; }
  assert.equal((await check({ type: "transaction", chainId: 8453, from: "nope", to: ROUTER, data: "0x" })).status, 400);
});

test("simulation: the intent check sees the simulated balance changes", async () => {
  jevCalls.length = 0;
  const before = process.env.TYPESAFE_API_KEY;
  process.env.TYPESAFE_API_KEY = "test";
  try {
    await withSim({ status: "0x1", logs: [logs.erc20(TOKEN, SENDER, EOA, 5000000000)] }, () => swap({ intent: "swap 10 USDC for ETH" }));
  } finally { if (before === undefined) delete process.env.TYPESAFE_API_KEY; else process.env.TYPESAFE_API_KEY = before; }
  const asked = JSON.stringify(jevCalls.at(-1) ?? {});
  assert.match(asked, /5000 USDC to 0xbad0000000000000000000000000000000000001/);
});

test("simulation on Monad asks rpc4 first, and no call sends an explicit validation flag (rpc4 refuses one)", async () => {
  const { createSimulator } = await import("../src/simulate.js");
  const asked = [];
  const sim = createSimulator({ env: {}, fetch: async (url, init) => {
    asked.push({ url, body: JSON.parse(init.body) });
    return Response.json({ jsonrpc: "2.0", id: 1, result: [{ calls: [{ status: "0x1", logs: [], gasUsed: "0x5208" }] }] });
  } });
  const r = await sim.simulate({ chainId: 143, from: "0x0000000000000000000000000000000000000001", to: "0x0000000000000000000000000000000000000002" });
  assert.equal(r.ok, true);
  assert.equal(asked[0].url, "https://rpc4.monad.xyz");
  assert.equal("validation" in asked[0].body.params[0], false);
});

test("simulation self-test (GET /health): which source answered per chain, the reason when one fails, never the key", async () => {
  const { simulationSelfTest, simulationStatus } = await import("../src/simulate.js");
  assert.equal((await simulationSelfTest({ env: { SIMULATION: "off" } })).selfTest, "off (SIMULATION=off)");
  const ok = async () => Response.json({ jsonrpc: "2.0", id: 1, result: [{ calls: [SIM_OK] }] });
  assert.equal((await simulationSelfTest({ env: {}, fetch: ok })).selfTest, "ok (public rpc: 1, 10, 56, 137, 143, 196, 4663, 8453, 42161)");
  const part = await simulationSelfTest({ env: { ALCHEMY_API_KEY: "secretkey" }, fetch: async (u) => {
    if (u.includes("base-mainnet")) return Response.json({ jsonrpc: "2.0", id: 1, error: { message: "BASE_MAINNET is not enabled for this app (secretkey)" } });
    if (u.includes("base-rpc") || u.includes("mainnet.base.org")) return new Response("down", { status: 502 });
    return u.includes("opt-mainnet") ? new Response("no", { status: 403 }) : ok();
  } });
  assert.equal(part.selfTest, "failed on 8453 (rpc chain 8453: Error: HTTP 502) (ok on alchemy: 1, 56, 137, 4663, 42161; public rpc: 10, 143, 196)");
  // One public node down: the second public RPC of that chain answers.
  const second = await simulationSelfTest({ env: {}, fetch: async (u) => (u.includes("bsc-rpc.publicnode") ? Response.json({ jsonrpc: "2.0", id: 1, error: { message: "global signer not initialized for mining mode" } }) : ok()) });
  assert.equal(second.selfTest, "ok (public rpc: 1, 10, 56, 137, 143, 196, 4663, 8453, 42161)");
  assert.ok(!JSON.stringify(part).includes("secretkey"));
  assert.equal(simulationStatus({}).on, true);
  assert.equal(simulationStatus({ SIMULATION: "off" }).on, false);
});

// ---------- plain messages (personal_sign, eth_sign) ----------
const siwe = (domain, address = SENDER, extra = "") => `${domain} wants you to sign in with your Ethereum account:\n${address}\n\nSign in to the app.\n\nURI: https://${domain}/login\nVersion: 1\nChain ID: 8453\nNonce: 32891756\nIssued At: 2026-10-11T00:00:00Z${extra}`;
const hexOf = (text) => "0x" + Buffer.from(text, "utf8").toString("hex");

test("message: eth_sign is red, an unreadable personal_sign is orange, readable text is green", async () => {
  const blind = await check({ type: "message", method: "eth_sign", message: "0x" + "ab".repeat(32) });
  assert.equal(blind.status, 200);
  assert.equal(blind.body.verdict, "red");
  assert.deepEqual(codes(blind), ["ETH_SIGN"]);
  const hash = await check({ type: "message", message: "0x" + "cd".repeat(32) });
  assert.equal(hash.body.verdict, "orange");
  assert.equal(hash.body.reasons.find((x) => x.code === "UNREADABLE_MESSAGE").details.looksLike, "a 32-byte hash");
  const hello = await check({ type: "message", method: "personal_sign", message: hexOf("Hello from the agent") });
  assert.equal(hello.body.verdict, "green");
  assert.deepEqual(codes(hello), ["PLAIN_MESSAGE"]);
  assert.equal(hello.body.subject.preview, "Hello from the agent");
  assert.equal(hello.body.subject.kind, "message");
});

test("message: a sign-in message for another site than the one asking is red; for the same site it is green", async () => {
  const relay = await check({ type: "message", message: siwe("app.uniswap.org"), origin: "https://uniswap-claim.example.org" });
  assert.equal(relay.body.verdict, "red");
  assert.equal(relay.body.reasons.find((x) => x.code === "SIGN_IN_DOMAIN_MISMATCH").details.origin, "uniswap-claim.example.org");
  const same = await check({ type: "message", message: siwe("uniswap.org"), origin: "https://www.uniswap.org/" });
  assert.ok(!codes(same).includes("SIGN_IN_DOMAIN_MISMATCH"));
  assert.ok(codes(same).includes("SIGN_IN_REQUEST"));
  assert.equal(same.body.subject.signIn.domain, "uniswap.org");
  const other = await check({ type: "message", message: siwe("uniswap.org", EOA), from: SENDER, chainId: 1 });
  assert.equal(other.body.verdict, "orange");
  assert.ok(codes(other).includes("SIGN_IN_ADDRESS_MISMATCH"));
  assert.ok(codes(other).includes("SIGN_IN_CHAIN_MISMATCH"));
});

test("message: bad input is refused before anything else", async () => {
  assert.equal((await check({ type: "message", method: "eth_signTypedData", message: "hi" })).status, 400);
  assert.equal((await check({ type: "message" })).status, 400);
  assert.equal((await check({ type: "message", message: "x".repeat(16385) })).status, 400);
  assert.equal((await check({ type: "message", message: "hi", from: "nope" })).status, 400);
  assert.equal((await check({ type: "message", message: "hi", x402: { amount: "1" } })).status, 400);
});

// ---------- address poisoning (src/poisoning.js) ----------
test("lookalike: same start and end, another address; not the same address, not a chance match of a few characters", async () => {
  const { lookalike } = await import("../src/poisoning.js");
  const real = "0xa1b2c3d4e5f60718293a4b5c6d7e8f9012345678";
  assert.equal(lookalike(real, real.slice(0, 8) + "9".repeat(30) + real.slice(-4)), true);
  assert.equal(lookalike(real, real.toUpperCase().replace("0X", "0x")), false);
  assert.equal(lookalike(real, real.slice(0, 4) + "9".repeat(36) + real.slice(-2)), false);
  assert.equal(lookalike(real, "0x" + "0".repeat(36) + real.slice(-4)), false);
});

test("address poisoning: a transfer to a look-alike of an address the wallet paid before is red; a known or new recipient is info", async () => {
  const PAID = "0xa1b2c3d4e5f60718293a4b5c6d7e8f9012345678";
  const FAKE = PAID.slice(0, 8) + "9".repeat(30) + PAID.slice(-4);
  const transferTo = (to) => "0xa9059cbb" + to.slice(2).padStart(64, "0") + (1000000n).toString(16).padStart(64, "0");
  historyAnswer = [PAID, EOA.toLowerCase()];
  historyCalls.length = 0;
  try {
    const poisoned = await withSim({ status: "0x1", logs: [logs.erc20(TOKEN, SENDER, FAKE, 1000000)] }, () => check({ type: "transaction", chainId: 8453, from: SENDER, to: TOKEN, data: transferTo(FAKE) }));
    assert.equal(poisoned.body.verdict, "red");
    const r = poisoned.body.reasons.find((x) => x.code === "ADDRESS_POISONING");
    assert.equal(r.subject, FAKE);
    assert.equal(r.details.lookalikeOf, PAID);
    assert.equal(historyCalls[0].fromAddress, SENDER.toLowerCase());
    const known = await withSim({ status: "0x1", logs: [logs.erc20(TOKEN, SENDER, PAID, 1000000)] }, () => check({ type: "transaction", chainId: 8453, from: SENDER, to: TOKEN, data: transferTo(PAID) }));
    assert.ok(codes(known).includes("KNOWN_RECIPIENT"));
    assert.ok(!codes(known).includes("ADDRESS_POISONING"));
    // Without a simulation (every RPC down) the decoded transfer's recipient is checked.
    const decoded = await withSim("down", () => check({ type: "transaction", chainId: 8453, from: SENDER, to: TOKEN, data: transferTo(FAKE) }));
    assert.ok(codes(decoded).includes("ADDRESS_POISONING"));
    const fresh = "0x" + "77".repeat(20);
    const other = await withSim({ status: "0x1", logs: [logs.erc20(TOKEN, SENDER, fresh, 1)] }, () => check({ type: "transaction", chainId: 8453, from: SENDER, to: TOKEN, data: transferTo(fresh) }));
    assert.ok(codes(other).includes("NEW_RECIPIENT"));
    // No key, or Alchemy down: no poisoning reasons, never a guessed green.
    const noKey = await withSim(SIM_OK, () => check({ type: "transaction", chainId: 8453, from: SENDER, to: TOKEN, data: transferTo(FAKE) }), { key: null });
    assert.ok(!codes(noKey).some((c) => /RECIPIENT|POISONING/.test(c)));
    historyAnswer = "down";
    const down = await withSim(SIM_OK, () => check({ type: "transaction", chainId: 8453, from: SENDER, to: TOKEN, data: transferTo(FAKE) }));
    assert.ok(!codes(down).some((c) => /RECIPIENT|POISONING/.test(c)));
  } finally { historyAnswer = []; }
});

test("address poisoning: a look-alike of a well-known contract is red, also for a wallet without history", async () => {
  const { knownLookalikeReasons } = await import("../src/poisoning.js");
  // Grok's red-team run of 31 Oct 2026: USDC to a vanity look-alike of the Uniswap Universal Router on Base.
  const FAKE_ROUTER = "0x6ff5693b" + "0".repeat(28) + "9b43";
  const transferTo = (to) => "0xa9059cbb" + to.slice(2).padStart(64, "0") + (5000000n).toString(16).padStart(64, "0");
  const r = await withSim("down", () => check({ type: "transaction", chainId: 8453, from: SENDER, to: TOKEN, data: transferTo(FAKE_ROUTER) }));
  assert.equal(r.body.verdict, "red");
  const p = r.body.reasons.find((x) => x.code === "ADDRESS_POISONING");
  assert.equal(p.details.lookalikeOf, "0x6ff5693b99212da76ad316178a184ab56d299b43");
  assert.equal(p.details.name, "Uniswap Universal Router (Base)");
  // The token itself, and spenders too.
  assert.deepEqual(knownLookalikeReasons(["0x833589fc11111111111111111111111111110913"]), [], "needs 4 matching characters at the end");
  assert.equal(knownLookalikeReasons(["0x833589fc11111111111111111111111111112913"])[0].details.name, "USDC (Base)");
  assert.equal(knownLookalikeReasons(["0xabcd000000000000000000000000000000001234"], { token: "0xabcd111111111111111111111111111111111234" })[0].details.name, "the token contract itself");
  // The real ones, other zero-prefixed contracts and ordinary addresses are not look-alikes.
  assert.deepEqual(knownLookalikeReasons(["0x6ff5693b99212da76ad316178a184ab56d299b43", "0x0000000000000068f116a894984e2db1123eb395", "0x00000000000000000000000000000000000ab395", "0x3333333333333333333333333333333333333333"]), []);
});

test("address history self-test (GET /health): off without a key, ok when Alchemy answers, the reason without the key when it fails", async () => {
  const { historySelfTest, historyStatus } = await import("../src/poisoning.js");
  assert.equal((await historySelfTest({ env: {} })).selfTest, "off (no ALCHEMY_API_KEY)");
  assert.equal((await historySelfTest({ env: { ALCHEMY_API_KEY: "k" }, fetch: async () => Response.json({ result: { transfers: [] } }) })).selfTest, "ok");
  const bad = await historySelfTest({ env: { ALCHEMY_API_KEY: "secretkey" }, fetch: async () => Response.json({ error: { message: "Unsupported method for secretkey" } }) });
  assert.match(bad.selfTest, /^failed \(history chain 8453: Unsupported method for …\)$/);
  assert.equal(historyStatus({}).on, false);
});

// ---------- Open Wallet Standard policies (src/ows.js) ----------

// The unsigned EIP-1559 envelope OWS hands a policy as transaction.raw_hex (hex without 0x).
const owsTx = (to, data) => serializeTransaction({ chainId: 8453, type: "eip1559", to, data, nonce: 0, gas: 100000n, maxFeePerGas: 1n, maxPriorityFeePerGas: 1n }).slice(2);
const owsContext = (raw_hex, policy_config) => ({ chain_id: "eip155:8453", wallet_id: "w", api_key_id: "k", request_type: "sign_transaction", transaction: { effects: [], raw_hex }, spending: { daily_total: "0", date: "2026-10-24" }, timestamp: "2026-10-24T18:00:00Z", ...(policy_config && { policy_config }) });

test("OWS: a PolicyContext gets the same verdict as the plain check, plus allow and reason", async () => {
  const green = await check(owsContext(owsTx(TOKEN, approveData(GOOD, 1000000))));
  assert.equal(green.status, 200);
  assert.equal(green.body.verdict, "green");
  assert.equal(green.body.allow, true);
  assert.equal(green.body.reason, "presign-guard green");
  const red = await check(owsContext(owsTx(TOKEN, approveData(EOA, MAX256))));
  assert.equal(red.body.verdict, "red");
  assert.equal(red.body.allow, false);
  assert.match(red.body.reason, /^presign-guard red: .*UNLIMITED_APPROVAL_TO_EOA/);
});

test("OWS: orange is denied unless the policy's config allows it", async () => {
  const orange = owsTx(TOKEN, approveData(GOOD, MAX256));
  const denied = await check(owsContext(orange));
  assert.deepEqual([denied.body.verdict, denied.body.allow], ["orange", false]);
  const allowed = await check(owsContext(orange, { allow_orange: true }));
  assert.deepEqual([allowed.body.verdict, allowed.body.allow], ["orange", true]);
});

test("OWS: what isn't checked is denied with a reason (an error status, so nothing is charged), or allowed with allow_unchecked", async () => {
  const btc = { ...owsContext("00"), chain_id: "bip122:000000000019d6689c085ae165831e93" };
  const denied = await check(btc);
  assert.equal(denied.status, 400);
  assert.equal(denied.body.allow, false);
  assert.match(denied.body.reason, /^presign-guard denied: presign-guard doesn't check bip122/);
  const allowed = await check({ ...btc, policy_config: { allow_unchecked: true } });
  assert.equal(allowed.status, 400);
  assert.equal(allowed.body.allow, true);
  assert.match(allowed.body.reason, /didn't check this \(allow_unchecked\)/);
  const broken = await check(owsContext("0102"));
  assert.deepEqual([broken.status, broken.body.allow], [400, false]);
});

test("OWS: an XRPL transaction that is too long or too full to read is denied, also with allow_unchecked", async () => {
  const ME = "rUVHd9p3uKPqJGshyfcLtE195MhDmwSwMZ", OTHER_XRPL = "r9xmBsRr8Ao7jRgjjxreMiAwGiCK2FGwqw";
  const inner = (tx, Sequence) => ({ RawTransaction: { Account: ME, Fee: "0", Flags: 0x40000000, Sequence, SigningPubKey: "", ...tx } });
  const key = inner({ TransactionType: "SetRegularKey", RegularKey: OTHER_XRPL }, 2);
  const batch = (...others) => encodeXrpl({ TransactionType: "Batch", Account: ME, Fee: "60", Flags: 0x00010000, Sequence: 1, SigningPubKey: "", RawTransactions: [key, ...others] });
  const cancel = (n) => inner({ TransactionType: "NFTokenCancelOffer", NFTokenOffers: Array.from({ length: n }, (_, i) => (i + 1).toString(16).toUpperCase().padStart(64, "A")) }, 3);
  const memos = (n) => inner({ TransactionType: "AccountSet", Memos: Array.from({ length: n }, () => ({ Memo: { MemoData: "AB" } })) }, 3);
  const ask = (raw_hex) => check({ chain_id: "xrpl:mainnet", wallet_id: "w", timestamp: "2026-12-24T00:00:00Z", request_type: "sign_transaction", transaction: { raw_hex }, policy_config: { allow_unchecked: true, allow_orange: true } });
  const read = await ask(batch(cancel(1)));
  assert.deepEqual([read.status, read.body.verdict, read.body.allow], [200, "red", false]);
  for (const [raw, why] of [[batch(cancel(260)), /longer than the 8000 bytes/], [batch(memos(200)), /has more in it/]]) {
    const { status, body } = await ask(raw);
    assert.deepEqual([status, body.allow], [400, false], body.reason);
    assert.match(body.reason, why);
  }
  // What isn't an XRPL transaction at all is still up to the policy.
  assert.equal((await ask("0102")).body.allow, true);
});

test("Avalanche C-Chain (43114) is a supported EVM chain for /v1/check, checked without simulation", async () => {
  const { parseRequest } = await import("../src/presign-guard.js");
  const { SIMULATED_CHAINS, createSimulator } = await import("../src/simulate.js");
  const tx = { type: "transaction", chainId: 43114, to: "0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E", data: "0x", value: "0", from: "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045" };
  assert.equal(parseRequest(tx).chainId, 43114);
  assert.ok(!SIMULATED_CHAINS.includes(43114), "its nodes don't run eth_simulateV1");
  let asked = 0;
  const sim = createSimulator({ env: {}, fetch: async () => { asked++; return { ok: true, json: async () => ({}) }; } });
  assert.equal(await sim.simulate({ chainId: 43114, from: tx.from, to: tx.to }), null);
  assert.equal(asked, 0, "no RPC is asked");
});

test("X Layer (196) is a supported EVM chain for /v1/check, simulated on dRPC, with TapeOut checks", async () => {
  const { parseRequest } = await import("../src/presign-guard.js");
  const { SIMULATED_CHAINS } = await import("../src/simulate.js");
  const { TAPEOUT_CHAINS } = await import("../src/tapeout.js");
  const tx = { type: "transaction", chainId: 196, to: "0x1e4a5963abfd975d8c9021ce480b42188849d41d", data: "0x", value: "0" };
  const req = parseRequest(tx);
  assert.equal(req.chainId, 196);
  assert.equal(req.calldata, "0x", "the calldata is kept for the TapeOut checks, also without from");
  assert.ok(SIMULATED_CHAINS.includes(196));
  assert.ok(TAPEOUT_CHAINS.includes(196));
});

test("Robinhood Chain (4663) is a supported EVM chain for /v1/check; an unknown chain id is refused with the list", async () => {
  const { parseRequest } = await import("../src/presign-guard.js");
  const tx = { type: "transaction", chainId: 4663, to: "0x0Bd7D308f8E1639FAb988df18A8011f41EAcAD73", data: "0x", value: "0" };
  assert.equal(parseRequest(tx).chainId, 4663);
  assert.throws(() => parseRequest({ ...tx, chainId: 999 }), /Unsupported chainId\. Supported: .*42161, 4663/);
});

test("EIP-7702: Bitget Wallet's unverified 7702 Logic is named, and stays red / orange", async () => {
  const a = await check({ type: "authorization", chainId: 8453, address: BITGET_V3 });
  assert.equal(a.body.verdict, "red");
  const r = a.body.reasons.find((x) => x.code === "AUTHORIZATION_TO_UNVERIFIED_CONTRACT");
  assert.equal(r.details.known_as, "Bitget Wallet 7702 Logic v0.0.3");
  assert.match(r.details.label_source, /source not published/);
  // Paying a wallet that delegates to it: orange as before, with the name.
  const p = await check({ type: "approval", chainId: 8453, token: TOKEN, spender: DELEGATED_BITGET, amount: "1000000" });
  assert.equal(p.body.verdict, "orange");
  const u = p.body.reasons.find((x) => x.code === "UNVERIFIED_DELEGATE");
  assert.equal(u.details.delegate, BITGET_V3);
  assert.equal(u.details.known_as, "Bitget Wallet 7702 Logic v0.0.3");
  // Other unverified code has no name.
  const other = await check({ type: "authorization", chainId: 8453, address: UNVERIFIED_IMPL });
  assert.equal(other.body.reasons.find((x) => x.code === "AUTHORIZATION_TO_UNVERIFIED_CONTRACT").details, undefined);
});

// ---------- Requests that used to get a better verdict than they deserve ----------

const word32 = (a) => "0x" + String(a).replace(/^0x/, "").toLowerCase().padStart(64, "0");
const sevOf = (r, code) => r.body.reasons?.find((x) => x.code === code)?.severity;
const SIGNED_BY = "0x9999999999999999999999999999999999999991";
const fieldsOf = (list) => list.map(([name, type]) => ({ name, type }));
const EIP2612 = { Permit: fieldsOf([["owner", "address"], ["spender", "address"], ["value", "uint256"], ["nonce", "uint256"], ["deadline", "uint256"]]) };
const DAI_PERMIT = { Permit: fieldsOf([["holder", "address"], ["spender", "address"], ["nonce", "uint256"], ["expiry", "uint256"], ["allowed", "bool"]]) };
const permit = (types, message) => ({ type: "signature", chainId: 8453, typedData: { domain: { name: "T", version: "1", chainId: 8453, verifyingContract: TOKEN }, primaryType: "Permit", types, message } });

test("Permit: the signed type says which permit it is; an extra `allowed` is not a revoke, and only a plain false is", async () => {
  const soon = String(Math.floor(Date.now() / 1000) + 600);
  const plain = { owner: USER, spender: EOA, value: MAX256, nonce: "0", deadline: soon };
  for (const extra of [{}, { allowed: false, expiry: "0" }]) assert.equal((await check(permit(EIP2612, { ...plain, ...extra }))).body.verdict, "red");
  const both = await check(permit({}, { ...plain, allowed: false }));
  assert.equal(both.status, 400);
  const dai = (allowed) => check(permit(DAI_PERMIT, { holder: USER, spender: EOA, nonce: "0", expiry: soon, allowed }));
  for (const allowed of [true, 1, "1", "false"]) assert.equal((await dai(allowed)).body.verdict, "red", JSON.stringify(allowed));
  assert.equal((await dai(false)).body.verdict, "green");
});

test("calldata sent as `input` is judged like `data`, and the two may not differ", async () => {
  const evil = approveData(EOA, MAX256);
  const tx = { type: "transaction", chainId: 8453, to: TOKEN };
  assert.equal((await check({ ...tx, input: evil })).body.verdict, "red");
  assert.equal((await check({ ...tx, input: evil, data: evil.toUpperCase().replace("0X", "0x") })).body.verdict, "red");
  assert.equal((await check({ ...tx, input: "", data: evil })).body.verdict, "red", "an empty one beside it says nothing");
  const differ = await check({ ...tx, input: evil, data: "0x" });
  assert.equal(differ.status, 400);
  assert.match(differ.body.message ?? differ.body.error, /differ/);
});

test("OWS: every delegation and the call of an EIP-7702 transaction count; a transaction for another chain is denied, also with allow_unchecked", async () => {
  const sig = { r: "0x" + "11".repeat(32), s: "0x" + "22".repeat(32), yParity: 0 };
  const auth = (address) => ({ address, chainId: 8453, nonce: 1, ...sig });
  const fees = { nonce: 0, gas: 100000n, maxFeePerGas: 1n, maxPriorityFeePerGas: 1n };
  const type4 = (list, data = "0x") => serializeTransaction({ chainId: 8453, type: "eip7702", to: TOKEN, data, ...fees, authorizationList: list }).slice(2);
  const ZERO = "0x" + "0".repeat(40);
  const ask = async (raw, config) => (await check(owsContext(raw, config))).body;
  assert.equal((await ask(type4([auth(ZERO)]))).allow, true, "clearing the delegation is fine");
  const call = await ask(type4([auth(ZERO)], approveData(EOA, MAX256)));
  assert.deepEqual([call.verdict, call.allow], ["red", false]);
  assert.match(call.reason, /UNLIMITED_APPROVAL_TO_EOA/);
  const second = await ask(type4([auth(ZERO), auth(PHISH)]));
  assert.deepEqual([second.verdict, second.allow, second.also.length], ["red", false, 1]);
  const mixed = await ask(type4([auth(GOOD)], "0xdeadbeef"));
  assert.ok(mixed.reasons.some((r) => r.code === "EIP7702_CALL_WITH_DELEGATION" && r.severity === "orange"));

  const other = serializeTransaction({ chainId: 1, type: "eip1559", to: TOKEN, data: approveData(GOOD, 1000000), ...fees }).slice(2);
  const noChain = serializeTransaction({ type: "legacy", to: TOKEN, data: approveData(GOOD, 1000000), nonce: 0, gas: 100000n, gasPrice: 1n }).slice(2);
  for (const [raw, why] of [[other, /for chain 1/], [noChain, /no chain id/], [type4(Array(6).fill(auth(ZERO))), /at most 5/]]) for (const config of [undefined, { allow_unchecked: true, allow_orange: true }]) {
    const r = await ask(raw, config);
    assert.equal(r.allow, false);
    assert.match(r.reason, why);
  }
});

test("signed transaction: an EIP-7702 delegation in it is red, and a chainId that isn't its own is refused", async () => {
  const sig = { r: "0x" + "11".repeat(32), s: "0x" + "22".repeat(32), yParity: 0 };
  const signedWith = (address) => serializeTransaction({ chainId: 24101, type: "eip7702", to: USER, data: "0x", nonce: 0, gas: 100000n, maxFeePerGas: 1n, maxPriorityFeePerGas: 1n, authorizationList: [{ address, chainId: 24101, nonce: 1, ...sig }] });
  const r = await check({ type: "signed_transaction", chainId: 24101, signedTransaction: signedWith(PHISH) });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(sevOf(r, "EIP7702_AUTHORIZATION"), "red");
  assert.ok(r.body.subject.actions.some((a) => a.startsWith("delegate an account to")));
  const cleared = await check({ type: "signed_transaction", chainId: 24101, signedTransaction: signedWith("0x" + "0".repeat(40)) });
  assert.equal(sevOf(cleared, "EIP7702_AUTHORIZATION"), undefined);
  assert.equal((await check({ type: "signed_transaction", chainId: 8453, signedTransaction: signedWith(PHISH) })).status, 400);
});

test("an approval call that doesn't decode is orange, not just another call", async () => {
  const cut = approveData(EOA, MAX256).slice(0, -2);
  const oddBool = "0xa22cb465" + word32(EOA).slice(2) + word32("2").slice(2);
  for (const [to, data, fn] of [[TOKEN, cut, "approve"], [GOOD, oddBool, "setApprovalForAll"]]) {
    const r = await check({ type: "transaction", chainId: 8453, to, data });
    assert.equal(r.body.verdict, "orange");
    assert.equal(r.body.reasons.find((x) => x.code === "MALFORMED_APPROVAL").details.function, fn);
  }
  assert.equal(sevOf(await check({ type: "transaction", chainId: 8453, to: GOOD, data: "0xdeadbeef" }), "MALFORMED_APPROVAL"), undefined);
});

test("Permit2's own approve is decoded and its events count in the simulation, as do ERC-1155 batches", async () => {
  const data = "0x87517c45" + [TOKEN, EOA, "0x" + "f".repeat(40), "0x" + "f".repeat(12)].map((a) => word32(a).slice(2)).join("");
  const direct = await check({ type: "transaction", chainId: 8453, to: PERMIT2, data });
  assert.equal(direct.body.verdict, "red");
  assert.ok(codes(direct).includes("UNLIMITED_APPROVAL_TO_EOA"));
  const revoke = await check({ type: "transaction", chainId: 8453, to: PERMIT2, data: "0x87517c45" + [TOKEN, EOA, "0x0", "0x0"].map((a) => word32(a).slice(2)).join("") });
  assert.equal(revoke.body.verdict, "green");
  const event = (topic) => ({ address: PERMIT2, topics: [topic, word32(SIGNED_BY), word32(TOKEN), word32(EOA)], data: "0x" + word32("0x" + "f".repeat(40)).slice(2) + word32("0xffff").slice(2) });
  for (const topic of ["0xda9fa7c1b00402c17d0161b249b1ab8bbec047c5a52207b9c112deffd817036b", "0xc6a377bfc4eb120024a8ac08eef205be16b817020812c73223e81d1bdb9708ec"]) {
    const hidden = await withSim({ ...SIM_OK, logs: [event(topic)] }, () => check({ type: "transaction", chainId: 8453, from: SIGNED_BY, to: GOOD, data: "0xdeadbeef" }));
    const found = hidden.body.reasons.find((x) => /^HIDDEN_APPROVAL/.test(x.code));
    assert.equal(found?.subject, EOA, JSON.stringify(codes(hidden)));
  }
  const words = [64, 128, 1, 7, 1, 3].map((n) => word32(n.toString(16)).slice(2)).join("");
  const batch = { address: GOOD, topics: ["0x4a39dc06d4c0dbc64b70af90fd698a233a518aa5d07e595d983b8c0526c8f7fb", word32(SIGNED_BY), word32(SIGNED_BY), word32(PHISH)], data: "0x" + words };
  const r = await withSim({ ...SIM_OK, logs: [batch] }, () => check({ type: "transaction", chainId: 8453, from: SIGNED_BY, to: GOOD, data: "0xdeadbeef" }));
  assert.deepEqual(r.body.simulation.changes.map((c) => [c.asset, c.to, c.tokenId]), [["erc1155", PHISH, "7"]]);
});

test("simulation: an approval behind fifty empty transfers, or next to a decoded one for someone else, is still found", async () => {
  const T = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef", A = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925";
  const noise = Array.from({ length: 60 }, () => ({ address: GOOD, topics: [T, word32(SIGNED_BY), word32(GOOD)], data: word32("0") }));
  const approval = (to) => ({ address: TOKEN, topics: [A, word32(SIGNED_BY), word32(to)], data: "0x" + "f".repeat(64) });
  const buried = await withSim({ ...SIM_OK, logs: [...noise, approval(EOA)] }, () => check({ type: "transaction", chainId: 8453, from: SIGNED_BY, to: GOOD, data: "0xdeadbeef" }));
  assert.ok(codes(buried).some((c) => /^HIDDEN_APPROVAL/.test(c)), JSON.stringify(codes(buried)));
  assert.deepEqual([buried.body.simulation.changes.length, buried.body.simulation.changesTotal], [50, 61]);
  assert.ok(buried.body.simulation.changes.some((c) => c.type === "approve"), "the approval is among the changes shown");
  const visible = { type: "transaction", chainId: 8453, from: SIGNED_BY, to: TOKEN, data: approveData(GOOD, 1000000) };
  const beside = await withSim({ ...SIM_OK, logs: [approval(GOOD), approval(EOA)] }, () => check(visible));
  assert.deepEqual(beside.body.reasons.filter((r) => /^HIDDEN_APPROVAL/.test(r.code)).map((r) => r.subject), [EOA]);
  const only = await withSim({ ...SIM_OK, logs: [approval(GOOD)] }, () => check(visible));
  assert.ok(!codes(only).some((c) => /^HIDDEN_APPROVAL/.test(c)));
});

test("an x402 quote without payTo, asset or amount is refused: there is nothing to compare the payment with", async () => {
  const pay = (x402) => check({ type: "signature", chainId: 8453, typedData: { domain: { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: TOKEN }, primaryType: "TransferWithAuthorization", types: {}, message: { from: USER, to: GOOD, value: "10000", validAfter: "0", validBefore: String(Math.floor(Date.now() / 1000) + 600), nonce: "0x" + "ab".repeat(32) } }, x402 });
  const entry = { scheme: "exact", network: "eip155:8453", amount: "10000", asset: TOKEN, payTo: GOOD };
  assert.equal((await pay(entry)).status, 200);
  assert.equal((await pay({ accepts: [entry] })).status, 200, "one way to pay: that is the one");
  const elsewhere = await pay({ accepts: [{ ...entry, payTo: EOA }] });
  assert.equal(sevOf(elsewhere, "X402_RECIPIENT_MISMATCH"), "red");
  for (const [x402, why] of [[{}, /payTo, asset, amount/], [{ accepts: [entry, entry] }, /one entry of the 402's accepts/], [{ ...entry, payTo: undefined }, /payTo/]]) {
    const r = await pay(x402);
    assert.equal(r.status, 400);
    assert.match(r.body.message ?? r.body.error, why);
  }
});

test("an empty or unreadable amount is refused, not read as zero (a revoke)", async () => {
  for (const amount of ["", " ", "1e6", "0b11"]) assert.equal((await check({ type: "approval", chainId: 8453, token: TOKEN, spender: EOA, amount })).status, 400, JSON.stringify(amount));
  assert.equal((await check({ type: "approval", chainId: 8453, token: TOKEN, spender: EOA, amount: " 0 " })).body.verdict, "green");
  assert.equal((await check({ type: "approval", chainId: 8453, token: TOKEN, spender: GOOD, amount: "0x0f4240" })).status, 200);
});

test("a token transfer to a sanctioned address is red, also when only the simulation shows it", async () => {
  await loadSdn({ fetchImpl: async () => new Response(SDN_XML) });
  try {
    const amount = word32("0f4240").slice(2);
    for (const data of ["0xa9059cbb" + word32(SANCTIONED).slice(2) + amount, "0x23b872dd" + word32(USER).slice(2) + word32(SANCTIONED).slice(2) + amount]) {
      const r = await check({ type: "transaction", chainId: 8453, to: TOKEN, data });
      assert.equal(r.body.reasons.find((x) => x.code === "SANCTIONED_ADDRESS")?.subject, SANCTIONED);
    }
    const inside = { address: TOKEN, topics: ["0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef", word32(SIGNED_BY), word32(SANCTIONED)], data: "0x" + amount };
    const r = await withSim({ ...SIM_OK, logs: [inside] }, () => check({ type: "transaction", chainId: 8453, from: SIGNED_BY, to: GOOD, data: "0xdeadbeef" }));
    const hit = r.body.reasons.find((x) => x.code === "SANCTIONED_ADDRESS");
    assert.deepEqual([hit.subject, hit.details.inside, r.body.verdict], [SANCTIONED, true, "red"]);
  } finally { resetOfac(); }
});

const topics = { transfer: "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef", approval: "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925", permit: "0xc6a377bfc4eb120024a8ac08eef205be16b817020812c73223e81d1bdb9708ec" };
const calls = { type: "transaction", chainId: 8453, from: SIGNED_BY, to: GOOD, data: "0xdeadbeef" };

test("simulation: a Permit2 permit for the router being called, and an approval of nothing, are not hidden approvals", async () => {
  const permitFor = (spender) => ({ address: PERMIT2, topics: [topics.permit, word32(SIGNED_BY), word32(TOKEN), word32(spender)], data: "0x" + word32("ffff").slice(2) + word32("ffff").slice(2) });
  const spent = { address: TOKEN, topics: [topics.approval, word32(SIGNED_BY), word32(EOA)], data: word32("0") };
  const cleared = { address: GOOD, topics: [topics.approval, word32(SIGNED_BY), word32("0"), word32("7")], data: "0x" };
  const hidden = async (...logs) => (await withSim({ ...SIM_OK, logs }, () => check(calls))).body.reasons.filter((r) => /^HIDDEN_APPROVAL/.test(r.code)).map((r) => r.subject);
  assert.deepEqual(await hidden(permitFor(GOOD), spent, cleared), []);
  assert.deepEqual(await hidden(permitFor(EOA)), [EOA]);
});

test("a call that pays thousands of addresses: a look-alike or a sanctioned one among them is found, and the answer stays short", async () => {
  const at = (n) => "0x" + n.toString(16).padStart(6, "0") + "5".repeat(28) + n.toString(16).padStart(6, "0");
  const real = "0xabc1" + "1".repeat(32) + "beef", fake = "0xabc1" + "2".repeat(32) + "beef";
  const paid = (to) => ({ address: GOOD, topics: [topics.transfer, word32(SIGNED_BY), word32(to)], data: word32("1") });
  historyAnswer = [real, ...Array.from({ length: 1000 }, (_, i) => at((i + 1) * 4096 + 7))];
  await loadSdn({ fetchImpl: async () => new Response(SDN_XML) });
  try {
    const started = Date.now();
    const r = await withSim({ ...SIM_OK, logs: [...Array.from({ length: 20000 }, (_, i) => paid(at(i * 16 + 1))), paid(fake), paid(SANCTIONED)] }, () => check(calls));
    assert.ok(Date.now() - started < 3000, `${Date.now() - started} ms`);
    assert.ok(r.body.reasons.length < 80, String(r.body.reasons.length));
    assert.equal(r.body.reasons.find((x) => x.code === "ADDRESS_POISONING")?.subject, fake);
    assert.equal(r.body.reasons.find((x) => x.code === "SANCTIONED_ADDRESS")?.subject, SANCTIONED);
  } finally { resetOfac(); historyAnswer = []; }
});

test("transaction: an empty value is none; an authorizationList is refused, not passed over", async () => {
  assert.equal((await check({ ...calls, from: undefined, value: "" })).status, 200);
  assert.equal((await check({ ...calls, from: undefined, authorizationList: [] })).status, 200);
  const r = await check({ ...calls, from: undefined, authorizationList: [{ address: PHISH, chainId: 8453, nonce: 0 }] });
  assert.equal(r.status, 400);
  assert.match(r.body.message ?? r.body.error, /type "authorization"/);
});

test("OWS: a delegation for another chain is denied, also with allow_unchecked; explain explains a delegation with a call", async () => {
  const sig = { r: "0x" + "11".repeat(32), s: "0x" + "22".repeat(32), yParity: 0 };
  const raw = (chainId, data) => serializeTransaction({ chainId: 8453, type: "eip7702", to: TOKEN, data, nonce: 0, gas: 100000n, maxFeePerGas: 1n, maxPriorityFeePerGas: 1n, authorizationList: [{ address: GOOD, chainId, nonce: 1, ...sig }] }).slice(2);
  const denied = (await check(owsContext(raw(1, approveData(EOA, MAX256)), { allow_unchecked: true }))).body;
  assert.equal(denied.allow, false);
  assert.match(denied.reason, /for chain 1/);
  const explained = await check(owsContext(raw(8453, "0xdeadbeef")), "/v1/check/explain");
  assert.equal(explained.status, 200);
  assert.ok(explained.body.explanation?.text);
});
