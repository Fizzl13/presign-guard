// Jev second opinion (src/jev.js): Jev decides when sure, Claude decides in between, failures are silent.
import { test } from "node:test";
import assert from "node:assert/strict";
import { buildQuestions, secondOpinion, jevEnabled, jevSelfTest, jevStatus, lookalikeOf, protocolNameOf } from "../src/jev.js";

const USDC_BASE = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const FAKE = "0x7777000000000000000000000000000000000002";
const env = { TYPESAFE_API_KEY: "ts-test", ANTHROPIC_API_KEY: "an-test" };

// A fetch stub: TypeSafe answers with the given probabilities, Claude with the given booleans.
function stub({ jev = {}, claude = {}, jevStatus = 200 } = {}) {
  const calls = [];
  const fetch = async (url, init) => {
    const body = JSON.parse(init.body);
    calls.push({ url, body, headers: init.headers });
    if (url.startsWith("https://api.typesafe.ai/")) {
      if (jevStatus !== 200) return new Response("{}", { status: jevStatus });
      const answers = Object.fromEntries(Object.keys(body.questions).map((id) => [id, { type: "noul", noul: jev[id] ?? 0.02 }]));
      return Response.json({ model: "jev-test", answers, usage: { input_tokens: 1, output_tokens: 1 } });
    }
    return Response.json({ content: [{ type: "text", text: JSON.stringify(claude) }] });
  };
  return { fetch, calls };
}

test("off without a key, or with JEV_CHECK=off", async () => {
  assert.equal(jevEnabled({}), false);
  assert.equal(jevEnabled({ TYPESAFE_API_KEY: "x", JEV_CHECK: "off" }), false);
  const s = stub();
  assert.deepEqual(await secondOpinion({ chainId: 8453, origin: "x.test" }, { env: {}, fetch: s.fetch }), { reasons: [], sources: [] });
  assert.equal(s.calls.length, 0);
});

test("the real USDC is never asked about; a copy is", () => {
  const q = buildQuestions({ chainId: 8453, tokens: [{ address: USDC_BASE, symbol: "USDC", name: "USD Coin" }, { address: FAKE, symbol: "USDC", name: "USD Coin" }] });
  assert.deepEqual(Object.keys(q.questions), ["token_1_impersonates"]);
  assert.equal(q.state.token_1.address, FAKE);
  assert.equal(q.state.well_known_tokens_official_contracts.USDC, USDC_BASE);
  assert.equal(buildQuestions({ chainId: 8453, tokens: [{ address: USDC_BASE, symbol: "USDC" }] }), null);
});

test("Jev sure: orange by jev; in between: Claude decides; low: nothing", async () => {
  const s = stub({ jev: { site_imitates_brand: 0.97, site_lure: 0.6, token_0_impersonates: 0.3 }, claude: { site_lure: true } });
  const r = await secondOpinion({ chainId: 8453, origin: "uniswaap-claim.xyz", tokens: [{ address: FAKE, symbol: "USDC" }] }, { env, fetch: s.fetch });
  assert.deepEqual(r.reasons.map((x) => [x.code, x.severity, x.details.decidedBy]), [["AI_LOOKALIKE_SITE", "orange", "jev"], ["AI_LURE_SITE", "orange", "jev+claude"]]);
  assert.deepEqual(r.sources, ["typesafe-jev", "claude"]);
  assert.equal(s.calls[0].headers.authorization, "Bearer ts-test");
  assert.equal(s.calls[0].body.model, "jev-latest");
  assert.deepEqual(Object.keys(JSON.parse(s.calls[1].body.messages[0].content).questions), ["site_lure"]); // only the in-between one
});

test("Claude says no: the in-between case adds nothing; Claude is off or down: the answer says that nobody judged it", async () => {
  const s = stub({ jev: { site_imitates_brand: 0.7 }, claude: { site_imitates_brand: false } });
  assert.deepEqual((await secondOpinion({ chainId: 8453, origin: "a.test" }, { env, fetch: s.fetch })).reasons, []);
  const noClaude = stub({ jev: { site_imitates_brand: 0.7 } });
  assert.deepEqual((await secondOpinion({ chainId: 8453, origin: "a.test" }, { env: { TYPESAFE_API_KEY: "k" }, fetch: noClaude.fetch })).reasons, [{ code: "SECOND_OPINION_UNAVAILABLE", severity: "info", subject: null, details: { not_judged: ["AI_LOOKALIKE_SITE"] } }]);
  assert.equal(noClaude.calls.length, 1);
});

test("TypeSafe failing (429, 529, network): the rules stand, and an info reason names what nobody judged", async () => {
  const missed = { reasons: [{ code: "SECOND_OPINION_UNAVAILABLE", severity: "info", subject: null, details: { not_judged: ["AI_LOOKALIKE_SITE", "AI_LURE_SITE"] } }], sources: [] };
  for (const status of [401, 429, 529]) {
    assert.deepEqual(await secondOpinion({ chainId: 8453, origin: "a.test" }, { env, fetch: stub({ jevStatus: status }).fetch }), missed);
  }
  const broken = async () => { throw new TypeError("fetch failed"); };
  assert.deepEqual(await secondOpinion({ chainId: 8453, origin: "a.test" }, { env, fetch: broken }), missed);
  // One answer of the two: that one counts, the other is named.
  const half = await secondOpinion({ chainId: 8453, origin: "a.test" }, { env, fetch: async () => Response.json({ answers: { site_lure: { noul: 0.95 } } }) });
  assert.deepEqual(half.reasons.map((r) => [r.code, r.details.not_judged]), [["AI_LURE_SITE", undefined], ["SECOND_OPINION_UNAVAILABLE", ["AI_LOOKALIKE_SITE"]]]);
  assert.deepEqual(half.sources, ["typesafe-jev"]);
  // An answer without any judgement: nobody is named for it.
  assert.deepEqual(await secondOpinion({ chainId: 8453, origin: "a.test" }, { env, fetch: async () => Response.json({ answers: {} }) }), missed);
  // What a rule already decided isn't missing.
  const ruled = await secondOpinion({ chainId: 8453, origin: "pump-fun.io" }, { env, fetch: broken });
  assert.deepEqual(ruled.reasons.map((r) => [r.code, r.details.not_judged]), [["AI_LOOKALIKE_SITE", undefined], ["SECOND_OPINION_UNAVAILABLE", ["AI_LURE_SITE"]]]);
});

test("self-test for /health: off without a key, ok with an answer, failed on an error", async () => {
  assert.match((await jevSelfTest({ env: {} })).selfTest, /^off/);
  assert.match((await jevSelfTest({ env, fetch: stub({ jev: { site_imitates_brand: 0.97, site_lure: 0.91 } }).fetch })).selfTest, /^ok: brand imitation 97%, lure 91%/);
  assert.equal(jevStatus(env).on, true);
  assert.match((await jevSelfTest({ env, fetch: stub({ jevStatus: 401 }).fetch })).selfTest, /^failed/);
});

test("Solana: the USDC mint is matched exactly (base58 is case-sensitive)", () => {
  assert.equal(buildQuestions({ chainId: "solana", tokens: [{ address: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", symbol: "USDC" }] }), null);
  const q = buildQuestions({ chainId: "solana", tokens: [{ address: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1V", symbol: "USDC" }] });
  assert.equal(q.state.token_0.address, "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1V");
});

test("signature domain: a contract named after Permit2 is asked about; the real Permit2 and tokens are not", async () => {
  const q = buildQuestions({ chainId: 8453, domain: { name: "Permit2", verifyingContract: FAKE } });
  assert.deepEqual(Object.keys(q.questions), ["domain_impersonates"]);
  assert.deepEqual(q.state.signature_domain, { name: "Permit2", verifying_contract: FAKE });
  assert.equal(buildQuestions({ chainId: 8453, domain: { name: "Permit2", verifyingContract: "0x000000000022D473030F116dDEE9F6B43aC78BA3" } }), null);
  assert.equal(buildQuestions({ chainId: 8453, domain: { name: "USD Coin", verifyingContract: USDC_BASE } }), null);
  // A permit for a token whose name is already asked about is not asked twice.
  const both = buildQuestions({ chainId: 8453, tokens: [{ address: FAKE, symbol: "USDC", name: "USD Coin" }], domain: { name: "USD Coin", verifyingContract: FAKE } });
  assert.deepEqual(Object.keys(both.questions), ["token_0_impersonates"]);
  const s = stub({ jev: { domain_impersonates: 0.94 } });
  // An exact famous name is decided by the code rule; a looser one ("Uniswap Labs Router") goes to Jev.
  const r = await secondOpinion({ chainId: 8453, domain: { name: "Uniswap Labs Router", verifyingContract: FAKE } }, { env, fetch: s.fetch });
  assert.deepEqual(r.reasons.map((x) => [x.code, x.severity, x.subject, x.details.decidedBy]), [["AI_SIGNATURE_IMPERSONATION", "orange", FAKE, "jev"]]);
  const exact = await secondOpinion({ chainId: 8453, domain: { name: "Uniswap V3", verifyingContract: FAKE } }, { env, fetch: s.fetch });
  assert.deepEqual(exact.reasons.map((x) => [x.code, x.subject, x.details.decidedBy]), [["AI_SIGNATURE_IMPERSONATION", FAKE, "rule"]]);
});

test("code rules: a dapp domain with a hyphen or another TLD, a signature named like a famous protocol", async () => {
  for (const h of ["pump-fun.io", "revoke-cash.app", "jup-ag.net", "app-uniswap-org.xyz"]) assert.ok(lookalikeOf(h), h);
  for (const h of ["pump.fun", "app.uniswap.org", "revoke.cash", "stake.lido.fi", "database-org.com", "fizzl.eu", "mycurve-finance.com"]) assert.equal(lookalikeOf(h), null, h);
  for (const n of ["Permit2", "Seaport 1.6", "OpenSea", "Uniswap V3", "1inch Aggregation Router", "USD Coin", "MetaMask", "Coinbase"]) assert.ok(protocolNameOf(n), n);
  for (const n of ["Aerodrome", "Morpho", "Zora", "Permit2 Clone", "My Token"]) assert.equal(protocolNameOf(n), null, n);
  // Without a key the rules still answer; what they decide is not asked again.
  const off = stub();
  const r = await secondOpinion({ chainId: 8453, origin: "pump-fun.io", domain: { name: "Permit2", verifyingContract: FAKE } }, { env: {}, fetch: off.fetch });
  assert.deepEqual(r.reasons.map((x) => [x.code, x.details.decidedBy]), [["AI_LOOKALIKE_SITE", "rule"], ["AI_SIGNATURE_IMPERSONATION", "rule"]]);
  assert.equal(off.calls.length, 0);
  const on = stub({ jev: { site_lure: 0.95 } });
  const both = await secondOpinion({ chainId: 8453, origin: "pump-fun.io" }, { env, fetch: on.fetch });
  assert.deepEqual(Object.keys(on.calls[0].body.questions), ["site_lure"]);
  assert.deepEqual(both.reasons.map((x) => [x.code, x.details.decidedBy]), [["AI_LOOKALIKE_SITE", "rule"], ["AI_LURE_SITE", "jev"]]);
  assert.deepEqual(both.sources, ["rules", "typesafe-jev"]);
});

test("intentCheck: sure mismatch is orange, in between Claude decides, a clear match is info; no answer, no key or no word from Claude is said", async () => {
  const { intentCheck } = await import("../src/jev.js");
  const effects = { action: "approve a token allowance", target: USDC_BASE, grants: [{ to: FAKE, "may spend": "UNLIMITED USDC" }] };
  assert.deepEqual(await intentCheck({ intent: "", effects }, { env, fetch: stub().fetch }), { reasons: [], sources: [] });
  assert.deepEqual(await intentCheck({ intent: "pay", effects }, { env: {}, fetch: stub().fetch }), { reasons: [{ code: "INTENT_UNAVAILABLE", severity: "info", subject: USDC_BASE, details: { intent: "pay" } }], sources: [] });
  const sure = await intentCheck({ intent: "pay $0.01 for a price API", effects }, { env, fetch: stub({ jev: { intent_mismatch: 0.91 } }).fetch });
  assert.deepEqual(sure.reasons.map((r) => [r.code, r.severity, r.details.decidedBy]), [["INTENT_MISMATCH", "orange", "jev"]]);
  const s = stub({ jev: { intent_mismatch: 0.7 }, claude: { intent_mismatch: true } });
  const between = await intentCheck({ intent: "pay $0.01", effects }, { env, fetch: s.fetch });
  assert.deepEqual(between.reasons.map((r) => [r.code, r.details.decidedBy]), [["INTENT_MISMATCH", "jev+claude"]]);
  assert.ok(between.sources.includes("claude"));
  const ok = await intentCheck({ intent: "approve unlimited USDC for this spender", effects }, { env, fetch: stub({ jev: { intent_mismatch: 0.1 } }).fetch });
  assert.deepEqual(ok.reasons.map((r) => [r.code, r.severity]), [["INTENT_MATCHES", "info"]]);
  const failing = await intentCheck({ intent: "pay", effects }, { env, fetch: stub({ jevStatus: 529 }).fetch });
  assert.deepEqual(failing.reasons.map((r) => r.code), ["INTENT_UNAVAILABLE"]);
  const unsure = await intentCheck({ intent: "pay", effects }, { env: { TYPESAFE_API_KEY: "k" }, fetch: stub({ jev: { intent_mismatch: 0.7 } }).fetch });
  assert.deepEqual(unsure.reasons.map((r) => [r.code, r.details.probability]), [["INTENT_UNAVAILABLE", 0.7]]);
});

test("Claude: Haiku 5.5 with thinking off and effort low; another CLAUDE_MODEL gets the plain request; a thinking block is skipped", async () => {
  const { askClaude, CLAUDE_MODEL } = await import("../src/jev.js");
  const q = buildQuestions({ chainId: 8453, origin: "https://uniswap-claim.xyz" });
  const ids = Object.keys(q.questions);
  const bodies = [];
  const fetch = async (url, init) => {
    bodies.push(JSON.parse(init.body));
    return Response.json({ content: [{ type: "thinking", thinking: "", signature: "s" }, { type: "text", text: JSON.stringify(Object.fromEntries(ids.map((id) => [id, true]))) }] });
  };
  assert.deepEqual(await askClaude(q, ids, { env, fetch }), Object.fromEntries(ids.map((id) => [id, true])));
  assert.equal(CLAUDE_MODEL, "claude-haiku-5-5");
  assert.equal(bodies[0].model, "claude-haiku-5-5");
  assert.deepEqual(bodies[0].thinking, { type: "disabled" });
  assert.deepEqual(bodies[0].output_config, { effort: "low" });
  await askClaude(q, ids, { env: { ...env, CLAUDE_MODEL: "claude-haiku-4-5-20251001" }, fetch });
  assert.equal(bodies[1].model, "claude-haiku-4-5-20251001");
  assert.equal(bodies[1].thinking, undefined, "Haiku 4.5 keeps the request it had");
  assert.equal(bodies[1].output_config, undefined, "effort would be a 400 on Haiku 4.5");
});
