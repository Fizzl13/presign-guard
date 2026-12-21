// Solana v1/v2 transactions (SIMD-0385, SIMD-0759) as Edgenet runs them, offline. The fixture is a real Edgenet
// transaction (77791d24…63e5, slot 402500, 18 Dec 2026): one ML-DSA-44 typed signer as fee payer, bump 254.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as k from "@solana/kit";
import { decodeV1V2, typedSigners, typedSignerAddress, EDGENET } from "../src/solana-v2.js";
import { parseSolanaRequest, solanaFormatReasons, simulateSolana, instructionReasons } from "../src/solana-tx.js";
import { solanaX402Reasons, parseSolanaRequirements } from "../src/solana-x402.js";
import { analyze, parseRequest } from "../src/presign-guard.js";

const FIXTURE = new Uint8Array(readFileSync(new URL("./fixtures/edgenet-v2-ml-dsa-44.bin", import.meta.url)));
const PAYER = "9LfDG5u6UCQj66tUhYYbM5tUbaHVMXaRAyKhsXXsCk1x";
const b64 = (bytes) => Buffer.from(bytes).toString("base64");
// The typed signature is the last 3,734 bytes: scheme, bump, public key (1,312), signature (2,420).
const SIG_AT = FIXTURE.length - 3734;
const with_ = (offset, fn) => { const b = new Uint8Array(FIXTURE); fn(b, offset); return b; };
const codes = (reasons) => reasons.map((r) => r.code);

test("v2: the Edgenet transaction decodes, its ML-DSA-44 signer's address derives from its key and the signature verifies", () => {
  const tx = decodeV1V2(FIXTURE);
  assert.equal(tx.version, 2);
  assert.equal(tx.keys[0], PAYER);
  assert.deepEqual(tx.header, { numSignerAccounts: 1, numReadonlySignerAccounts: 0, numReadonlyNonSignerAccounts: 4 });
  assert.equal(tx.messageBytes.length, SIG_AT);
  assert.equal(tx.signatures[0].scheme, "ml-dsa-44");
  assert.equal(tx.signatures[0].bump, 254);
  const [s] = typedSigners(tx);
  assert.equal(s.derivedAddress, PAYER);
  assert.equal(s.offCurve, true);
  assert.equal(s.addressMatches, true);
  assert.equal(s.valid, true);
  assert.equal(s.feePayer, true);
});

test("v2: a changed signature byte fails verification; a changed public key derives another address", () => {
  const badSig = typedSigners(decodeV1V2(with_(SIG_AT + 2 + 1312 + 100, (b, o) => { b[o] ^= 1; })))[0];
  assert.equal(badSig.addressMatches, true);
  assert.equal(badSig.valid, false);
  const badKey = typedSigners(decodeV1V2(with_(SIG_AT + 2 + 10, (b, o) => { b[o] ^= 1; })))[0];
  assert.equal(badKey.addressMatches, false);
  assert.equal(badKey.valid, null);
  const badBump = typedSigners(decodeV1V2(with_(SIG_AT + 1, (b, o) => { b[o] = 253; })))[0];
  assert.equal(badBump.addressMatches, false);
});

test("v2: an all-zero signature is 'not signed yet', not invalid", () => {
  const unsigned = with_(SIG_AT + 2 + 1312, (b, o) => b.fill(0, o));
  const req = parseSolanaRequest({ transaction: b64(unsigned) });
  const pq = solanaFormatReasons(req).find((r) => r.code === "SOLANA_PQ_SIGNER");
  assert.equal(pq.severity, "info");
  assert.equal(pq.details.signature, "not signed yet");
});

test("reasons: a valid PQ signer is info; a broken one is orange; every v1/v2 transaction says it runs only on test clusters", () => {
  const ok = parseSolanaRequest({ transaction: b64(FIXTURE) });
  assert.equal(ok.cluster, "edgenet");
  assert.equal(ok.network, EDGENET);
  assert.deepEqual(codes(solanaFormatReasons(ok)), ["SOLANA_TEST_CLUSTER_TX", "SOLANA_PQ_SIGNER"]);
  assert.equal(solanaFormatReasons(ok)[1].details.signature, "verified");
  const bad = parseSolanaRequest({ transaction: b64(with_(SIG_AT + 2 + 1312 + 5, (b, o) => { b[o] ^= 0xff; })) });
  const r = solanaFormatReasons(bad).find((x) => x.code === "SOLANA_TYPED_SIGNER_INVALID");
  assert.equal(r.severity, "orange");
  assert.match(r.details.note, /does not verify/);
  const otherKey = parseSolanaRequest({ transaction: b64(with_(SIG_AT + 2, (b, o) => { b[o] ^= 0xff; })) });
  assert.match(solanaFormatReasons(otherKey).find((x) => x.code === "SOLANA_TYPED_SIGNER_INVALID").details.note, /another address/);
  // A legacy/v0 transaction (and a v1 one without a priority fee) has no format reasons.
  assert.deepEqual(solanaFormatReasons({ cluster: "mainnet" }), []);
});

test("malformed v2: an unknown scheme, bytes after the signatures, or a cut-off transaction are refused (400)", () => {
  assert.throws(() => parseSolanaRequest({ transaction: b64(with_(SIG_AT, (b, o) => { b[o] = 7; })) }), /unknown scheme 0x07/);
  assert.throws(() => parseSolanaRequest({ transaction: b64(new Uint8Array([...FIXTURE, 0])) }), /bytes after the signatures/);
  assert.throws(() => parseSolanaRequest({ transaction: b64(FIXTURE.subarray(0, FIXTURE.length - 10)) }), /ends inside/);
  // Over Edgenet's 8,192 bytes, or a legacy transaction over 1,232 bytes: too long.
  assert.throws(() => parseSolanaRequest({ transaction: b64(new Uint8Array(8300).fill(130)) }), /base64 wire transaction/);
  // Exactly one byte over: 8,193 bytes for v2, 4,097 for v1.
  assert.throws(() => parseSolanaRequest({ transaction: b64(new Uint8Array(8193).fill(130)) }), /at most 8,192 bytes/);
  assert.throws(() => parseSolanaRequest({ transaction: b64(new Uint8Array(4097).fill(129)) }), /at most 4,096 bytes/);
  assert.throws(() => parseSolanaRequest({ transaction: b64(new Uint8Array(2000).fill(1)) }), /legacy or v0/);
});

// A hand-built v1 transaction (VersionByte 129, Ed25519 signatures): an unlimited token Approve by the wallet.
function v1Approve({ mask = 0, values = [] } = {}) {
  const W = "5tzFkiKscXHK5ZXCGbXZxdw7gTjjD1mBwuoFbhUvuAi9", TA = "2ocS3orPq3jyszjsJ4NozKWyhdotr3csDjAizmkj65aH", OTHER = "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM", TOKEN = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
  const enc = (a) => [...k.getAddressEncoder().encode(k.address(a))];
  const data = [4, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
  const u32 = (v) => [v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255];
  const bytes = [129, 1, 0, 2, ...u32(mask), ...new Array(32).fill(7), 1, 4, ...enc(W), ...enc(TA), ...enc(OTHER), ...enc(TOKEN),
    ...values.flatMap(u32), 3, 3, data.length, 0, 1, 2, 0, ...data, ...new Array(64).fill(0)];
  return { bytes: new Uint8Array(bytes), W, OTHER };
}

test("v1 is mainnet's (SIMD-0385, Activated): decoded like any mainnet transaction, so an unlimited Approve is still orange", () => {
  const { bytes, W, OTHER } = v1Approve();
  const req = parseSolanaRequest({ transaction: b64(bytes) });
  assert.equal(req.version, 1);
  assert.equal(req.wallet, W);
  assert.equal(req.cluster, "mainnet");
  assert.equal(req.network, "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp");
  assert.equal(req.typedSigners, undefined);
  assert.deepEqual(solanaFormatReasons(req), []);
  const r = instructionReasons(req).find((x) => x.code === "SOLANA_UNLIMITED_DELEGATE");
  assert.equal(r.subject, OTHER);
});

test("simulation: a v1 transaction is simulated on mainnet; a v2 one on Edgenet", async () => {
  const v1 = parseSolanaRequest({ transaction: b64(v1Approve().bytes) });
  const v1Urls = [];
  await simulateSolana(v1, { fetchImpl: async (url) => { v1Urls.push(url); return Response.json({ jsonrpc: "2.0", id: 1, error: { message: "stub" } }); } });
  assert.ok(v1Urls.length > 0);
  assert.ok(v1Urls.every((u) => u === "https://api.mainnet-beta.solana.com"));
  const req = parseSolanaRequest({ transaction: b64(FIXTURE) });
  const urls = [];
  await simulateSolana(req, { fetchImpl: async (url) => { urls.push(url); return Response.json({ jsonrpc: "2.0", id: 1, error: { message: "stub" } }); } });
  assert.ok(urls.length > 0);
  assert.ok(urls.every((u) => u === "https://edgenet.solana.com"));
});

test("x402: a v1 transaction answers mainnet requirements, not Edgenet ones", async () => {
  const v1 = parseSolanaRequest({ transaction: b64(v1Approve().bytes) });
  const asked = (network) => parseSolanaRequirements({ scheme: "exact", network, amount: "1", asset: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", payTo: "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM" });
  assert.ok(!codes(await solanaX402Reasons(v1, asked("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"))).includes("X402_NETWORK_MISMATCH"));
  assert.ok(codes(await solanaX402Reasons(v1, asked(EDGENET))).includes("X402_NETWORK_MISMATCH"));
});

test("x402: a v2 transaction answers Edgenet requirements; mainnet requirements are a network mismatch", async () => {
  const req = parseSolanaRequest({ transaction: b64(FIXTURE) });
  const asked = (network) => parseSolanaRequirements({ scheme: "exact", network, amount: "50000", asset: "A1Z11FmQQyH3u8DTLzMBpj6q89j1TQ1d8rLuXZbz4zyF", payTo: "DQHqqUNZqrLoBD1PjiYFDac9wFhCjcDdHssSg9gWscnJ" });
  assert.ok(!codes(await solanaX402Reasons(req, asked(EDGENET))).includes("X402_NETWORK_MISMATCH"));
  const r = (await solanaX402Reasons(req, asked("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"))).find((x) => x.code === "X402_NETWORK_MISMATCH");
  assert.equal(r.severity, "red");
  assert.match(r.reason ?? r.details.reason, /Edgenet/);
});

test("the check end to end: a v2 transaction is solana:edgenet with the PQ signer and test-cluster notes (no mainnet funds can move)", async () => {
  const realFetch = globalThis.fetch;
  globalThis.fetch = async () => Response.json({ jsonrpc: "2.0", id: 1, error: { message: "offline" } });
  let answer;
  try { answer = await analyze(parseRequest({ type: "solana", transaction: b64(FIXTURE) })); } finally { globalThis.fetch = realFetch; }
  assert.equal(answer.subject.network, "solana:edgenet");
  assert.equal(answer.verdict, "green");
  assert.ok(codes(answer.reasons).includes("SOLANA_PQ_SIGNER"));
  assert.ok(codes(answer.reasons).includes("SOLANA_TEST_CLUSTER_TX"));
  assert.ok(codes(answer.reasons).includes("SIMULATION_UNAVAILABLE"));
});

test("the check end to end: a v1 transaction is solana:mainnet, simulated on mainnet, with no test-cluster note", async () => {
  const realFetch = globalThis.fetch;
  const urls = [];
  globalThis.fetch = async (url) => { urls.push(String(url)); return Response.json({ jsonrpc: "2.0", id: 1, error: { message: "offline" } }); };
  let answer;
  try { answer = await analyze(parseRequest({ type: "solana", transaction: b64(v1Approve().bytes) })); } finally { globalThis.fetch = realFetch; }
  assert.equal(answer.subject.network, "solana:mainnet");
  assert.ok(!codes(answer.reasons).includes("SOLANA_TEST_CLUSTER_TX"));
  assert.ok(codes(answer.reasons).includes("SOLANA_UNLIMITED_DELEGATE"));
  assert.ok(urls.includes("https://api.mainnet-beta.solana.com"));
  assert.ok(urls.filter((u) => u.includes("solana")).every((u) => !u.includes("edgenet")));
});

test("typed signer address: the System Program derived address of (typed-signer, scheme, sha256(key), bump)", () => {
  const tx = decodeV1V2(FIXTURE);
  const s = tx.signatures[0];
  assert.equal(typedSignerAddress(1, s.publicKey, 254).address, PAYER);
  assert.notEqual(typedSignerAddress(2, s.publicKey, 254).address, PAYER); // the scheme is part of the address
});

test("v1 config: the priority fee is shown (orange above 0.01 SOL); one fee bit alone, unknown bits or a bad heap size are refused", () => {
  const fee = (lamports) => solanaFormatReasons(parseSolanaRequest({ transaction: b64(v1Approve({ mask: 3, values: [lamports % 2 ** 32, Math.floor(lamports / 2 ** 32)] }).bytes) }));
  const small = fee(5000).find((r) => r.code === "SOLANA_PRIORITY_FEE");
  assert.equal(small.severity, "info");
  assert.equal(small.details.lamports, "5000");
  const big = fee(5_000_000_000).find((r) => r.code === "SOLANA_PRIORITY_FEE"); // 5 SOL, above 2^32 lamports
  assert.equal(big.severity, "orange");
  assert.equal(big.details.lamports, "5000000000");
  // Halves of 2^31 or more stay unsigned: 3 SOL (low half 3e9), and a high half of 2^31.
  const three = fee(3_000_000_000).find((r) => r.code === "SOLANA_PRIORITY_FEE");
  assert.equal(three.details.lamports, "3000000000");
  assert.equal(three.severity, "orange");
  const huge = solanaFormatReasons(parseSolanaRequest({ transaction: b64(v1Approve({ mask: 3, values: [5000, 2 ** 31] }).bytes) })).find((r) => r.code === "SOLANA_PRIORITY_FEE");
  assert.equal(huge.details.lamports, String((2n ** 31n << 32n) + 5000n));
  // The orange edge: exactly 0.01 SOL is info, one lamport more is orange.
  assert.equal(fee(10_000_000).find((r) => r.code === "SOLANA_PRIORITY_FEE").severity, "info");
  assert.equal(fee(10_000_001).find((r) => r.code === "SOLANA_PRIORITY_FEE").severity, "orange");
  assert.throws(() => parseSolanaRequest({ transaction: b64(v1Approve({ mask: 1, values: [1] }).bytes) }), /both config bits/);
  assert.throws(() => parseSolanaRequest({ transaction: b64(v1Approve({ mask: 32, values: [1] }).bytes) }), /unknown config mask bits/);
  assert.throws(() => parseSolanaRequest({ transaction: b64(v1Approve({ mask: 16, values: [1000] }).bytes) }), /heap size/);
  assert.equal(parseSolanaRequest({ transaction: b64(v1Approve({ mask: 16 | 4, values: [200000, 64 * 1024] }).bytes) }).version, 1);
});

test("legacy/v0: over 1,232 bytes is refused even within the old 2,400-character limit", () => {
  assert.throws(() => parseSolanaRequest({ transaction: b64(new Uint8Array(1500).fill(1)) }), /1,232 bytes/);
});

// A v1 transaction whose builder still adds Compute Budget instructions (as legacy/v0 builders do).
function v1WithBudget({ mask = 0, values = [], budget = [] } = {}) {
  const W = "5tzFkiKscXHK5ZXCGbXZxdw7gTjjD1mBwuoFbhUvuAi9", CB = "ComputeBudget111111111111111111111111111111";
  const enc = (a) => [...k.getAddressEncoder().encode(k.address(a))];
  const u32 = (v) => [v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255];
  const heads = budget.flatMap((d) => [1, 0, d.length & 255, d.length >> 8]);
  const bytes = [129, 1, 0, 1, ...u32(mask), ...new Array(32).fill(7), budget.length, 2, ...enc(W), ...enc(CB),
    ...values.flatMap(u32), ...heads, ...budget.flat(), ...new Array(64).fill(0)];
  return new Uint8Array(bytes);
}
const setLimit = (units) => [2, units & 255, (units >>> 8) & 255, (units >>> 16) & 255, (units >>> 24) & 255];
const setPrice = (micro) => [3, ...Array.from({ length: 8 }, (_, i) => Number((BigInt(micro) >> BigInt(8 * i)) & 255n))];

test("v1: Compute Budget instructions are ignored (SIMD-0385): info, and a price without a header fee pays nothing", () => {
  const req = parseSolanaRequest({ transaction: b64(v1WithBudget({ budget: [setLimit(200_000), setPrice(50_000)] })) });
  assert.equal(req.version, 1);
  const r = solanaFormatReasons(req).find((x) => x.code === "SOLANA_COMPUTE_BUDGET_IGNORED");
  assert.equal(r.severity, "info");
  assert.equal(r.subject, req.feePayer);
  assert.deepEqual(r.details.instructions, [
    { index: 0, instruction: "SetComputeUnitLimit", value: 200_000 },
    { index: 1, instruction: "SetComputeUnitPrice", microLamportsPerUnit: "50000" },
  ]);
  assert.equal(r.details.headerPriorityFeeLamports, "0");
  assert.match(r.details.note, /pays no priority fee, and the header sets none/);
  // With the fee in the header the instructions are still ignored, but the fee is paid: no "pays nothing" line.
  const withFee = solanaFormatReasons(parseSolanaRequest({ transaction: b64(v1WithBudget({ mask: 3, values: [10_000, 0], budget: [setPrice(50_000)] })) }));
  assert.deepEqual(codes(withFee), ["SOLANA_PRIORITY_FEE", "SOLANA_COMPUTE_BUDGET_IGNORED"]);
  const ignored = withFee.find((x) => x.code === "SOLANA_COMPUTE_BUDGET_IGNORED");
  assert.equal(ignored.details.headerPriorityFeeLamports, "10000");
  assert.doesNotMatch(ignored.details.note, /pays no priority fee/);
  // A zero price, or only a limit, is ignored too but meant no fee.
  assert.doesNotMatch(solanaFormatReasons(parseSolanaRequest({ transaction: b64(v1WithBudget({ budget: [setPrice(0)] })) }))[0].details.note, /pays no priority fee/);
  // An unknown or cut-short Compute Budget instruction is still listed (ignored even when invalid).
  const odd = solanaFormatReasons(parseSolanaRequest({ transaction: b64(v1WithBudget({ budget: [[9], [3, 1]] })) }))[0];
  assert.deepEqual(odd.details.instructions, [{ index: 0, instruction: "unknown" }, { index: 1, instruction: "SetComputeUnitPrice" }]);
});

test("Compute Budget instructions in a legacy or v0 transaction are how fees are set there: no finding", () => {
  const ix = { program: "ComputeBudget111111111111111111111111111111", accounts: [], data: new Uint8Array(setPrice(50_000)) };
  assert.deepEqual(solanaFormatReasons({ version: "legacy", cluster: "mainnet", instructions: [ix] }), []);
  assert.deepEqual(solanaFormatReasons({ version: 0, cluster: "mainnet", instructions: [ix] }), []);
});

test("the check end to end: ignored Compute Budget instructions in a v1 transaction show up as info, verdict unchanged", async () => {
  const realFetch = globalThis.fetch;
  globalThis.fetch = async () => Response.json({ jsonrpc: "2.0", id: 1, error: { message: "offline" } });
  let answer;
  try { answer = await analyze(parseRequest({ type: "solana", transaction: b64(v1WithBudget({ budget: [setLimit(200_000), setPrice(50_000)] })) })); } finally { globalThis.fetch = realFetch; }
  const r = answer.reasons.find((x) => x.code === "SOLANA_COMPUTE_BUDGET_IGNORED");
  assert.ok(r);
  assert.equal(r.severity, "info");
  assert.equal(answer.verdict, "green");
});
