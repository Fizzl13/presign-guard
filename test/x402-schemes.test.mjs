// x402 upto / auth-capture / exact-through-Permit2 checks (src/x402-schemes.js). The auth-capture nonce and the
// bound salt are checked against the reference vectors in x402-foundation/x402
// typescript/packages/mechanisms/evm/test/unit/auth-capture/nonce.test.ts (main, 17 Dec 2026).
import { test } from "node:test";
import assert from "node:assert/strict";
import { encodeAbiParameters, keccak256, stringToBytes } from "viem";
import { parseRequirements } from "../src/x402-requirements.js";
import {
  checkX402Scheme, handlesScheme, X402_EXACT_PERMIT2_PROXY, X402_UPTO_PERMIT2_PROXY, X402_UPTO_ERC3009_PROXY, AUTH_CAPTURE_DEPLOYMENTS,
} from "../src/x402-schemes.js";

const PERMIT2 = "0x000000000022d473030f116ddee9f6b43ac78ba3";
const USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const SELLER = "0x209693bc6afc0c5328ba36faf03c514ef312287c";
const OTHER = "0x9999999999999999999999999999999999999999";
const FAC = "0x4f1d5c3a8e2b7f9061d3e5a7c9b2f4e6a8d0c1b3";
const PAYER = "0x857b06519e91e3a54538791bdbb0e22373e36b66";
const NOW = 1_800_000_000;
const SALT = "0x9b2d6c1e4f7a0835d2c6e9f1a4b7c0d3e6f9a2b5c8d1e4f7a0b3c6d9e2f5a8b1";

const codes = (r) => [...r.failures, ...r.warnings, ...r.notes].map((x) => x.code);
const reqOf = (accepted, payload) => parseRequirements(payload ? { accepted, payload } : { accepted });
const permit2Sig = (message, primaryType = "PermitWitnessTransferFrom", chainId = 8453) => ({ chainId, primaryType, domain: { name: "Permit2", chainId, verifyingContract: PERMIT2 }, message });
const eip3009Sig = (message, primaryType = "ReceiveWithAuthorization", chainId = 8453) => ({ chainId, primaryType, domain: { name: "USD Coin", version: "2", chainId, verifyingContract: USDC }, message });

// ---------- upto ----------

const uptoAccepted = (extra = {}) => ({ scheme: "upto", network: "eip155:8453", amount: "5000000", asset: USDC, payTo: SELLER, maxTimeoutSeconds: 300, extra: { name: "USD Coin", version: "2", facilitatorAddress: FAC, ...extra } });
const uptoPermit2 = (over = {}, witness = {}) => permit2Sig({ permitted: { token: USDC, amount: "5000000" }, spender: X402_UPTO_PERMIT2_PROXY, nonce: "1", deadline: String(NOW + 300), witness: { to: SELLER, facilitator: FAC, validAfter: String(NOW - 5), ...witness }, ...over });

test("upto through Permit2: canonical proxy, seller and facilitator in the witness, the maximum asked: ok and verified", () => {
  const r = checkX402Scheme(reqOf(uptoAccepted()), uptoPermit2(), { now: NOW });
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.equal(r.permit2Verified, true);
  assert.ok(codes(r).includes("X402_UPTO_MAXIMUM"));
  assert.equal(r.notes.find((n) => n.code === "X402_UPTO_MAXIMUM").maximum, "5000000");
});

test("upto through Permit2: another recipient, facilitator, spender, a higher maximum or the exact witness is red", () => {
  const red = (sig, acc = uptoAccepted()) => checkX402Scheme(reqOf(acc), sig, { now: NOW }).failures.map((f) => f.code);
  assert.ok(red(uptoPermit2({}, { to: OTHER })).includes("X402_RECIPIENT_MISMATCH"));
  assert.ok(red(uptoPermit2({}, { facilitator: OTHER })).includes("X402_FACILITATOR_MISMATCH"));
  assert.ok(red(uptoPermit2({ spender: OTHER })).includes("X402_SPENDER_NOT_CANONICAL"));
  assert.ok(red(uptoPermit2({ spender: X402_EXACT_PERMIT2_PROXY })).includes("X402_SPENDER_NOT_CANONICAL"));
  assert.ok(red(uptoPermit2({ permitted: { token: USDC, amount: "9000000" } })).includes("X402_AMOUNT_ABOVE_REQUIRED"));
  assert.ok(red(uptoPermit2({ witness: { to: SELLER, validAfter: "0" } })).includes("X402_WITNESS_MISSING"));
  assert.ok(red(uptoPermit2({ permitted: { token: OTHER, amount: "5000000" } })).includes("X402_ASSET_MISMATCH"));
  assert.ok(red(uptoPermit2(), { ...uptoAccepted(), network: "eip155:1" }).includes("X402_NETWORK_MISMATCH"));
  assert.ok(red(uptoPermit2({}, {}), uptoAccepted()).length === 0);
});

test("upto through Permit2: a signature valid for days or a 402 without facilitatorAddress is orange", () => {
  let r = checkX402Scheme(reqOf(uptoAccepted()), uptoPermit2({ deadline: String(NOW + 3 * 86400) }), { now: NOW });
  assert.ok(r.warnings.some((w) => w.code === "X402_VALIDITY_TOO_LONG"));
  assert.equal(r.permit2Verified, false);
  r = checkX402Scheme(reqOf(uptoAccepted({ facilitatorAddress: undefined })), uptoPermit2(), { now: NOW });
  assert.ok(r.warnings.some((w) => w.code === "X402_FACILITATOR_UNKNOWN"));
});

const uptoNonce = (chainId, token, payTo, settler, salt) => keccak256(encodeAbiParameters(
  [{ type: "bytes32" }, { type: "uint256" }, { type: "address" }, { type: "address" }, { type: "address" }, { type: "bytes32" }],
  [keccak256(stringToBytes("x402UptoERC3009Nonce(uint256 chainId,address token,address payTo,address settler,bytes32 salt)")), BigInt(chainId), token, payTo, settler, salt],
));
const uptoEip3009 = (over = {}) => eip3009Sig({ from: PAYER, to: X402_UPTO_ERC3009_PROXY, value: "5000000", validAfter: String(NOW - 5), validBefore: String(NOW + 300), nonce: uptoNonce(8453, USDC, SELLER, FAC, SALT), ...over });

test("upto through EIP-3009: with the salt, a nonce that commits to payTo and facilitator is verified", () => {
  const r = checkX402Scheme(reqOf(uptoAccepted({ assetTransferMethod: "eip3009" }), { salt: SALT }), uptoEip3009(), { now: NOW });
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.equal(r.permit2Verified, false, "not a Permit2 transfer");
});

test("upto through EIP-3009: a nonce for another seller, TransferWithAuthorization, another receiver, or no salt", () => {
  const acc = uptoAccepted({ assetTransferMethod: "eip3009" });
  let r = checkX402Scheme(reqOf(acc, { salt: SALT }), uptoEip3009({ nonce: uptoNonce(8453, USDC, OTHER, FAC, SALT) }), { now: NOW });
  assert.ok(r.failures.some((f) => f.code === "X402_NONCE_MISMATCH"));
  r = checkX402Scheme(reqOf(acc, { salt: SALT }), eip3009Sig(uptoEip3009().message, "TransferWithAuthorization"), { now: NOW });
  assert.ok(r.failures.some((f) => f.code === "X402_UPTO_TRANSFER_AUTHORIZATION"));
  r = checkX402Scheme(reqOf(acc, { salt: SALT }), uptoEip3009({ to: OTHER }), { now: NOW });
  assert.ok(r.failures.some((f) => f.code === "X402_SPENDER_NOT_CANONICAL"));
  r = checkX402Scheme(reqOf(acc), uptoEip3009(), { now: NOW });
  assert.deepEqual(r.warnings.map((w) => w.code), ["X402_BINDING_UNVERIFIED"]);
  r = checkX402Scheme(reqOf(uptoAccepted(), { salt: SALT }), uptoEip3009(), { now: NOW });
  assert.ok(r.warnings.some((w) => w.code === "X402_METHOD_MISMATCH"), "the 402 asks for Permit2 (the default)");
});

// ---------- exact through Permit2 ----------

const exactAccepted = (extra = {}) => ({ scheme: "exact", network: "eip155:8453", amount: "20000", asset: USDC, payTo: SELLER, maxTimeoutSeconds: 300, extra: { assetTransferMethod: "permit2", name: "USD Coin", version: "2", ...extra } });
const exactPermit2 = (over = {}, witness = {}) => permit2Sig({ permitted: { token: USDC, amount: "20000" }, spender: X402_EXACT_PERMIT2_PROXY, nonce: "7", deadline: String(NOW + 300), witness: { to: SELLER, validAfter: String(NOW - 5), ...witness }, ...over });

test("exact through Permit2: the x402 exact proxy paying the seller is verified; another recipient or spender is red", () => {
  const ok = checkX402Scheme(reqOf(exactAccepted()), exactPermit2(), { now: NOW });
  assert.equal(ok.permit2Verified, true, JSON.stringify(ok));
  assert.ok(checkX402Scheme(reqOf(exactAccepted()), exactPermit2({}, { to: OTHER }), { now: NOW }).failures.some((f) => f.code === "X402_RECIPIENT_MISMATCH"));
  assert.ok(checkX402Scheme(reqOf(exactAccepted()), exactPermit2({ spender: OTHER }), { now: NOW }).failures.some((f) => f.code === "X402_SPENDER_NOT_CANONICAL"));
  const plain = permit2Sig({ permitted: { token: USDC, amount: "20000" }, spender: X402_EXACT_PERMIT2_PROXY, nonce: "7", deadline: String(NOW + 300) }, "PermitTransferFrom");
  assert.ok(checkX402Scheme(reqOf(exactAccepted()), plain, { now: NOW }).failures.some((f) => f.code === "X402_SIGNATURE_TYPE_MISMATCH"), "no witness: nothing names the seller");
});

test("which payments this module judges: exact with EIP-3009 stays with the exact check", () => {
  assert.equal(handlesScheme(reqOf(exactAccepted()), "TransferWithAuthorization"), false);
  assert.equal(handlesScheme(reqOf(exactAccepted()), "PermitWitnessTransferFrom"), true);
  assert.equal(handlesScheme(reqOf(uptoAccepted()), "ReceiveWithAuthorization"), true);
  assert.equal(handlesScheme(reqOf({ ...uptoAccepted(), scheme: "batch-settlement" }), "ReceiveWithAuthorization"), true);
});

test("batch-settlement and unknown schemes are orange (not checked), never a false recipient mismatch", () => {
  const r = checkX402Scheme(reqOf({ ...uptoAccepted(), scheme: "batch-settlement" }), eip3009Sig({ from: PAYER, to: OTHER, value: "5000000", validAfter: "0", validBefore: String(NOW + 60), nonce: SALT }), { now: NOW });
  assert.deepEqual(r.warnings.map((w) => w.code), ["X402_SCHEME_NOT_CHECKED"]);
  assert.equal(r.failures.length, 0);
  const u = checkX402Scheme(reqOf({ ...uptoAccepted(), scheme: "stream-2030" }), uptoPermit2(), { now: NOW });
  assert.deepEqual(u.warnings.map((w) => w.code), ["X402_SCHEME_NOT_CHECKED"]);
});

// ---------- auth-capture ----------

// The reference vector: PaymentInfo with operator 0x11…, receiver 0x22…, token 0x33…, maxAmount 1000000, all
// three expiries 2^48-1, fees 0-100 bps, feeReceiver 0x44…, salt 1.
const MAX48 = 281474976710655;
const VEC = { operator: "0x1111111111111111111111111111111111111111", receiver: "0x2222222222222222222222222222222222222222", token: "0x3333333333333333333333333333333333333333", fee: "0x4444444444444444444444444444444444444444", salt: "0x0000000000000000000000000000000000000000000000000000000000000001" };
const acAccepted = (network = "eip155:84532", extra = {}) => ({
  scheme: "auth-capture", network, amount: "1000000", asset: VEC.token, payTo: VEC.receiver, maxTimeoutSeconds: 60,
  extra: { name: "USDC", version: "2", captureAuthorizer: VEC.operator, captureDeadline: MAX48, refundDeadline: MAX48, minFeeBps: 0, maxFeeBps: 100, feeRecipient: VEC.fee, ...extra },
});
const acEip3009 = (chainId, nonce, over = {}, collector = AUTH_CAPTURE_DEPLOYMENTS["v1.1"].eip3009Collector) => ({
  chainId, primaryType: "ReceiveWithAuthorization", domain: { name: "USDC", version: "2", chainId, verifyingContract: VEC.token },
  message: { from: PAYER, to: collector, value: "1000000", validAfter: "0", validBefore: String(MAX48), nonce, ...over },
});

test("auth-capture: the nonce reopens to the reference vectors (v1.1 on 84532 and 8453, v1.0 on 84532 and 8453)", () => {
  const cases = [
    ["eip155:84532", 84532, "v1.1", "0x695990db5fd8f3f541f505b117da619dace4d28a039e35646ce7b660e699ff4b"],
    ["eip155:8453", 8453, "v1.1", "0x37588eff80093203c128c6622608c6e972e41c2fd79da91ef5294a26e647e4e2"],
    ["eip155:84532", 84532, "v1.0", "0x19de8ffcb747e5caadb3dda7435cf54992e87cdf0c90e5315ffa129dbb22461e"],
    ["eip155:8453", 8453, "v1.0", "0x198bbfeaab2f8e36302c662ae41bceaef47a1eb4bf2549cb87aa8daa7f7bb43a"],
  ];
  for (const [network, chainId, v, nonce] of cases) {
    const dep = AUTH_CAPTURE_DEPLOYMENTS[v];
    const acc = acAccepted(network, v === "v1.0" ? { authCaptureEscrow: dep.escrow } : {});
    const r = checkX402Scheme(reqOf(acc, { salt: VEC.salt }), acEip3009(chainId, nonce, {}, dep.eip3009Collector), { now: NOW });
    assert.ok(!codes(r).includes("X402_NONCE_MISMATCH"), `${v} ${network}: ${JSON.stringify(r.failures)}`);
    assert.ok(!codes(r).includes("X402_BINDING_UNVERIFIED"));
    // The vector's 2^48-1 deadlines are a test shape: the capture window is far too long for a real payment.
    assert.ok(r.warnings.some((w) => w.code === "X402_CAPTURE_WINDOW_LONG"));
    // Any change to the terms breaks the commitment.
    const other = checkX402Scheme(reqOf({ ...acc, payTo: OTHER }, { salt: VEC.salt }), acEip3009(chainId, nonce, {}, dep.eip3009Collector), { now: NOW });
    assert.ok(other.failures.some((f) => f.code === "X402_NONCE_MISMATCH"), "another receiver");
    const fee = checkX402Scheme(reqOf(acAccepted(network, { ...(v === "v1.0" && { authCaptureEscrow: dep.escrow }), maxFeeBps: 5000 }), { salt: VEC.salt }), acEip3009(chainId, nonce, {}, dep.eip3009Collector), { now: NOW });
    assert.ok(fee.failures.some((f) => f.code === "X402_NONCE_MISMATCH"), "another fee ceiling");
  }
});

test("auth-capture: the bound salt matches the reference vector, and a salt for another receiverAuthorizer is red", () => {
  const ra = "0x1111111111111111111111111111111111111111";
  const saltNonce = "0x0000000000000000000000000000000000000000000000000000000000000abc";
  const bound = "0xd0967e09b6c8fccf96277d95a03e98583e8605ab10858b1349aa50ea6d78132c";
  const acc = acAccepted("eip155:84532", { receiverAuthorizer: ra });
  // A nonce built from that bound salt, the same way as the reference (checked above against its vectors).
  const okR = checkX402Scheme(reqOf(acc, { salt: bound, saltNonce }), acEip3009(84532, "0x" + "00".repeat(32)), { now: NOW });
  assert.ok(!okR.failures.some((f) => f.code === "X402_SALT_BINDING_MISMATCH"), JSON.stringify(okR.failures));
  assert.ok(okR.failures.some((f) => f.code === "X402_NONCE_MISMATCH"), "the zero nonce is not this payment");
  const bad = checkX402Scheme(reqOf(acAccepted("eip155:84532", { receiverAuthorizer: OTHER }), { salt: bound, saltNonce }), acEip3009(84532, "0x" + "00".repeat(32)), { now: NOW });
  assert.ok(bad.failures.some((f) => f.code === "X402_SALT_BINDING_MISMATCH"));
  const noNonce = checkX402Scheme(reqOf(acc, { salt: bound }), acEip3009(84532, "0x" + "00".repeat(32)), { now: NOW });
  assert.ok(noNonce.warnings.some((w) => w.code === "X402_BINDING_UNVERIFIED"));
});

test("auth-capture terms: a week-long hold, deadlines out of order and a missing field are orange; the terms are an info line", () => {
  const short = { captureDeadline: NOW + 3600, refundDeadline: NOW + 86400 };
  const sig = acEip3009(8453, "0x" + "00".repeat(32), { validBefore: String(NOW + 60) });
  let r = checkX402Scheme(reqOf(acAccepted("eip155:8453", short)), sig, { now: NOW });
  const terms = r.notes.find((n) => n.code === "X402_AUTH_CAPTURE_TERMS");
  assert.equal(terms.paymentFlow, "escrow");
  assert.match(terms.reason, /reclaim/);
  assert.ok(r.warnings.some((w) => w.code === "X402_BINDING_UNVERIFIED"), "no salt passed");
  r = checkX402Scheme(reqOf(acAccepted("eip155:8453", { captureDeadline: NOW + 30 * 86400, refundDeadline: NOW + 40 * 86400 })), sig, { now: NOW });
  assert.ok(r.warnings.some((w) => w.code === "X402_CAPTURE_WINDOW_LONG"));
  r = checkX402Scheme(reqOf(acAccepted("eip155:8453", { captureDeadline: NOW + 3600, refundDeadline: NOW + 60 })), sig, { now: NOW });
  assert.ok(r.warnings.some((w) => w.code === "X402_DEADLINES_OUT_OF_ORDER"));
  r = checkX402Scheme(reqOf(acAccepted("eip155:8453", { ...short, feeRecipient: undefined })), sig, { now: NOW });
  assert.ok(r.warnings.some((w) => w.code === "X402_AUTH_CAPTURE_TERMS_MISSING"));
  r = checkX402Scheme(reqOf(acAccepted("eip155:8453", { ...short, paymentFlow: "authorization" })), sig, { now: NOW });
  assert.match(r.notes.find((n) => n.code === "X402_AUTH_CAPTURE_TERMS").reason, /\(charge\)/);
});

test("auth-capture: TransferWithAuthorization, another collector, an unknown escrow, and Permit2 to its collector", () => {
  const short = { captureDeadline: NOW + 3600, refundDeadline: NOW + 86400 };
  const base = acEip3009(8453, "0x" + "00".repeat(32), { validBefore: String(NOW + 60) });
  let r = checkX402Scheme(reqOf(acAccepted("eip155:8453", short)), { ...base, primaryType: "TransferWithAuthorization" }, { now: NOW });
  assert.ok(r.failures.some((f) => f.code === "X402_AUTH_CAPTURE_TRANSFER_AUTHORIZATION"));
  r = checkX402Scheme(reqOf(acAccepted("eip155:8453", short)), acEip3009(8453, "0x" + "00".repeat(32), { validBefore: String(NOW + 60) }, OTHER), { now: NOW });
  assert.ok(r.failures.some((f) => f.code === "X402_SPENDER_NOT_CANONICAL"));
  r = checkX402Scheme(reqOf(acAccepted("eip155:8453", { ...short, authCaptureEscrow: OTHER })), base, { now: NOW });
  assert.ok(r.failures.some((f) => f.code === "X402_ESCROW_UNKNOWN"));
  const p2 = permit2Sig({ permitted: { token: VEC.token, amount: "1000000" }, spender: AUTH_CAPTURE_DEPLOYMENTS["v1.1"].permit2Collector, nonce: "1", deadline: String(NOW + 60) }, "PermitTransferFrom");
  r = checkX402Scheme(reqOf(acAccepted("eip155:8453", { ...short, assetTransferMethod: "permit2" })), p2, { now: NOW });
  assert.ok(!r.failures.length, JSON.stringify(r.failures));
  assert.ok(r.warnings.some((w) => w.code === "X402_BINDING_UNVERIFIED"));
  assert.equal(r.permit2Verified, false, "the seller is not proven without the salt");
});

test("auth-capture through Permit2: a nonce that reopens with the salt is verified (permit2Verified)", () => {
  const short = { captureDeadline: NOW + 3600, refundDeadline: NOW + 86400, assetTransferMethod: "permit2" };
  const acc = acAccepted("eip155:8453", short);
  const dep = AUTH_CAPTURE_DEPLOYMENTS["v1.1"];
  const T = keccak256(stringToBytes("PaymentInfo(address operator,address payer,address receiver,address token,uint120 maxAmount,uint48 preApprovalExpiry,uint48 authorizationExpiry,uint48 refundExpiry,uint16 minFeeBps,uint16 maxFeeBps,address feeReceiver,uint256 salt)"));
  const info = keccak256(encodeAbiParameters(
    [{ type: "bytes32" }, { type: "address" }, { type: "address" }, { type: "address" }, { type: "address" }, { type: "uint120" }, { type: "uint48" }, { type: "uint48" }, { type: "uint48" }, { type: "uint16" }, { type: "uint16" }, { type: "address" }, { type: "uint256" }],
    [T, VEC.operator, "0x0000000000000000000000000000000000000000", VEC.receiver, VEC.token, 1000000n, NOW + 60, NOW + 3600, NOW + 86400, 0, 100, VEC.fee, 1n],
  ));
  const nonce = BigInt(keccak256(encodeAbiParameters([{ type: "uint256" }, { type: "address" }, { type: "bytes32" }], [8453n, dep.escrow, info]))).toString();
  const sig = permit2Sig({ permitted: { token: VEC.token, amount: "1000000" }, spender: dep.permit2Collector, nonce, deadline: String(NOW + 60) }, "PermitTransferFrom");
  const r = checkX402Scheme(reqOf(acc, { salt: VEC.salt }), sig, { now: NOW });
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.equal(r.permit2Verified, true);
});

test("parseRequirements: a malformed salt is refused; extra fields of other types are dropped, not thrown on", () => {
  assert.throws(() => reqOf(uptoAccepted(), { salt: "not-hex" }), /salt/);
  const r = reqOf(uptoAccepted({ facilitatorAddress: "nope", captureDeadline: "soon" }));
  assert.equal(r.schemeExtra.facilitatorAddress, "invalid");
  assert.equal(r.schemeExtra.captureDeadline, "invalid");
});
