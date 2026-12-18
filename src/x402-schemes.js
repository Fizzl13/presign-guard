// x402 payment check, payer side, for the schemes beyond "exact" with an EIP-3009 signature: "upto" (pay what
// the call really costs, up to a signed maximum), "auth-capture" (funds held in the commerce-payments escrow,
// captured, voided or refunded later), and "exact" paid through Permit2. Specs: x402-foundation/x402
// specs/schemes/upto/scheme_upto_evm.md, specs/schemes/auth-capture/scheme_auth_capture_evm.md and
// specs/schemes/exact/scheme_exact_evm.md (main, 17 Dec 2026).
//
// In these schemes the seller is not the address the agent signs to: the agent signs to a canonical proxy or
// token collector, and the seller is bound through a Permit2 witness or through a hash in the nonce. So "does this
// pay the seller what it asked" means: is the spender the canonical contract, does the witness or the nonce
// commit to the seller's payTo (and, for upto, to the facilitator; for auth-capture, to the deadlines, fees and
// operator), and is the amount the one asked. Offline: no RPC, no sources; every check reads the typed data
// about to be signed, plus the salt the agent's client generated (needed to reopen a nonce commitment).

import { encodeAbiParameters, keccak256, stringToBytes } from "viem";

const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const BYTES32_RE = /^0x[0-9a-fA-F]{1,64}$/;
const ZERO = "0x0000000000000000000000000000000000000000";
const lower = (s) => String(s ?? "").toLowerCase();

// Canonical CREATE2 deployments, same address on every EVM chain.
export const X402_EXACT_PERMIT2_PROXY = "0x402085c248eea27d92e8b30b2c58ed07f9e20001";
export const X402_UPTO_PERMIT2_PROXY = "0x4020a4f3b7b90cca423b9fabcc0ce57c6c240002";
export const X402_UPTO_ERC3009_PROXY = "0x4020ddd34da855d0f7c1ab62f92c304015840006";
// commerce-payments sets for auth-capture: v1.1 is the default when extra.authCaptureEscrow is omitted.
export const AUTH_CAPTURE_DEPLOYMENTS = {
  "v1.1": { escrow: "0xf96815976523e00e65be8f34ca5e64b4f41eb19c", eip3009Collector: "0x8612dfdc421f80336cd14e8ef9cb1e765db5ab88", permit2Collector: "0xd69831aed5bfe262067ec4c751f4f830ecdd446e" },
  "v1.0": { escrow: "0xbdea0d1bcc5966192b070fdf62ab4ef5b4420cff", eip3009Collector: "0x0e3df9510de65469c4518d7843919c0b8c7a7757", permit2Collector: "0x992476b9ee81d52a5bda0622c333938d0af0ab26" },
};
// The reference client refuses a capture deadline further out than this (DEFAULT_MAX_CAPTURE_WINDOW_SECONDS):
// until then the payer can't reclaim held funds.
export const MAX_CAPTURE_WINDOW_SECONDS = 7 * 86400;

const UPTO_NONCE_TYPEHASH = keccak256(stringToBytes("x402UptoERC3009Nonce(uint256 chainId,address token,address payTo,address settler,bytes32 salt)"));
const PAYMENT_INFO_TYPEHASH = keccak256(stringToBytes("PaymentInfo(address operator,address payer,address receiver,address token,uint120 maxAmount,uint48 preApprovalExpiry,uint48 authorizationExpiry,uint48 refundExpiry,uint16 minFeeBps,uint16 maxFeeBps,address feeReceiver,uint256 salt)"));
const SALT_BINDING_TYPEHASH = keccak256(stringToBytes("x402AuthCaptureSaltBinding(address receiverAuthorizer,address policy,uint256 saltNonce)"));

// Same rule as the exact check (x402-requirements.js): a signature valid far beyond the seller's timeout is a
// standing payment whoever holds it can settle.
const VALIDITY_GRACE_SECONDS = 600;
const VALIDITY_FLOOR_SECONDS = 3600;

const EIP3009_TYPES = new Set(["TransferWithAuthorization", "ReceiveWithAuthorization"]);
const PERMIT2_TYPES = new Set(["PermitTransferFrom", "PermitWitnessTransferFrom", "PermitBatchTransferFrom", "PermitBatchWitnessTransferFrom"]);

const bytes32 = (v) => {
  if (typeof v === "bigint") return "0x" + v.toString(16).padStart(64, "0");
  const s = String(v ?? "");
  if (/^[0-9]+$/.test(s)) return "0x" + BigInt(s).toString(16).padStart(64, "0");
  if (!BYTES32_RE.test(s)) return null;
  return "0x" + s.slice(2).toLowerCase().padStart(64, "0");
};
const addr = (v) => (typeof v === "string" && ADDRESS_RE.test(v) ? v.toLowerCase() : null);
const uintOr = (v) => { try { const n = BigInt(v); return n >= 0n ? n : null; } catch { return null; } };
const isoTime = (s) => { try { return new Date(Number(s) * 1000).toISOString().replace(".000Z", "Z"); } catch { return null; } };

// The `extra` fields these schemes use, validated loosely: a malformed value is dropped and reported by the
// check as missing, never thrown on, so a sloppy 402 still gets an answer.
export function parseSchemeExtra(extra) {
  if (!extra || typeof extra !== "object" || Array.isArray(extra)) return {};
  const out = {};
  for (const k of ["facilitatorAddress", "authCaptureEscrow", "captureAuthorizer", "receiverAuthorizer", "policy", "feeRecipient"]) {
    if (extra[k] !== undefined) out[k] = addr(extra[k]) ?? "invalid";
  }
  for (const k of ["captureDeadline", "refundDeadline", "minFeeBps", "maxFeeBps"]) {
    if (extra[k] !== undefined) out[k] = Number.isSafeInteger(extra[k]) && extra[k] >= 0 ? extra[k] : "invalid";
  }
  for (const k of ["assetTransferMethod", "paymentFlow", "operatorType"]) {
    if (typeof extra[k] === "string") out[k] = extra[k].slice(0, 32);
  }
  return out;
}

// The random values the agent's client put next to its signature (payload.salt / payload.saltNonce). Only they
// reopen the nonce commitment; without them the recipient binding of an EIP-3009 upto or an auth-capture
// payment can't be shown.
export function parsePayloadHints(raw) {
  const p = raw && typeof raw === "object" && raw.payload && typeof raw.payload === "object" ? raw.payload : raw;
  if (!p || typeof p !== "object") return {};
  const out = {};
  for (const k of ["salt", "saltNonce"]) {
    if (p[k] === undefined || p[k] === null) continue;
    const b = bytes32(p[k]);
    if (!b) throw new Error(`x402.payload.${k} must be a 32-byte hex value`);
    out[k] = b;
  }
  return out;
}

const chainOf = (network) => {
  const m = /^eip155:(\d{1,12})$/.exec(String(network ?? "").trim());
  return m ? Number(m[1]) : null;
};

// Does this module judge the payment? "exact" with an EIP-3009 signature stays with x402-requirements.js.
export function handlesScheme(req, primaryType) {
  if (req.scheme === "upto" || req.scheme === "auth-capture" || req.scheme === "batch-settlement") return true;
  return PERMIT2_TYPES.has(primaryType);
}

// req: parsed requirements (x402-requirements.js parseRequirements, with schemeExtra and payload).
// sig: { chainId, primaryType, domain, message } of the typed data about to be signed.
// Returns { failures (red), warnings (orange), notes (info), ok, permit2Verified }.
export function checkX402Scheme(req, sig, { now = Math.floor(Date.now() / 1000) } = {}) {
  const failures = [];
  const warnings = [];
  const notes = [];
  const fail = (code, reason, d = {}) => failures.push({ code, reason, ...d });
  const warn = (code, reason, d = {}) => warnings.push({ code, reason, ...d });
  const note = (code, reason, d = {}) => notes.push({ code, reason, ...d });
  const extra = req.schemeExtra ?? {};
  const hints = req.payload ?? {};
  const m = sig.message ?? {};
  const { primaryType } = sig;
  const scheme = req.scheme ?? "exact";
  let binding = false; // the seller's payTo is proven bound into what is signed
  let canonicalSpender = false;
  const isPermit2 = PERMIT2_TYPES.has(primaryType);
  const isEip3009 = EIP3009_TYPES.has(primaryType);

  if (req.network !== undefined) {
    const chain = chainOf(req.network);
    if (chain === null) warn("X402_NETWORK_UNKNOWN", `network "${req.network}" is not an EVM chain id (eip155:<id>)`);
    else if (chain !== sig.chainId) fail("X402_NETWORK_MISMATCH", `the seller asked for ${req.network}; this signature is for chain ${sig.chainId}`);
  }

  if (scheme === "batch-settlement") {
    warn("X402_SCHEME_NOT_CHECKED", "presign-guard does not check batch-settlement deposits and vouchers yet: the deposit goes to the x402 escrow, not to the seller, so it can't be matched to payTo here");
    return result();
  }
  if (!["exact", "upto", "auth-capture"].includes(scheme)) {
    warn("X402_SCHEME_NOT_CHECKED", `presign-guard does not know the "${String(scheme).slice(0, 32)}" scheme, so it can't tell whether this signature pays what the seller asked`);
    return result();
  }

  if (!isPermit2 && !isEip3009) {
    fail("X402_SIGNATURE_TYPE_MISMATCH", `an x402 "${scheme}" payment is an EIP-3009 or Permit2 signature; this is ${primaryType}`);
    return result();
  }
  if (primaryType.includes("Batch")) {
    fail("X402_SIGNATURE_TYPE_MISMATCH", `x402 pays one token per signature; ${primaryType} moves several`);
    return result();
  }

  // What the signature moves: token, amount, spender (the contract it signs to), deadline.
  const token = isPermit2 ? addr(m.permitted?.token) : addr(sig.domain?.verifyingContract);
  const value = uintOr(isPermit2 ? m.permitted?.amount : m.value);
  const spender = isPermit2 ? addr(m.spender) : addr(m.to);
  const deadline = uintOr(isPermit2 ? m.deadline : m.validBefore);
  if (req.asset !== undefined && req.asset !== token) fail("X402_ASSET_MISMATCH", `the seller asked for token ${req.asset}; this signature spends ${token}`);
  if (req.amount !== undefined && value !== null) {
    const asked = BigInt(req.amount);
    if (value > asked) fail("X402_AMOUNT_ABOVE_REQUIRED", `the seller asked for ${scheme === "exact" ? "" : "at most "}${asked}; this signature authorizes ${value} (base units)`, { required: asked.toString(), signing: value.toString() });
    else if (value < asked) note("X402_AMOUNT_BELOW_REQUIRED", `this signature authorizes ${value}, less than the ${asked} asked; the seller's facilitator will refuse it`);
  }
  if (deadline !== null) {
    const left = Number(deadline) - now;
    const allowed = Math.max(VALIDITY_FLOOR_SECONDS, (req.maxTimeoutSeconds ?? 0) + VALIDITY_GRACE_SECONDS);
    if (left > allowed) warn("X402_VALIDITY_TOO_LONG", `the authorization stays valid for ${Math.round(left / 60)} minutes; whoever holds it can settle it until then (the seller's timeout is ${req.maxTimeoutSeconds ?? "not given"} seconds)`, { validForSeconds: left });
  }
  if (isEip3009 && req.extra) {
    if (typeof req.extra.name === "string" && sig.domain?.name && req.extra.name !== sig.domain.name) warn("X402_DOMAIN_MISMATCH", `the seller names the token "${req.extra.name}"; the signature's domain says "${sig.domain.name}"`);
    else if (typeof req.extra.version === "string" && sig.domain?.version && req.extra.version !== sig.domain.version) warn("X402_DOMAIN_MISMATCH", `the seller gives EIP-712 version "${req.extra.version}"; the signature's domain says "${sig.domain.version}"`);
  }

  if (scheme === "exact") exactPermit2();
  else if (scheme === "upto") upto();
  else authCapture();
  return result();

  function result() {
    const ok = failures.length === 0 && warnings.length === 0;
    return { failures, warnings, notes, ok, permit2Verified: ok && isPermit2 && canonicalSpender && binding };
  }

  function expectMethod(def, sigMethod) {
    const method = extra.assetTransferMethod ?? def;
    if (method !== "eip3009" && method !== "permit2") {
      warn("X402_METHOD_UNKNOWN", `the seller names assetTransferMethod "${method}"; ${scheme} on EVM knows "eip3009" and "permit2"`);
    } else if (method !== sigMethod) {
      warn("X402_METHOD_MISMATCH", `the seller asks for ${method === "eip3009" ? "an EIP-3009" : "a Permit2"} payment; this is ${sigMethod === "eip3009" ? "an EIP-3009" : "a Permit2"} signature, so its facilitator will refuse it`);
    }
  }

  function witnessTo() {
    const w = m.witness;
    if (!w || typeof w !== "object") { fail("X402_WITNESS_MISSING", "a Permit2 x402 payment carries a witness naming the seller; this signature has none, so the proxy would refuse it or anyone could pick the recipient"); return null; }
    return addr(w.to);
  }

  function exactPermit2() {
    expectMethod("eip3009", "permit2");
    if (primaryType !== "PermitWitnessTransferFrom") { fail("X402_SIGNATURE_TYPE_MISMATCH", `"exact" through Permit2 signs PermitWitnessTransferFrom; this is ${primaryType}, which names no recipient`); return; }
    if (spender !== X402_EXACT_PERMIT2_PROXY) fail("X402_SPENDER_NOT_CANONICAL", `"exact" through Permit2 lets only the x402 exact proxy (${X402_EXACT_PERMIT2_PROXY}) move the tokens; this signature lets ${spender} move them`);
    else canonicalSpender = true;
    const to = witnessTo();
    if (to === null) return;
    if (req.payTo !== undefined && to !== req.payTo) fail("X402_RECIPIENT_MISMATCH", `the seller asked to be paid at ${req.payTo}; the witness pays ${to}`);
    else binding = req.payTo !== undefined;
  }

  function upto() {
    const fac = extra.facilitatorAddress;
    if (!fac || fac === "invalid") warn("X402_FACILITATOR_UNKNOWN", "the 402 names no valid extra.facilitatorAddress, the only address that may settle an upto payment; standard clients refuse to pay without it");
    note("X402_UPTO_MAXIMUM", `"upto": the seller charges what the call really costs after it runs, at most ${value ?? "?"} (base units); you need that full amount in the wallet`, { maximum: value?.toString() ?? null });
    if (isPermit2) {
      expectMethod("permit2", "permit2");
      if (primaryType !== "PermitWitnessTransferFrom") { fail("X402_SIGNATURE_TYPE_MISMATCH", `"upto" through Permit2 signs PermitWitnessTransferFrom; this is ${primaryType}, which names no recipient or facilitator`); return; }
      if (spender !== X402_UPTO_PERMIT2_PROXY) fail("X402_SPENDER_NOT_CANONICAL", `"upto" through Permit2 lets only the x402 upto proxy (${X402_UPTO_PERMIT2_PROXY}) move the tokens; this signature lets ${spender} move them`);
      else canonicalSpender = true;
      const to = witnessTo();
      if (to === null) return;
      if (req.payTo !== undefined && to !== req.payTo) fail("X402_RECIPIENT_MISMATCH", `the seller asked to be paid at ${req.payTo}; the witness pays ${to}`);
      else binding = req.payTo !== undefined;
      const wf = addr(m.witness.facilitator);
      if (!wf) fail("X402_WITNESS_MISSING", "the upto witness names no facilitator; the upto proxy only lets the named facilitator settle, so this is the exact witness signed for the wrong proxy");
      else if (fac && fac !== "invalid" && wf !== fac) fail("X402_FACILITATOR_MISMATCH", `the 402 names facilitator ${fac}; the witness lets ${wf} settle this payment`);
      return;
    }
    // EIP-3009: receiveWithAuthorization to the upto proxy, which pays the actual amount and refunds the rest.
    expectMethod("permit2", "eip3009");
    if (primaryType === "TransferWithAuthorization") { fail("X402_UPTO_TRANSFER_AUTHORIZATION", "an upto payment through EIP-3009 must be ReceiveWithAuthorization: a TransferWithAuthorization can be sent straight to the token, moving the whole maximum into the proxy with no payment and no refund"); return; }
    if (spender !== X402_UPTO_ERC3009_PROXY) { fail("X402_SPENDER_NOT_CANONICAL", `an upto payment through EIP-3009 is received by the x402 upto proxy (${X402_UPTO_ERC3009_PROXY}); this signature lets ${spender} take the whole maximum`); return; }
    canonicalSpender = true;
    if (!hints.salt) { warn("X402_BINDING_UNVERIFIED", "the seller is bound only through a hash in the nonce; pass the client's x402.payload.salt to prove it names this payTo and facilitator"); return; }
    if (!fac || fac === "invalid" || req.payTo === undefined || req.asset === undefined) return;
    const want = keccak256(encodeAbiParameters(
      [{ type: "bytes32" }, { type: "uint256" }, { type: "address" }, { type: "address" }, { type: "address" }, { type: "bytes32" }],
      [UPTO_NONCE_TYPEHASH, BigInt(sig.chainId), req.asset, req.payTo, fac, hints.salt],
    ));
    if (bytes32(m.nonce) !== want) fail("X402_NONCE_MISMATCH", `the nonce does not commit to payTo ${req.payTo} and facilitator ${fac} with this salt: the proxy would refuse it, or it was built for someone else`);
    else binding = true;
  }

  function authCapture() {
    const esc = extra.authCaptureEscrow;
    let dep = AUTH_CAPTURE_DEPLOYMENTS["v1.1"];
    if (esc !== undefined) {
      dep = Object.values(AUTH_CAPTURE_DEPLOYMENTS).find((d) => d.escrow === esc);
      if (!dep) { fail("X402_ESCROW_UNKNOWN", `extra.authCaptureEscrow ${esc} is not a commerce-payments escrow (v1.1 ${AUTH_CAPTURE_DEPLOYMENTS["v1.1"].escrow}, v1.0 ${AUTH_CAPTURE_DEPLOYMENTS["v1.0"].escrow})`); return; }
    }
    let preApprovalExpiry;
    if (isPermit2) {
      expectMethod("eip3009", "permit2");
      if (primaryType !== "PermitTransferFrom") { fail("X402_SIGNATURE_TYPE_MISMATCH", `"auth-capture" through Permit2 signs PermitTransferFrom (the nonce binds the terms); this is ${primaryType}`); return; }
      if (spender !== dep.permit2Collector) { fail("X402_SPENDER_NOT_CANONICAL", `"auth-capture" through Permit2 lets only the commerce-payments Permit2 collector (${dep.permit2Collector}) move the tokens; this signature lets ${spender} move them`); return; }
      preApprovalExpiry = deadline;
    } else {
      expectMethod("eip3009", "eip3009");
      if (primaryType === "TransferWithAuthorization") { fail("X402_AUTH_CAPTURE_TRANSFER_AUTHORIZATION", "an auth-capture payment through EIP-3009 must be ReceiveWithAuthorization to the token collector; a TransferWithAuthorization moves the funds without opening the escrow payment"); return; }
      if (spender !== dep.eip3009Collector) { fail("X402_SPENDER_NOT_CANONICAL", `an auth-capture payment through EIP-3009 is received by the commerce-payments collector (${dep.eip3009Collector}); this signature lets ${spender} take the funds`); return; }
      preApprovalExpiry = deadline;
    }
    canonicalSpender = true;

    const op = extra.captureAuthorizer, fr = extra.feeRecipient;
    const cd = extra.captureDeadline, rd = extra.refundDeadline, minF = extra.minFeeBps, maxF = extra.maxFeeBps;
    const missing = [["captureAuthorizer", op], ["feeRecipient", fr], ["captureDeadline", cd], ["refundDeadline", rd], ["minFeeBps", minF], ["maxFeeBps", maxF]]
      .filter(([, v]) => v === undefined || v === "invalid").map(([k]) => k);
    if (missing.length) { warn("X402_AUTH_CAPTURE_TERMS_MISSING", `the 402 lacks valid ${missing.join(", ")}; without them the terms this payment is bound to can't be rebuilt`); return; }

    // Terms the agent should see before it signs (spec: Expiry ordering, Fee system).
    if (preApprovalExpiry !== null && (BigInt(cd) < preApprovalExpiry || rd < cd)) {
      warn("X402_DEADLINES_OUT_OF_ORDER", `the escrow needs signature expiry ≤ capture deadline ≤ refund deadline; here ${preApprovalExpiry}, ${cd}, ${rd}, so it will refuse the payment`);
    }
    if (cd - now > MAX_CAPTURE_WINDOW_SECONDS) {
      warn("X402_CAPTURE_WINDOW_LONG", `the seller may hold the funds until ${isoTime(cd)} (${Math.round((cd - now) / 86400)} days); you can't reclaim them before that. The x402 reference client refuses more than 7 days`, { captureDeadline: cd });
    }
    if (minF > maxF || maxF > 10000) warn("X402_FEE_BOUNDS_INVALID", `fee bounds ${minF}-${maxF} bps are not valid; the escrow will refuse the payment`);
    const flow = extra.paymentFlow ?? "escrow";
    const custom = extra.operatorType === "custom";
    note("X402_AUTH_CAPTURE_TERMS", flow === "authorization"
      ? `"auth-capture" (charge): up to ${value ?? "?"} is paid to ${req.payTo ?? "the seller"} after the call; the seller can refund until ${isoTime(rd)}; a fee of ${minF}-${maxF} bps of what is paid goes to ${fr}`
      : `"auth-capture" (escrow): up to ${value ?? "?"} is held in the commerce-payments escrow; the seller can capture it for ${req.payTo ?? "the seller"} until ${isoTime(cd)}, after which you can reclaim what was not captured; the seller can refund until ${isoTime(rd)}; a fee of ${minF}-${maxF} bps of what is captured goes to ${fr}${custom ? "; capture, void and refund run through the operator contract's own rules, outside x402" : ""}`,
    { paymentFlow: flow, operator: op, captureDeadline: cd, refundDeadline: rd, minFeeBps: minF, maxFeeBps: maxF, feeRecipient: fr });

    // Reopen the nonce: it is the payer-agnostic hash of the whole PaymentInfo.
    if (!hints.salt) { warn("X402_BINDING_UNVERIFIED", "the seller, deadlines and fees are bound only through a hash in the nonce; pass the client's x402.payload.salt (and saltNonce when the 402 names a receiverAuthorizer or policy) to prove them"); return; }
    if (req.payTo === undefined || req.asset === undefined || value === null || preApprovalExpiry === null) return;
    const ra = extra.receiverAuthorizer && extra.receiverAuthorizer !== "invalid" ? extra.receiverAuthorizer : ZERO;
    const pol = extra.policy && extra.policy !== "invalid" ? extra.policy : ZERO;
    if (ra !== ZERO || pol !== ZERO) {
      if (!hints.saltNonce) { warn("X402_BINDING_UNVERIFIED", "the 402 names a receiverAuthorizer or policy, so the salt is a commitment; pass x402.payload.saltNonce to reopen it"); return; }
      const bound = keccak256(encodeAbiParameters([{ type: "bytes32" }, { type: "address" }, { type: "address" }, { type: "uint256" }], [SALT_BINDING_TYPEHASH, ra, pol, BigInt(hints.saltNonce)]));
      if (bound !== hints.salt) { fail("X402_SALT_BINDING_MISMATCH", `the salt does not commit to receiverAuthorizer ${ra} and policy ${pol}: someone else could approve captures and refunds`); return; }
    }
    const infoHash = keccak256(encodeAbiParameters(
      [{ type: "bytes32" }, { type: "address" }, { type: "address" }, { type: "address" }, { type: "address" }, { type: "uint120" }, { type: "uint48" }, { type: "uint48" }, { type: "uint48" }, { type: "uint16" }, { type: "uint16" }, { type: "address" }, { type: "uint256" }],
      [PAYMENT_INFO_TYPEHASH, op, ZERO, req.payTo, req.asset, value, Number(preApprovalExpiry), cd, rd, minF, maxF, fr, BigInt(hints.salt)],
    ));
    const want = keccak256(encodeAbiParameters([{ type: "uint256" }, { type: "address" }, { type: "bytes32" }], [BigInt(sig.chainId), dep.escrow, infoHash]));
    if (bytes32(m.nonce) !== want) fail("X402_NONCE_MISMATCH", `the nonce does not commit to the terms in the 402 (receiver ${req.payTo}, operator ${op}, deadlines, fees) with this salt: the payment would be bound to other terms`);
    else binding = true;
  }
}
