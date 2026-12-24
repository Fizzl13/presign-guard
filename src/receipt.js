// Signed verdicts: every paid answer carries a `receipt` signed by
// presign-guard's published signer, so a buyer (or an auditor later) can prove
// which verdict was delivered for which request, not only that money moved.
//
// What is signed: the whole response body with `receipt.signature` left out,
// serialised as canonical JSON, profile js-json-stringify-sorted-utf16-ascii-v1:
// keys sorted by UTF-16 code units at every level, no whitespace, every code
// unit from U+007F up escaped as lowercase \uXXXX, numbers as JSON.stringify
// writes them, UTF-8 bytes. Python's json.dumps matches only for ASCII keys and
// integers; examples/canonical.py is the Python equivalent,
// signed with EIP-191 personal_sign. The receipt holds a request id, the route,
// a SHA-256 of the request input (recomputable by the buyer), the time and the
// signer, plus the payment (payer and EIP-3009 nonce, see paymentOf), so the
// verdict cannot be moved to another request or flipped without breaking the
// signature, and anyone can find the on-chain payment behind it.
//
// The key comes from RECEIPT_SIGNER_SECRET: any long random string (Render's
// "Generate" button), hashed into a private key. It holds no funds and signs
// nothing but receipts. Without it, answers are unsigned, as before.

import { createHash, randomUUID } from "node:crypto";
import { keccak256, stringToBytes, recoverMessageAddress, isAddress, getAddress } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { bindingFor } from "./binding.js";
import { createPqSigner, verifyPqCosignature, wantsPq } from "./pq-cosign.js";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export const ALGORITHM = "EIP-191 personal_sign over canonical JSON of the response without receipt.signature";

// Canonical JSON: sorted keys, compact, ASCII only. undefined members are dropped
// (as JSON.stringify does), so the signed bytes match what the client receives.
export function canonicalJson(value) {
  const ascii = (s) => JSON.stringify(s).replace(/[\u007f-\uffff]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
  const walk = (v) => {
    if (v === null || typeof v !== "object") return v === undefined ? undefined : typeof v === "string" ? ascii(v) : JSON.stringify(v);
    if (typeof v.toJSON === "function") return walk(v.toJSON());
    if (Array.isArray(v)) return `[${v.map((x) => walk(x) ?? "null").join(",")}]`;
    const parts = Object.keys(v).sort().flatMap((k) => {
      const inner = walk(v[k]);
      return inner === undefined ? [] : [`${ascii(k)}:${inner}`];
    });
    return `{${parts.join(",")}}`;
  };
  return walk(value);
}

export const sha256 = (s) => createHash("sha256").update(s).digest("hex");

// What the buyer sent, hashed the same way on both sides.
export const inputHash = (route, input) => sha256(canonicalJson({ route, input: input ?? {} }));

// The payment behind a paid answer, from the x402 payment payload (the
// PAYMENT-SIGNATURE / X-PAYMENT header, or _meta["x402/payment"] over MCP):
// - EVM (EIP-3009): payer and nonce. The settlement is the asset contract's
//   AuthorizationUsed(payer, nonce) event, so anyone can find the on-chain
//   transfer that paid for this answer without trusting us.
// - Solana: payer (the transfer authority) and a SHA-256 of the signed
//   transaction the client sent; the facilitator adds the fee-payer signature
//   when it settles, so the final transaction id is not known yet here.
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
export function base58(bytes) {
  let n = 0n;
  for (const b of bytes) n = n * 256n + BigInt(b);
  let out = "";
  while (n > 0n) { out = B58[Number(n % 58n)] + out; n /= 58n; }
  for (const b of bytes) { if (b !== 0) break; out = "1" + out; }
  return out;
}

// The transfer authority of a partially signed Solana transaction: signer #2
// after the facilitator's fee payer (x402 exact on Solana).
export function svmPayer(base64Tx) {
  try {
    const b = Buffer.from(base64Tx, "base64");
    let o = 0;
    const compact = () => { let v = 0, shift = 0, byte; do { byte = b[o++]; v |= (byte & 0x7f) << shift; shift += 7; } while (byte & 0x80); return v; };
    const signatures = compact();
    o += 64 * signatures;
    if (b[o] & 0x80) o++; // versioned message prefix
    const required = b[o];
    o += 3; // header
    const keys = compact();
    if (required < 2 || keys < 2 || b.length < o + 64) return null;
    return base58(b.subarray(o + 32, o + 64));
  } catch {
    return null;
  }
}

export function paymentOf(p) {
  if (!p || typeof p !== "object") return null;
  // v2 carries the chosen requirement in accepted. In v1 the paywall compares only the scheme and the network: what else
  // the payload says ("accepted", an asset, an amount) is the buyer's word, so a receipt repeats only what was signed.
  const v1 = p.x402Version === 1;
  const acc = v1 ? { network: p.network, payTo: p.payload?.authorization?.to } : p.accepted || p;
  const out = { network: acc.network ?? null, asset: acc.asset ?? null, amount: acc.amount ?? acc.maxAmountRequired ?? null, pay_to: acc.payTo ?? null };
  const auth = p.payload && p.payload.authorization;
  const tx = p.payload && p.payload.transaction;
  if (auth && auth.from && auth.nonce) return { ...out, amount: auth.value ?? out.amount, payer: auth.from, nonce: auth.nonce, proof: "eip3009" };
  if (typeof tx === "string") return { ...out, payer: svmPayer(tx), transaction_sha256: sha256(tx), proof: "svm-transaction" };
  return out.network && !v1 ? out : null;
}

// The decoded payment payload from the request headers (base64 or base64url JSON).
export function paymentFromHeaders(headers) {
  const raw = headers["payment-signature"] || headers["x-payment"];
  if (!raw) return null;
  try {
    return paymentOf(JSON.parse(Buffer.from(String(raw), "base64").toString("utf8")));
  } catch {
    return null;
  }
}

// Signer certificates: the owner's payout wallet (AUTHORITY, the payTo of
// every payment) authorises a signing key once, with a personal_sign over a
// short readable message (certMessage). RECEIPT_SIGNER_CERT holds
// "YYYY-MM-DD:0x<signature>"; it is checked at startup and carried inside
// every receipt, so a client that pins only the payout wallet can verify
// receipts from a rotated key offline, with no package release. A wrong or
// missing certificate is simply left out (the pinned signer lists still work).
export const AUTHORITY = "0x6B0F4651eD42893ab58139938175E4a69f175F25";
export const SERVICE = "presign-guard";

export function certMessage({ service, signer, valid_from }) {
  return `fizzl receipt signer\nservice: ${service}\nsigner: ${signer}\nvalid_from: ${valid_from}`;
}

export async function certValid(cert, { authority = AUTHORITY, service } = {}) {
  try {
    if (!cert || (service && cert.service !== service)) return false;
    if (String(cert.authority).toLowerCase() !== authority.toLowerCase()) return false;
    const recovered = await recoverMessageAddress({ message: certMessage(cert), signature: cert.signature });
    return recovered.toLowerCase() === authority.toLowerCase();
  } catch {
    return false;
  }
}

export async function loadCert(env, service, signer) {
  const raw = String(env.RECEIPT_SIGNER_CERT || "").trim();
  if (!raw) return null;
  const m = /^(\d{4}-\d{2}-\d{2}):(0x[0-9a-fA-F]{130})$/.exec(raw);
  const authority = isAddress(String(env.RECEIPT_AUTHORITY || "")) ? getAddress(env.RECEIPT_AUTHORITY) : AUTHORITY;
  const cert = m && { service, signer, valid_from: m[1], authority, signature: m[2] };
  if (!cert || !(await certValid(cert, { authority, service }))) {
    console.warn(`RECEIPT_SIGNER_CERT ignored: not a valid certificate by ${authority} for ${service} signer ${signer}`);
    return null;
  }
  return cert;
}

// Older signer addresses stay published so old receipts still verify:
// RECEIPT_RETIRED_SIGNERS="0xabc…:2026-09-27/2026-12-01,0xdef…:…/…".
function retiredSigners(env) {
  return String(env.RECEIPT_RETIRED_SIGNERS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
    .map((entry) => {
      const [address, range = ""] = entry.split(":");
      const [valid_from = null, valid_until = null] = range.split("/");
      return isAddress(address) ? { address: getAddress(address), valid_from, valid_until } : null;
    })
    .filter(Boolean);
}

// pq: the ML-DSA-65 cosigner (src/pq-cosign.js, PQ_SIGNER_SEED); a receipt gets receipt.pq_cosignature only when the
// caller asks for it (sign(..., { pq: true })).
export function createSigner(env = process.env, { pq: pqSigner = createPqSigner(env, { label: "presign-guard" }) } = {}) {
  const secret = String(env.RECEIPT_SIGNER_SECRET || "").trim();
  if (secret.length < 32) return null; // unset (or too short to be a real secret): no signing
  const account = privateKeyToAccount(keccak256(stringToBytes(`presign-guard receipt signer v1:${secret}`)));
  const retired = retiredSigners(env);
  const certificate = loadCert(env, SERVICE, account.address);
  return {
    address: account.address,
    certificate: () => certificate,
    signers: [{ address: account.address, status: "current", valid_from: env.RECEIPT_SIGNER_SINCE || null, valid_until: null }, ...retired.map((r) => ({ ...r, status: "retired" }))],
    // Returns the body with a signed receipt added; the verdict fields are untouched. requestId: one the route already
    // put in its answer (the share link of POST /v1/token/verdict names it); a fresh one otherwise.
    pq: pqSigner || null,
    async sign(body, { route, input, payment = null, requestId = null, pq = false }) {
      const cert = await certificate;
      // A transaction check is bound to the exact transaction and valid only for a short time (see binding.js).
      const binding = /(^POST \/v1\/check(\/explain)?$)|(^mcp presign_check(_explain)?$)/.test(route) ? bindingFor(input) : null;
      const receipt = {
        request_id: typeof requestId === "string" && UUID.test(requestId) ? requestId : randomUUID(),
        route,
        input_sha256: inputHash(route, input),
        ...(binding && { binding }),
        ...(payment && { payment }),
        ...(cert && { cert }),
        signed_at: new Date().toISOString(),
        signer: account.address,
        algorithm: "eip191-canonical-json-v1",
      };
      const message = canonicalJson({ ...body, receipt });
      const signature = await account.signMessage({ message });
      // The PQ cosignature binds the same bytes: SHA-256 of the message the EIP-191 signature covers.
      const pqCosignature = pq && pqSigner ? pqSigner.cosign(sha256(message)) : null;
      return { ...body, receipt: { ...receipt, signature, ...(pqCosignature && { pq_cosignature: pqCosignature }) } };
    },
    // EIP-191 personal_sign over a text by the same key: the share links of POST /v1/token/verdict (src/token-share.js),
    // which carry their own prefix so a share signature never reads as a receipt.
    signText(text) {
      return account.signMessage({ message: text });
    },
  };
}

// Checks a signed body: the signature recovers to receipt.signer, and (with a
// signer list) that address is one of ours. Optionally checks the input hash.
// pqKeyIds: the published PQ key ids (SHA-256 of the public key); when given, a cosignature by another key fails.
export async function verifyReceipt(body, { signers = [], route, input, authority = AUTHORITY, service = SERVICE, pqKeyIds = null, now = Date.now() } = {}) {
  const r = body && body.receipt;
  if (!r || typeof r.signature !== "string") return { valid: false, reason: "no receipt.signature in the body" };
  // pq_cosignature is added after the EIP-191 signature, so it is not part of the signed message.
  const { signature, pq_cosignature: pqCosignature, ...rest } = r;
  const message = canonicalJson({ ...body, receipt: rest });
  let recovered;
  try {
    recovered = await recoverMessageAddress({ message, signature });
  } catch (err) {
    return { valid: false, reason: `signature does not parse: ${err.message}` };
  }
  if (!r.signer || recovered.toLowerCase() !== String(r.signer).toLowerCase()) {
    return { valid: false, reason: "signature does not match receipt.signer: the body or receipt was changed", recovered };
  }
  let known = signers.find((s) => s.address.toLowerCase() === recovered.toLowerCase());
  // A rotated key the authority certified counts as ours too (for signatures made on or after valid_from).
  if (!known && r.cert && String(r.cert.signer).toLowerCase() === recovered.toLowerCase()
    && String(r.signed_at).slice(0, 10) >= r.cert.valid_from && (await certValid(r.cert, { authority, service }))) {
    known = { address: recovered, status: "certified" };
  }
  const out = { valid: true, signer: recovered, known_signer: signers.length || r.cert ? Boolean(known) : null, signer_status: known ? known.status : null };
  // Ours, and still the verdict to sign on? A transaction check says until when (src/binding.js).
  if (r.binding) out.binding = { valid_until: r.binding.valid_until ?? null, expired: !(now < Date.parse(r.binding.valid_until)) };
  if (route !== undefined && input !== undefined) out.input_matches = inputHash(route, input) === r.input_sha256;
  if ((signers.length || r.cert) && !known) return { ...out, valid: false, reason: "signed, but not by a presign-guard signer" };
  if (out.input_matches === false) return { ...out, valid: false, reason: "signed, but for a different request input" };
  // Present means checked, fail-closed (Agent OS pq-hybrid-v1): a receipt with a broken cosignature is not valid.
  if (pqCosignature !== undefined) {
    const pq = verifyPqCosignature(pqCosignature, sha256(message), { trustedKeyIds: pqKeyIds });
    out.pq_cosignature = pq;
    if (!pq.valid) return { ...out, valid: false, reason: `the post-quantum cosignature failed: ${pq.code} (${pq.reason})` };
  }
  return out;
}

// Express: sign 200 JSON answers on the paid routes. Runs after the paywall, so
// only paid (or free-in-test) answers get here; errors stay unsigned.
export function signPaidResponses(signer, paidRoutes) {
  const paid = new Set(paidRoutes);
  return (req, res, next) => {
    const route = `${req.method} ${req.path}`;
    if (!signer || !paid.has(route)) return next();
    const json = res.json.bind(res);
    res.json = (body) => {
      if (res.statusCode !== 200 || !body || typeof body !== "object" || Array.isArray(body)) return json(body);
      // ?pq=1 asks for the post-quantum cosignature; it is not part of the request input.
      const { pq: _pq, ...query } = req.query || {};
      const input = req.method === "GET" ? query : req.body;
      // A call paid from credits, the vault, a partner key or over MPP skips the paywall, so a payment header sent along was
      // never verified.
      const payment = req.fizzlCredits || req.fizzlInternal || req.mppPaid ? null : paymentFromHeaders(req.headers);
      signer.sign(body, { route, input, payment, requestId: res.locals.receiptRequestId, pq: wantsPq(req) }).then(json, (err) => {
        console.warn(`receipt signing failed on ${route}: ${err.message}`);
        json(body); // an unsigned verdict beats no verdict
      });
      return res;
    };
    next();
  };
}
