// Solana v1 and v2 transactions (SIMD-0385, SIMD-0759): v1 is live on mainnet; v2 runs on Anza's post-quantum test
// cluster Edgenet.
// v1 (VersionByte 129) is the larger, simpler encoding: header, config mask, lifetime, addresses, config values,
// instruction headers and payloads, then 64-byte Ed25519 signatures. v2 (VersionByte 130) replaces the signatures with
// typed signatures: a scheme byte (0x00 Ed25519, 0x01 ML-DSA-44), then for ML-DSA-44 a bump, the 1,312-byte public key
// and the 2,420-byte signature. An ML-DSA-44 signer's address is a System Program derived address of
// ("typed-signer", scheme, sha256(public key), bump), so it commits to the key, and the key signs the message (the bytes
// before the signatures) with that address as the FIPS 204 context. v1 is live on mainnet (SIMD-0385, Activated, up to
// 4,096 bytes); v2 is not: SIMD-0759 is at "Idea", mainnet refuses VersionByte 130, and only test clusters such as
// Edgenet (up to 8,192 bytes) run it. All of this is offline: bytes, hashes and ML-DSA verification.
import { createHash } from "node:crypto";
import { address, getAddressDecoder, getAddressEncoder, isOffCurveAddress } from "@solana/kit";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";

export const VERSION_V1 = 129;
export const VERSION_V2 = 130;
export const MAX_V1_BYTES = 4096; // SIMD-0385, mainnet
export const MAX_V2_BYTES = 8192; // Edgenet's limit (SIMD-0742)
const MAX_SIGNATURES = 12; // SIMD-0385
// Edgenet's genesis hash wnK3YuJPu95kQmNkCsSNZVphQBANPDxqXVrwBQndFWk, as a CAIP-2 chain id (first 32 characters).
export const EDGENET = "solana:wnK3YuJPu95kQmNkCsSNZVphQBANPDxq";
export const EDGENET_RPC_URL = "https://edgenet.solana.com";

const SYSTEM_PROGRAM_ID = new Uint8Array(32);
const SCHEMES = {
  0: { name: "ed25519", bump: 0, pk: 0, sig: 64 },
  1: { name: "ml-dsa-44", bump: 1, pk: 1312, sig: 2420 },
};

export class SolanaV2Error extends Error {}

const sha256 = (...parts) => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return new Uint8Array(h.digest());
};
const addr = (bytes) => getAddressDecoder().decode(bytes);

export const isV1OrV2 = (bytes) => bytes.length > 0 && (bytes[0] === VERSION_V1 || bytes[0] === VERSION_V2);

// The typed signer address of a non-Ed25519 scheme (SIMD-0759 "Typed signer addresses"), and whether it is off-curve
// (it must be: an on-curve one fails verification).
export function typedSignerAddress(scheme, publicKey, bump) {
  const bytes = sha256(Buffer.from("typed-signer"), Uint8Array.of(scheme), sha256(publicKey), Uint8Array.of(bump), SYSTEM_PROGRAM_ID, Buffer.from("ProgramDerivedAddress"));
  const a = addr(bytes);
  return { address: a, offCurve: isOffCurveAddress(address(a)) };
}

// Decode a v1 or v2 wire transaction. Throws SolanaV2Error when the bytes don't follow the format.
export function decodeV1V2(bytes) {
  let o = 0;
  const need = (n, what) => { if (o + n > bytes.length) throw new SolanaV2Error(`transaction ends inside ${what}`); };
  const u8 = (what) => { need(1, what); return bytes[o++]; };
  const take = (n, what) => { need(n, what); const s = bytes.subarray(o, o + n); o += n; return s; };
  const version = u8("the version byte");
  if (version !== VERSION_V1 && version !== VERSION_V2) throw new SolanaV2Error("not a v1 or v2 transaction");
  const numSignerAccounts = u8("the header");
  const numReadonlySignerAccounts = u8("the header");
  const numReadonlyNonSignerAccounts = u8("the header");
  if (bytes.length > (version === VERSION_V1 ? MAX_V1_BYTES : MAX_V2_BYTES)) throw new SolanaV2Error(`a v${version === VERSION_V1 ? 1 : 2} transaction is at most ${version === VERSION_V1 ? "4,096" : "8,192"} bytes`);
  if (numSignerAccounts < 1 || numReadonlySignerAccounts >= numSignerAccounts) throw new SolanaV2Error("header: the fee payer must be a writable signer");
  if (numSignerAccounts > MAX_SIGNATURES) throw new SolanaV2Error("more than 12 signatures");
  need(4, "the config mask");
  const configMask = new DataView(bytes.buffer, bytes.byteOffset + o, 4).getUint32(0, true); o += 4;
  const lifetime = addr(take(32, "the lifetime specifier"));
  const numInstructions = u8("the instruction count");
  const numAddresses = u8("the address count");
  if (numInstructions > 64 || numAddresses > 64) throw new SolanaV2Error("more than 64 instructions or addresses");
  if (numAddresses < numSignerAccounts + numReadonlyNonSignerAccounts) throw new SolanaV2Error("fewer addresses than the header names");
  const keys = [];
  for (let i = 0; i < numAddresses; i++) keys.push(addr(take(32, "the addresses")));
  if (new Set(keys).size !== keys.length) throw new SolanaV2Error("an address appears twice");
  // SIMD-0385: bits 0-1 the priority fee (both or neither), 2 compute units, 3 loaded data size, 4 heap size. Bits
  // past 4 are refused by choice (the spec keeps them for future fields): a field we cannot read is not judged.
  if (configMask & ~0x1f) throw new SolanaV2Error("unknown config mask bits (a field this check does not know yet)");
  if ((configMask & 3) === 1 || (configMask & 3) === 2) throw new SolanaV2Error("the priority fee needs both config bits 0 and 1");
  let popcount = 0;
  for (let m = configMask; m; m &= m - 1) popcount++;
  const configValues = [];
  for (let i = 0; i < popcount; i++) {
    const v = take(4, "the config values");
    configValues.push((v[0] | (v[1] << 8) | (v[2] << 16) | (v[3] << 24)) >>> 0); // unsigned u32
  }
  // The priority fee in total lamports (u64 from the first two values), charged even when the transaction fails.
  const priorityFee = (configMask & 3) === 3 ? BigInt(configValues[0]) + (BigInt(configValues[1]) << 32n) : 0n;
  if (configMask & 16) {
    let at = 0;
    for (let m = configMask & 15; m; m &= m - 1) at++;
    const heap = configValues[at];
    if (heap % 1024 !== 0 || heap < 32 * 1024 || heap > 256 * 1024) throw new SolanaV2Error("requested heap size must be a multiple of 1 KiB from 32 to 256 KiB");
  }
  const headers = [];
  for (let i = 0; i < numInstructions; i++) {
    const h = take(4, "the instruction headers");
    headers.push({ programIndex: h[0], numAccounts: h[1], dataLength: h[2] | (h[3] << 8) });
  }
  const instructions = headers.map((h) => {
    const indices = [...take(h.numAccounts, "an instruction's accounts")];
    const data = new Uint8Array(take(h.dataLength, "an instruction's data"));
    if (h.programIndex >= numAddresses || indices.some((i) => i >= numAddresses)) throw new SolanaV2Error("an instruction names an address that isn't there");
    return { program: keys[h.programIndex], accounts: indices.map((i) => keys[i]), data };
  });
  const messageBytes = bytes.subarray(0, o);
  const signatures = [];
  for (let i = 0; i < numSignerAccounts; i++) {
    if (version === VERSION_V1) { signatures.push({ index: i, scheme: "ed25519", signature: take(64, "the signatures") }); continue; }
    const id = u8("a typed signature");
    const s = SCHEMES[id];
    if (!s) throw new SolanaV2Error(`typed signature ${i} has unknown scheme 0x${id.toString(16).padStart(2, "0")}`);
    const bump = s.bump ? u8("a typed signature's bump") : null;
    const publicKey = s.pk ? new Uint8Array(take(s.pk, "a typed signature's public key")) : null;
    signatures.push({ index: i, scheme: s.name, schemeId: id, bump, publicKey, signature: new Uint8Array(take(s.sig, "a typed signature")) });
  }
  if (o !== bytes.length) throw new SolanaV2Error("bytes after the signatures");
  return {
    version: version === VERSION_V1 ? 1 : 2,
    header: { numSignerAccounts, numReadonlySignerAccounts, numReadonlyNonSignerAccounts },
    configMask, configValues, priorityFee, lifetime, keys, instructions, messageBytes, signatures,
  };
}

// Each signer of a v2 transaction checked as a validator would (SIMD-0759 "Signature verification"), apart from
// Ed25519: an ML-DSA-44 signer's address must be the one derived from its key and bump, off-curve, and a signature
// that is present must verify over the message with the address as context. An all-zero signature is "not signed yet"
// (the wallet signs after this check). Ed25519 signatures are not checked here.
export function typedSigners(tx) {
  return tx.signatures.filter((s) => s.scheme !== "ed25519").map((s) => {
    const signer = tx.keys[s.index];
    const derived = typedSignerAddress(s.schemeId, s.publicKey, s.bump);
    const addressMatches = derived.address === signer && derived.offCurve;
    const signed = s.signature.some((b) => b !== 0);
    let valid = null;
    if (signed && addressMatches) {
      try { valid = ml_dsa44.verify(s.signature, tx.messageBytes, s.publicKey, { context: new Uint8Array(getAddressEncoder().encode(address(signer))) }); } catch { valid = false; }
    }
    return { index: s.index, signer, scheme: s.scheme, bump: s.bump, derivedAddress: derived.address, offCurve: derived.offCurve, addressMatches, signed, valid, feePayer: s.index === 0 };
  });
}

