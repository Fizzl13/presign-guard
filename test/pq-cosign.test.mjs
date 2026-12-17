// Post-quantum cosignatures on verdict receipts (src/pq-cosign.js, src/receipt.js): opt-in, both signatures checked,
// fail-closed, and the same bytes as x402-doctor (the shared vectors in test/vectors/pq-receipt-v1.json).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import express from "express";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { createSigner, verifyReceipt, signPaidResponses, canonicalJson, sha256, inputHash } from "../src/receipt.js";
import { createPqSigner, verifyPqCosignature, wantsPq, DOMAIN_PREFIX } from "../src/pq-cosign.js";

const vectors = JSON.parse(readFileSync(new URL("./vectors/pq-receipt-v1.json", import.meta.url), "utf8"));
const SECRET = "test-secret-that-is-long-enough-0123456789";
const SEED = "a1".repeat(32);
const ROUTE = "GET /v1/test";
const INPUT = { address: "0x000000000000000000000000000000000000dEaD" };

test("no PQ_SIGNER_SEED, or a bad one: no PQ signer; presign-guard and x402-doctor get different keys from one seed", () => {
  assert.equal(createPqSigner({}), null);
  assert.equal(createPqSigner({ PQ_SIGNER_SEED: "abc" }), null);
  const pg = createPqSigner({ PQ_SIGNER_SEED: SEED });
  assert.equal(pg.publicKeyBase64Url, createPqSigner({ PQ_SIGNER_SEED: SEED }).publicKeyBase64Url, "stable");
  assert.notEqual(pg.publicKeyBase64Url, createPqSigner({ PQ_SIGNER_SEED: SEED }, { label: "x402-doctor" }).publicKeyBase64Url);
  assert.equal(createSigner({ RECEIPT_SIGNER_SECRET: SECRET, PQ_SIGNER_SEED: SEED }).pq.keyId, pg.keyId, "the receipt signer uses the presign-guard label");
});

test("opt-in: without the ask a receipt is as before; with it, an ML-DSA-65 cosignature over the EIP-191 message", async () => {
  const signer = createSigner({ RECEIPT_SIGNER_SECRET: SECRET, PQ_SIGNER_SEED: SEED });
  const plain = await signer.sign({ verdict: "green" }, { route: ROUTE, input: INPUT });
  assert.equal(plain.receipt.pq_cosignature, undefined);
  const signed = await signer.sign({ verdict: "green" }, { route: ROUTE, input: INPUT, pq: true });
  const c = signed.receipt.pq_cosignature;
  assert.equal(c.algorithm, "ML-DSA-65");
  assert.equal(c.domainPrefix, DOMAIN_PREFIX);
  const { signature: _s, pq_cosignature: _c, ...rest } = signed.receipt;
  assert.equal(c.classicalPayloadDigest, sha256(canonicalJson({ verdict: "green", receipt: rest })));
  assert.ok(ml_dsa65.verify(Buffer.from(c.signatureBase64Url, "base64url"), Buffer.from(`${DOMAIN_PREFIX}${c.classicalPayloadDigest}`), Buffer.from(c.publicKeyBase64Url, "base64url")));
  const v = await verifyReceipt(signed, { signers: signer.signers, route: ROUTE, input: INPUT, pqKeyIds: [signer.pq.keyId] });
  assert.equal(v.valid, true);
  assert.deepEqual(v.pq_cosignature, { valid: true, algorithm: "ML-DSA-65", key_id: signer.pq.keyId });
  assert.equal((await verifyReceipt(plain, { signers: signer.signers })).pq_cosignature, undefined);
  const noSeed = createSigner({ RECEIPT_SIGNER_SECRET: SECRET });
  assert.equal(noSeed.pq, null);
  assert.equal((await noSeed.sign({ verdict: "green" }, { route: ROUTE, input: INPUT, pq: true })).receipt.pq_cosignature, undefined);
});

test("fail-closed: a broken PQ signature, a transplanted cosignature or an unknown key is not valid", async () => {
  const signer = createSigner({ RECEIPT_SIGNER_SECRET: SECRET, PQ_SIGNER_SEED: SEED });
  const a = await signer.sign({ verdict: "green" }, { route: ROUTE, input: INPUT, pq: true });
  const b = await signer.sign({ verdict: "red" }, { route: ROUTE, input: INPUT, pq: true });
  const opts = { signers: signer.signers, pqKeyIds: [signer.pq.keyId] };
  assert.match((await verifyReceipt({ ...a, verdict: "red" }, opts)).reason, /signature does not match/);
  const sig = Buffer.from(a.receipt.pq_cosignature.signatureBase64Url, "base64url");
  sig[100] ^= 1;
  const broken = { ...a, receipt: { ...a.receipt, pq_cosignature: { ...a.receipt.pq_cosignature, signatureBase64Url: sig.toString("base64url") } } };
  assert.match((await verifyReceipt(broken, opts)).reason, /PQ_COSIGNATURE_INVALID/);
  const moved = { ...a, receipt: { ...a.receipt, pq_cosignature: b.receipt.pq_cosignature } };
  assert.match((await verifyReceipt(moved, opts)).reason, /PQ_DIGEST_BINDING_MISMATCH/);
  const { signature: _s, pq_cosignature: _c, ...rest } = a.receipt;
  const other = createPqSigner({ PQ_SIGNER_SEED: "b2".repeat(32) });
  const foreign = { ...a, receipt: { ...a.receipt, pq_cosignature: other.cosign(sha256(canonicalJson({ verdict: "green", receipt: rest }))) } };
  assert.match((await verifyReceipt(foreign, opts)).reason, /UNTRUSTED_PQ_SIGNER/);
  assert.equal(verifyPqCosignature(null, "aa").code, "PQ_COSIGNATURE_INVALID");
});

test("the opt-in: header X-Fizzl-PQ or ?pq=1; pq is not part of the signed request input", async () => {
  assert.equal(wantsPq({ headers: { "x-fizzl-pq": "1" }, query: {} }), true);
  assert.equal(wantsPq({ headers: {}, query: { pq: "1" } }), true);
  assert.equal(wantsPq({ headers: {}, query: {} }), false);
  const signer = createSigner({ RECEIPT_SIGNER_SECRET: SECRET, PQ_SIGNER_SEED: SEED });
  const app = express();
  app.use(signPaidResponses(signer, [ROUTE]));
  app.get("/v1/test", (_req, res) => res.json({ verdict: "green" }));
  const s = app.listen(0);
  const base = `http://127.0.0.1:${s.address().port}/v1/test?address=${INPUT.address}`;
  try {
    assert.equal((await (await fetch(base)).json()).receipt.pq_cosignature, undefined);
    const viaQuery = await (await fetch(`${base}&pq=1`)).json();
    assert.ok(viaQuery.receipt.pq_cosignature);
    assert.equal(viaQuery.receipt.input_sha256, inputHash(ROUTE, INPUT), "pq=1 left out of the input");
    const viaHeader = await (await fetch(base, { headers: { "x-fizzl-pq": "1" } })).json();
    assert.equal((await verifyReceipt(viaHeader, { signers: signer.signers, route: ROUTE, input: INPUT, pqKeyIds: [signer.pq.keyId] })).valid, true);
  } finally { s.close(); }
});

test("the shared vectors (made by x402-doctor scripts/pq-vectors.js): same key, same deterministic signature, they verify", async () => {
  const doctorKey = createPqSigner({ PQ_SIGNER_SEED: vectors.test_seed_hex }, { label: "x402-doctor" });
  assert.equal(doctorKey.publicKeyBase64Url, vectors.public_key_base64url);
  assert.equal(doctorKey.keyId, vectors.key_id);
  const c = vectors.response.receipt.pq_cosignature;
  assert.deepEqual(doctorKey.cosign(vectors.payload_digest, { signedAt: c.signedAt, deterministic: true }), c);
  assert.equal(sha256(vectors.classical_message), vectors.payload_digest);
  assert.equal(verifyPqCosignature(c, vectors.payload_digest, { trustedKeyIds: [vectors.key_id] }).valid, true);
  assert.equal(verifyPqCosignature(vectors.negative[0].pq_cosignature, vectors.payload_digest).code, vectors.negative[0].expect);
  const v = await verifyReceipt(vectors.response, { pqKeyIds: [vectors.key_id] });
  assert.equal(v.valid, true);
  assert.equal(v.signer, vectors.expected.classical_signer);
  const changed = { ...vectors.response, ...vectors.negative[1].change };
  assert.match((await verifyReceipt(changed, { pqKeyIds: [vectors.key_id] })).reason, /signature does not match/);
});
