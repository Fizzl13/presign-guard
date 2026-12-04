// x402 on Solana, payer side (src/solana-x402.js): every leg of an "exact" payment, splits included (x402
// scheme_exact_svm §5, @x402/svm 2.33.0), against the transaction about to be signed.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as k from "@solana/kit";
import { parseSolanaRequest } from "../src/solana-tx.js";
import { parseSolanaRequirements, solanaX402Reasons, paymentLegs } from "../src/solana-x402.js";
import { parseRequest } from "../src/presign-guard.js";

const W = "5tzFkiKscXHK5ZXCGbXZxdw7gTjjD1mBwuoFbhUvuAi9"; // the agent's wallet
const SELLER = "ATWJ82T8nRdQwZnaysB68N5EpaSvLRsQP4h6eWmaJBH9";
const SPLIT = "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM";
const EVIL = "HDp3B6rtQV5X9FmMgCLabGkkk4Lfzm1ncraeLFoQEV4a";
const USDC = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
const OTHER_MINT = "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB";
const TOKEN = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const ATA_PROGRAM = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";
const SYSTEM = "11111111111111111111111111111111";
const R = k.AccountRole;
const A = (a, role) => ({ address: k.address(a), role });

async function ata(owner, mint = USDC) {
  const enc = k.getAddressEncoder();
  const [pda] = await k.getProgramDerivedAddress({ programAddress: k.address(ATA_PROGRAM), seeds: [enc.encode(k.address(owner)), enc.encode(k.address(TOKEN)), enc.encode(k.address(mint))] });
  return String(pda);
}
const MY_ATA = await ata(W);
function transferChecked(amount, toAta, mint = USDC) {
  const d = new Uint8Array(10); d[0] = 12; new DataView(d.buffer).setBigUint64(1, amount, true); d[9] = 6;
  return { programAddress: k.address(TOKEN), data: d, accounts: [A(MY_ATA, R.WRITABLE), A(mint, R.READONLY), A(toAta, R.WRITABLE), A(W, R.READONLY_SIGNER)] };
}
function tx(ixs) {
  let m = k.createTransactionMessage({ version: 0 });
  m = k.setTransactionMessageFeePayer(k.address(W), m);
  m = k.setTransactionMessageLifetimeUsingBlockhash({ blockhash: SYSTEM, lastValidBlockHeight: 0n }, m);
  for (const ix of ixs) m = k.appendTransactionMessageInstruction(ix, m);
  return k.getBase64EncodedWireTransaction(k.compileTransaction(m));
}
const accepted = (amount, splits) => ({ scheme: "exact", network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", amount, asset: USDC, payTo: SELLER, maxTimeoutSeconds: 60, extra: { feePayer: EVIL, ...(splits && { splits }) } });
const check = async (ixs, acc) => solanaX402Reasons(parseSolanaRequest({ transaction: tx(ixs), from: W }), parseSolanaRequirements({ accepted: acc }));
const codes = (rs) => rs.map((r) => `${r.code}:${r.severity}`);

test("a plain payment that pays exactly payTo matches", async () => {
  const rs = await check([transferChecked(10000n, await ata(SELLER))], accepted("10000"));
  assert.deepEqual(codes(rs), ["X402_REQUIREMENTS_MATCH:info"]);
});

test("splits: every leg paid at its own token account matches, with the recipients listed", async () => {
  const acc = accepted("10000", [{ payTo: SPLIT, amount: "1000" }]);
  const rs = await check([transferChecked(9000n, await ata(SELLER)), transferChecked(1000n, await ata(SPLIT))], acc);
  assert.deepEqual(codes(rs), ["X402_SPLITS:info", "X402_REQUIREMENTS_MATCH:info"]);
  assert.deepEqual(rs[0].details.recipients.map((r) => [r.address, r.amount]), [[SELLER, "9000"], [SPLIT, "1000"]]);
});

test("splits: a transfer to someone the 402 doesn't name, or more than a leg asks, is red", async () => {
  const acc = accepted("10000", [{ payTo: SPLIT, amount: "1000" }]);
  let rs = await check([transferChecked(9000n, await ata(SELLER)), transferChecked(1000n, await ata(SPLIT)), transferChecked(500n, await ata(EVIL))], acc);
  assert.ok(codes(rs).includes("X402_RECIPIENT_MISMATCH:red"));
  assert.ok(!codes(rs).includes("X402_REQUIREMENTS_MATCH:info"));
  rs = await check([transferChecked(9000n, await ata(SELLER)), transferChecked(5000n, await ata(SPLIT))], acc);
  assert.ok(codes(rs).includes("X402_AMOUNT_ABOVE_REQUIRED:red"));
});

test("splits: a missing split leg or too little is orange (the facilitator refuses it); another mint is red", async () => {
  const acc = accepted("10000", [{ payTo: SPLIT, amount: "1000" }]);
  let rs = await check([transferChecked(9000n, await ata(SELLER))], acc);
  assert.ok(codes(rs).includes("X402_SPLIT_LEG_MISSING:orange"));
  rs = await check([transferChecked(9000n, await ata(SELLER)), transferChecked(10n, await ata(SPLIT))], acc);
  assert.ok(codes(rs).includes("X402_AMOUNT_BELOW_REQUIRED:orange"));
  rs = await check([transferChecked(10000n, await ata(SELLER, OTHER_MINT), OTHER_MINT)], accepted("10000"));
  assert.ok(codes(rs).includes("X402_ASSET_MISMATCH:red"));
});

test("splits: most of the money past payTo is orange; broken split rules are orange, never a match", async () => {
  let acc = accepted("10000", [{ payTo: SPLIT, amount: "8000" }]);
  let rs = await check([transferChecked(2000n, await ata(SELLER)), transferChecked(8000n, await ata(SPLIT))], acc);
  assert.ok(codes(rs).includes("X402_SPLIT_MAJORITY:orange"));
  acc = accepted("10000", [{ payTo: SELLER, amount: "1" }]);
  rs = await check([transferChecked(10000n, await ata(SELLER))], acc);
  assert.deepEqual(codes(rs), ["X402_SPLITS_INVALID:orange"]);
  assert.equal(paymentLegs(parseSolanaRequirements(accepted("10", [{ payTo: SPLIT, amount: "10" }]))).error, "the splits take the whole amount or more, so nothing is left for payTo");
});

test("the seller's network must be Solana mainnet; parseRequest takes x402 with a Solana transaction", async () => {
  const rs = await check([transferChecked(10000n, await ata(SELLER))], { ...accepted("10000"), network: "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1" });
  assert.ok(codes(rs).includes("X402_NETWORK_MISMATCH:red"));
  const req = parseRequest({ type: "solana", transaction: tx([transferChecked(10000n, await ata(SELLER))]), from: W, x402: { accepted: accepted("10000") } });
  assert.equal(req.x402.payTo, SELLER);
  assert.throws(() => parseRequest({ type: "solana", transaction: tx([]), x402: { accepted: { ...accepted("10000"), payTo: "0xabc" } } }), /payTo must be a Solana address/);
});
