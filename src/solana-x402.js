// x402 on Solana, payer side: before an agent signs a Solana "exact" payment, does the transaction pay what the
// seller's 402 asked, to whom it asked, and nothing else? Since x402 scheme_exact_svm §5 (@x402/svm 2.33.0, 1 Dec
// 2026) one payment can also pay up to 8 split recipients (extra.splits), each a fixed amount, with payTo getting the
// remainder. So every leg counts: payTo's remainder and each split, at its own associated token account, in the asset
// asked. A transfer from the wallet to anyone else, or more than a leg asks, is red; a leg the transaction leaves
// out (the facilitator then refuses it) or less than a leg asks is orange. Offline apart from deriving token accounts.
import { address, getAddressEncoder, getProgramDerivedAddress } from "@solana/kit";
import { onlyEntry } from "./x402-requirements.js";

const TOKEN = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const TOKEN_2022 = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
const TOKEN_PROGRAMS = [TOKEN, TOKEN_2022];
const ASSOCIATED_TOKEN = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";
const SOLANA_MAINNET = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
const V1_MAINNET = "solana";
const BASE58 = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
const AMOUNT = /^[1-9][0-9]*$/;
const U64_MAX = (1n << 64n) - 1n;
const MAX_SPLITS = 8;
const MAX_SPLIT_MEMO_BYTES = 566;

export class SolanaX402Error extends Error {
  constructor(message) { super(message); this.status = 400; }
}

// The requirements the agent says it is paying ({ accepted: {...} } or the entry itself), kept as sent: splits are
// judged against the reference rules in paymentLegs, so a seller's broken splits become a reason, not a 400.
export function parseSolanaRequirements(raw) {
  const a = raw && typeof raw === "object" && !Array.isArray(raw) && raw.accepted && typeof raw.accepted === "object" ? raw.accepted : onlyEntry(raw);
  if (!a || typeof a !== "object" || Array.isArray(a)) throw new SolanaX402Error("x402 must be the payment requirements you are paying: { accepted: { scheme, network, amount, asset, payTo, extra } }");
  const amount = a.amount ?? a.maxAmountRequired;
  if (typeof a.payTo !== "string" || !BASE58.test(a.payTo)) throw new SolanaX402Error("x402 payTo must be a Solana address");
  if (typeof a.asset !== "string" || !BASE58.test(a.asset)) throw new SolanaX402Error("x402 asset must be the token's mint address");
  if (amount === undefined || !AMOUNT.test(String(amount))) throw new SolanaX402Error("x402 amount must be a positive integer in the token's smallest unit");
  return {
    scheme: typeof a.scheme === "string" ? a.scheme.slice(0, 32) : undefined,
    network: typeof a.network === "string" ? a.network.slice(0, 64) : undefined,
    amount: String(amount),
    asset: a.asset,
    payTo: a.payTo,
    extra: a.extra && typeof a.extra === "object" && !Array.isArray(a.extra) ? a.extra : {},
  };
}

// The legs of the payment, as the reference implementation (parsePaymentLegs) reads them: payTo's remainder first,
// then one per split. Returns { legs } or { error } when a split rule is broken (every facilitator refuses then).
export function paymentLegs(x) {
  const raw = x.extra.splits ?? [];
  const fail = (error) => ({ error });
  if (!Array.isArray(raw)) return fail("extra.splits must be an array");
  if (raw.length > MAX_SPLITS) return fail(`extra.splits allows at most ${MAX_SPLITS}`);
  const total = BigInt(x.amount);
  if (total > U64_MAX) return fail("amount exceeds u64");
  const seen = new Set([x.payTo]);
  const legs = [];
  let splitTotal = 0n;
  for (const [i, s] of raw.entries()) {
    const f = `extra.splits[${i}]`;
    if (!s || typeof s !== "object") return fail(`${f} must be an object`);
    if (typeof s.payTo !== "string" || !BASE58.test(s.payTo)) return fail(`${f}.payTo is not a valid address`);
    if (seen.has(s.payTo)) return fail(`${f}.payTo duplicates another recipient`);
    seen.add(s.payTo);
    if (typeof s.amount !== "string" || !AMOUNT.test(s.amount) || BigInt(s.amount) > U64_MAX) return fail(`${f}.amount must be a positive integer string`);
    if (s.memo !== undefined && (typeof s.memo !== "string" || Buffer.byteLength(s.memo, "utf8") > MAX_SPLIT_MEMO_BYTES)) return fail(`${f}.memo must be a string of at most ${MAX_SPLIT_MEMO_BYTES} bytes`);
    splitTotal += BigInt(s.amount);
    legs.push({ owner: s.payTo, amount: BigInt(s.amount), primary: false });
  }
  if (splitTotal >= total) return fail("the splits take the whole amount or more, so nothing is left for payTo");
  return { legs: [{ owner: x.payTo, amount: total - splitTotal, primary: true }, ...legs] };
}

async function ata(owner, tokenProgram, mint) {
  const enc = getAddressEncoder();
  const [pda] = await getProgramDerivedAddress({ programAddress: address(ASSOCIATED_TOKEN), seeds: [enc.encode(address(owner)), enc.encode(address(tokenProgram)), enc.encode(address(mint))] });
  return String(pda);
}

const u64 = (d, o) => (d.length >= o + 8 ? new DataView(d.buffer, d.byteOffset).getBigUint64(o, true) : null);

// Programs an x402 payment uses besides the token transfer itself: compute budget, memo, creating the seller's token
// account and Lighthouse, whose instructions only assert (wallets add them).
const SYSTEM = "11111111111111111111111111111111";
const PAYMENT_PROGRAMS = new Set([...TOKEN_PROGRAMS, ASSOCIATED_TOKEN, "ComputeBudget111111111111111111111111111111", "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr", "Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo", "L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95"]);
const MPL_CORE = "CoREENxT6tW1HoK8ypY1SxRMZTcVPm7R94rH4PZNhX7d"; // its Execute (31) is unwrapped in agentExecutes
const u32 = (d, o) => (d && d.length >= o + 4 ? new DataView(d.buffer, d.byteOffset).getUint32(o, true) : null);

// A Token program Batch (255) as the instructions in it: [accounts, data length, data] each, over the accounts in
// order (wanted: how many it takes). Any other instruction is itself.
export function tokenInstructions(ix) {
  if (!TOKEN_PROGRAMS.includes(ix.program) || ix.data?.[0] !== 255) return [ix];
  const out = [];
  let at = 1, account = 0;
  while (at + 2 <= ix.data.length) {
    const n = ix.data[at], len = ix.data[at + 1];
    out.push({ program: ix.program, wanted: n, accounts: ix.accounts.slice(account, account + n), data: ix.data.subarray(at + 2, at + 2 + len) });
    at += 2 + len;
    account += n;
  }
  return out;
}
// Token instructions that move nothing by themselves, or that the general rules judge (authorities, closing).
const TOKEN_QUIET = new Set([0, 1, 2, 5, 6, 7, 9, 10, 11, 14, 16, 17, 18, 19, 20, 21, 22, 23, 24]);

// System instructions that send SOL: [who pays, who gets it, where the lamports are], as positions. CreateAccount (0),
// Transfer (2), CreateAccountWithSeed (3, the amount comes after a text), WithdrawNonceAccount (5), TransferWithSeed (11),
// CreateAccountAllowPrefund (13).
const SOL_OUT = { 0: [0, 1, 4], 2: [0, 1, 4], 3: [0, 1, null], 5: [4, 1, 4], 11: [1, 2, 4], 13: [1, 0, 4] };

// What else moves money out of the wallet in the same transaction: SOL (System transfers and new accounts it funds),
// burned tokens, and approvals that let someone else take them; and other programs the wallet's account goes into, whose effect isn't read here.
function otherOutflows(req) {
  const mine = new Set([req.wallet, ...(req.agentWallets ?? [])]);
  const ixs = [...req.instructions, ...(req.agentExecutes ?? []).map((e) => e.inner).filter(Boolean)].flatMap(tokenInstructions);
  const out = [];
  for (const ix of ixs) {
    if (ix.program === SYSTEM) {
      const op = u32(ix.data, 0);
      const [payer, to, amount] = SOL_OUT[op] ?? [];
      if (payer !== undefined && !(op === 5 && mine.has(ix.accounts[to])) && (mine.has(ix.accounts[payer]) || (op === 11 && mine.has(ix.accounts[0])))) out.push({ kind: "sol", program: ix.program, to: ix.accounts[to] ?? null, lamports: amount === null ? null : String(u64(ix.data, amount)) });
      else if (ix.accounts.some((a) => mine.has(a))) out.push({ kind: "program", program: ix.program, to: null, instruction: op });
    } else if (TOKEN_PROGRAMS.includes(ix.program)) {
      const op = ix.data?.[0];
      if ((op === 8 || op === 15) && mine.has(ix.accounts[2])) out.push({ kind: "burn", program: ix.program, to: null, amount: String(u64(ix.data, 1)) });
      else if (op === 4 || op === 13) { if (mine.has(ix.accounts[op === 4 ? 2 : 3])) out.push({ kind: "approve", program: ix.program, to: ix.accounts[op === 4 ? 1 : 2] ?? null, amount: String(u64(ix.data, 1)) }); }
      else if (![3, 8, 12, 15, 26].includes(op) && !TOKEN_QUIET.has(op) && ix.accounts.some((a) => mine.has(a))) out.push({ kind: "program", program: ix.program, to: null, instruction: op ?? null });
    } else if (!PAYMENT_PROGRAMS.has(ix.program) && !(ix.program === MPL_CORE && ix.data?.[0] === 31) && ix.accounts.some((a) => mine.has(a))) out.push({ kind: "program", program: ix.program, to: null });
  }
  return out;
}

// Token transfers the wallet (or an agent wallet it executes for) signs: Transfer, TransferChecked and Token-2022's
// TransferCheckedWithFee.
function walletTransfers(req) {
  const mine = new Set([req.wallet, ...(req.agentWallets ?? [])]);
  const ixs = [...req.instructions, ...(req.agentExecutes ?? []).map((e) => e.inner).filter(Boolean)].flatMap(tokenInstructions);
  const out = [];
  for (const ix of ixs) {
    if (!TOKEN_PROGRAMS.includes(ix.program)) continue;
    const op = ix.data?.[0];
    if (op === 3 && mine.has(ix.accounts[2])) out.push({ program: ix.program, destination: ix.accounts[1], mint: null, amount: u64(ix.data, 1) });
    if (op === 12 && mine.has(ix.accounts[3])) out.push({ program: ix.program, destination: ix.accounts[2], mint: ix.accounts[1], amount: u64(ix.data, 1) });
    if (op === 26 && ix.data[1] === 1 && mine.has(ix.accounts[3])) out.push({ program: ix.program, destination: ix.accounts[2], mint: ix.accounts[1], amount: u64(ix.data, 2) });
  }
  return out;
}

// The simulation against the same requirements: more of the asset asked, or any of another token, left the wallet.
export function solanaX402Simulated(sim, x) {
  if (!sim?.ok) return [];
  const left = new Map(); // mint -> base units
  for (const c of sim.changes) if (c.type === "token" && !c.signer && c.raw !== undefined) left.set(c.mint, (left.get(c.mint) ?? 0n) - BigInt(c.raw));
  const out = [];
  for (const [mint, amount] of left) {
    if (mint === x.asset && amount > BigInt(x.amount)) out.push({ code: "X402_AMOUNT_ABOVE_REQUIRED", severity: "red", subject: x.payTo, details: { reason: `the simulation takes ${amount} out of the wallet, more than the ${x.amount} the seller asked`, required: String(x.amount), paid: String(amount), simulated: true } });
    if (mint !== x.asset && amount > 0n) out.push({ code: "X402_ASSET_MISMATCH", severity: "red", subject: mint, details: { reason: `the simulation takes ${amount} of mint ${mint} out of the wallet; the seller asked for ${x.asset}`, simulated: true } });
  }
  return out;
}

// Reasons for the x402 check of a Solana transaction: { code, severity, subject, details }.
export async function solanaX402Reasons(req, x) {
  const out = [];
  const add = (code, severity, subject, details) => out.push({ code, severity, subject, details });
  // A legacy, v0 or v1 transaction is judged as mainnet; a v2 one runs only on a test cluster (Edgenet).
  const edgenet = req.cluster === "edgenet";
  const ok = edgenet ? [req.network] : [SOLANA_MAINNET, V1_MAINNET];
  if (x.network && !ok.includes(x.network)) {
    add("X402_NETWORK_MISMATCH", "red", x.payTo, { reason: `the seller asked for ${x.network}; this is a ${edgenet ? `Solana v2 transaction, which runs only on Edgenet (${req.network})` : req.version === 1 ? "Solana v1 transaction, judged as mainnet (v1 also runs on test clusters, and the transaction doesn't say which)" : "Solana mainnet transaction"}` });
  }
  if (x.scheme && x.scheme !== "exact") add("X402_SCHEME_UNEXPECTED", "orange", x.payTo, { reason: `scheme "${x.scheme}"; only "exact" is checked leg by leg` });
  const parsed = paymentLegs(x);
  if (parsed.error) {
    add("X402_SPLITS_INVALID", "orange", x.payTo, { reason: `the seller's splits break the x402 rules (${parsed.error}); every facilitator refuses this payment` });
    return out;
  }
  const legs = parsed.legs;
  const transfers = walletTransfers(req);
  // Each leg's token account, for every token program the transaction uses (classic Token or Token-2022).
  const programs = [...new Set(transfers.map((t) => t.program))];
  const accountOf = new Map(); // token account -> leg
  for (const leg of legs) for (const p of programs.length ? programs : [TOKEN]) accountOf.set(await ata(leg.owner, p, x.asset), leg);
  const paid = new Map(); // leg -> amount
  for (const t of transfers) {
    if (t.mint && t.mint !== x.asset) {
      add("X402_ASSET_MISMATCH", "red", t.destination, { reason: `pays mint ${t.mint}; the seller asked for ${x.asset}` });
      continue;
    }
    const leg = accountOf.get(t.destination);
    if (!leg) {
      add("X402_RECIPIENT_MISMATCH", "red", t.destination, { reason: "pays a token account the seller's 402 doesn't name (neither payTo nor a split recipient)", amount: t.amount === null ? null : String(t.amount) });
      continue;
    }
    paid.set(leg, (paid.get(leg) ?? 0n) + (t.amount ?? 0n));
  }
  const others = otherOutflows(req);
  const moves = others.filter((o) => o.kind !== "program");
  if (moves.length) add("X402_EXTRA_CALLS", "red", moves[0].to ?? req.wallet, { calls: moves, reason: "the transaction moves more out of the wallet, or lets someone else do so, than the payment the seller asked" });
  else if (others.length) add("X402_EXTRA_CALLS", "orange", others[0].program, { calls: others, reason: "another program runs in this payment with the wallet's account: the 402 doesn't ask for it, and what it does isn't read here" });
  for (const leg of legs) {
    const got = paid.get(leg) ?? 0n;
    const who = leg.primary ? "payTo" : "split recipient";
    if (got > leg.amount) add("X402_AMOUNT_ABOVE_REQUIRED", "red", leg.owner, { reason: `pays the ${who} ${got}, more than the ${leg.amount} the seller asked`, required: String(leg.amount), paid: String(got) });
    else if (got === 0n) add(leg.primary ? "X402_RECIPIENT_MISMATCH" : "X402_SPLIT_LEG_MISSING", leg.primary ? "red" : "orange", leg.owner, { reason: leg.primary ? "pays nothing to the seller's payTo" : `leaves out the split of ${leg.amount} the seller asked; the facilitator refuses the payment` });
    else if (got < leg.amount) add("X402_AMOUNT_BELOW_REQUIRED", "orange", leg.owner, { reason: `pays the ${who} ${got}, less than the ${leg.amount} asked; the facilitator refuses it`, required: String(leg.amount), paid: String(got) });
  }
  const splits = legs.filter((l) => !l.primary);
  if (splits.length) {
    const total = BigInt(x.amount);
    const toSplits = splits.reduce((s, l) => s + l.amount, 0n);
    const recipients = legs.map((l) => ({ address: l.owner, amount: String(l.amount), payTo: l.primary }));
    if (toSplits * 2n > total) add("X402_SPLIT_MAJORITY", "orange", x.payTo, { reason: `most of the payment (${toSplits} of ${total}) goes to split recipients, not to payTo; a check of payTo alone doesn't cover them`, recipients });
    else add("X402_SPLITS", "info", x.payTo, { reason: `one payment to ${legs.length} recipients`, recipients });
  }
  if (!out.some((r) => r.severity === "red" || r.severity === "orange" && r.code !== "X402_SPLIT_MAJORITY" && r.code !== "X402_SCHEME_UNEXPECTED")) {
    add("X402_REQUIREMENTS_MATCH", "info", x.payTo, { amount: x.amount, legs: legs.length });
  }
  return out;
}
