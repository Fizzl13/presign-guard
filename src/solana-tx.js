// Solana transactions before signing: { type: "solana", transaction: <base64 wire transaction>, from?, origin?, intent? }.
// Solana has no token approvals like EVM, so drainers go after the account itself: SetAuthority hands a token
// account to another owner, System Assign hands the wallet to a program, Approve gives a delegate the right to
// move tokens, and a durable nonce keeps a signed transaction valid until someone sends it. The instructions are
// decoded, and the transaction is simulated on the RPC (simulateTransaction, signatures not checked) to see what
// really leaves the wallet, also inside other programs: SOL and token balances, owners and delegates after.
//
// Metaplex agents (MPL Core assets with an agent identity) pay from their own wallet, the asset signer PDA, through
// Core's Execute instruction: the owner (or an execution delegate) signs an Execute that wraps an instruction the PDA
// "signs" by CPI, such as a USDC transfer for an x402 payment. The wrapped instruction is unwrapped and judged as if
// the agent's wallet signed it, and the simulation follows the agent wallet's token accounts too. Mint-and-register
// is just a Core asset; DelegateExecution (Metaplex's agent tools program) gives an executive a standing right to run
// Execute for the agent, as Metaplex's Mech does for instant x402 payments: that grant is called out.
import { answered } from "./answered.js";
import { address, getAddressEncoder, getBase64Encoder, getCompiledTransactionMessageDecoder, getProgramDerivedAddress, getTransactionDecoder } from "@solana/kit";
import { tokenInstructions } from "./solana-x402.js";
import { decodeV1V2, isV1OrV2, typedSigners, EDGENET, EDGENET_RPC_URL, MAX_V2_BYTES, SolanaV2Error } from "./solana-v2.js";

const SOLANA_RPC_URL = process.env.SOLANA_RPC_URL || "https://api.mainnet-beta.solana.com";
// v2 transactions (SIMD-0759) run only on test clusters; they are simulated on Edgenet. v1 (SIMD-0385) is mainnet's.
const SOLANA_EDGENET_RPC_URL = process.env.SOLANA_EDGENET_RPC_URL || EDGENET_RPC_URL;
export const SOLANA_MAINNET_NETWORK = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
const SYSTEM = "11111111111111111111111111111111";
const TOKEN = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const TOKEN_2022 = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
const TOKEN_PROGRAMS = new Set([TOKEN, TOKEN_2022]);
const ASSOCIATED_TOKEN = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";
const MEMO = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";
const COMPUTE_BUDGET = "ComputeBudget111111111111111111111111111111";
const MPL_CORE = "CoREENxT6tW1HoK8ypY1SxRMZTcVPm7R94rH4PZNhX7d";
const MPL_AGENT_TOOLS = "TLREGni9ZEyGC3vnPZtqUh95xQ8oPqJSvNjvB7FGK8S";
const CORE_EXECUTE_V1 = 31; // ExecuteV1: [31, u32 length, inner instruction data]
// Accounts of a token instruction the agent wallet might run, so the Execute's remaining accounts (which may start
// with an execution-delegate record) can be cut to the inner instruction's own.
const TOKEN_ACCOUNTS = { 3: 3, 4: 3, 6: 2, 9: 3, 12: 4, 13: 4 };
const U64_MAX = (1n << 64n) - 1n;
const UNLIMITED = 1n << 63n; // a delegation this large is "unlimited" in practice
const MAX_TX_CHARS = 2400; // a legacy or v0 wire transaction is at most 1,232 bytes
const MAX_V2_CHARS = Math.ceil(MAX_V2_BYTES / 3) * 4; // the longest base64 of a v2 transaction (Edgenet: 8,192 bytes)
const AUTHORITY_TYPES = ["MintTokens", "FreezeAccount", "AccountOwner", "CloseAccount"];
const BASE58 = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
const STAKE = "Stake11111111111111111111111111111111111111";
// Accounts read before and after the simulation: a transaction locks at most 64. A node that refuses that many gets
// the first ones, and the answer says the rest wasn't read.
const MAX_READ = 64;
const FALLBACK_READ = 20;
export const SOLANA_RPC_MS = 5000; // how long a check waits for the node, in all

export class SolanaValidationError extends Error {
  constructor(message) { super(message); this.status = 400; }
}

export const isSolanaRequest = (body) => Boolean(body && typeof body === "object" && body.type === "solana");

const u32 = (d, o) => (d.length >= o + 4 ? new DataView(d.buffer, d.byteOffset).getUint32(o, true) : null);
const u64 = (d, o) => (d.length >= o + 8 ? new DataView(d.buffer, d.byteOffset).getBigUint64(o, true) : null);

// The wire transaction decoded: its accounts (static ones; address-table ones are known after simulation) and
// instructions with program and account addresses.
export function parseSolanaRequest(body) {
  const raw = typeof body.transaction === "string" ? body.transaction.trim() : "";
  if (!raw || raw.length > MAX_V2_CHARS || !/^[A-Za-z0-9+/]+={0,2}$/.test(raw)) throw new SolanaValidationError("transaction must be the base64 wire transaction about to be signed (as returned by the dapp or getBase64EncodedWireTransaction)");
  const bytes = new Uint8Array(Buffer.from(raw, "base64"));
  if (isV1OrV2(bytes)) return parseV1V2Request(body, raw, bytes);
  if (raw.length > MAX_TX_CHARS || bytes.length > 1232) throw new SolanaValidationError("transaction is longer than a legacy or v0 Solana transaction can be (1,232 bytes)");
  let message;
  try {
    const tx = getTransactionDecoder().decode(getBase64Encoder().encode(raw));
    message = getCompiledTransactionMessageDecoder().decode(tx.messageBytes);
  } catch {
    throw new SolanaValidationError("transaction could not be decoded as a Solana transaction (legacy or v0)");
  }
  const keys = message.staticAccounts.map(String);
  const { numSignerAccounts, numReadonlySignerAccounts, numReadonlyNonSignerAccounts } = message.header;
  const writable = keys.filter((_, i) => (i < numSignerAccounts ? i < numSignerAccounts - numReadonlySignerAccounts : i < keys.length - numReadonlyNonSignerAccounts));
  const compiled = message.instructions.map((ix) => ({ program: ix.programAddressIndex, accounts: ix.accountIndices ?? [], data: ix.data ?? new Uint8Array() }));
  const instructions = instructionsFrom(compiled, keys);
  const lookups = (message.addressTableLookups ?? []).map((l) => ({ table: String(l.lookupTableAddress), writable: [...(l.writableIndexes ?? l.writableIndices ?? [])], readonly: [...(l.readonlyIndexes ?? l.readonlyIndices ?? [])] }));
  const from = body.from !== undefined && body.from !== null && body.from !== "" ? String(body.from) : keys[0];
  if (!BASE58.test(from)) throw new SolanaValidationError("from must be a Solana address (base58)");
  const agentExecutes = instructions.map((ix, index) => coreExecuteOf(ix, index)).filter(Boolean);
  return { transaction: raw, feePayer: keys[0], wallet: from, signers: keys.slice(0, numSignerAccounts), writable, instructions, agentExecutes, agentWallets: [...new Set(agentExecutes.map((e) => e.assetSigner).filter(Boolean))], version: message.version, fromGiven: Boolean(body.from), usesLookupTables: lookups.length > 0, ...(lookups.length && { lookups, compiled, staticKeys: keys, lookupsUnread: true }), cluster: "mainnet", network: SOLANA_MAINNET_NETWORK };
}

const instructionsFrom = (compiled, keys) => compiled.map((ix) => ({
  program: keys[ix.program] ?? null,
  accounts: [...ix.accounts].map((i) => keys[i] ?? null), // null: from an address lookup table that isn't read (yet)
  data: ix.data,
}));

// The accounts the address lookup tables bring in, read from the chain and filled in: the instructions, the writable
// accounts the simulation follows and the agent wallets. req.lookupsUnread stays true when a table can't be read.
export async function resolveLookupTables(req, opts = {}) {
  if (!req.lookups?.length) return req;
  try {
    const answer = await twice(() => rpc("getMultipleAccounts", [req.lookups.map((l) => l.table), { encoding: "jsonParsed" }], { timeoutMs: 3000, ...opts }));
    const tables = req.lookups.map((_, i) => answer?.value?.[i]?.data?.parsed?.info?.addresses);
    const pick = (field) => req.lookups.flatMap((l, i) => l[field].map((n) => tables[i]?.[n]));
    const writable = pick("writable"), readonly = pick("readonly");
    if ([...writable, ...readonly].some((a) => typeof a !== "string" || !BASE58.test(a))) return req;
    req.instructions = instructionsFrom(req.compiled, [...req.staticKeys, ...writable, ...readonly]);
    req.agentExecutes = req.instructions.map((ix, index) => coreExecuteOf(ix, index)).filter(Boolean);
    req.agentWallets = [...new Set(req.agentExecutes.map((e) => e.assetSigner).filter(Boolean))];
    req.writable = [...new Set([...req.writable, ...writable])];
    req.lookupsUnread = false;
  } catch (err) {
    console.warn(`[solana-tx] lookup tables: ${err.message}`);
  }
  return req;
}

// A v1 or v2 transaction (src/solana-v2.js): the same shape as above, plus the cluster it can run on (v1: mainnet;
// v2: Edgenet) and, for v2, its typed signers (ML-DSA-44 address and signature checked offline).
function parseV1V2Request(body, raw, bytes) {
  let tx;
  try { tx = decodeV1V2(bytes); } catch (err) {
    throw new SolanaValidationError(`transaction could not be decoded as a Solana v1/v2 transaction: ${err instanceof SolanaV2Error ? err.message : "malformed"}`);
  }
  const keys = tx.keys;
  const { numSignerAccounts, numReadonlySignerAccounts, numReadonlyNonSignerAccounts } = tx.header;
  const writable = keys.filter((_, i) => (i < numSignerAccounts ? i < numSignerAccounts - numReadonlySignerAccounts : i < keys.length - numReadonlyNonSignerAccounts));
  const from = body.from !== undefined && body.from !== null && body.from !== "" ? String(body.from) : keys[0];
  if (!BASE58.test(from)) throw new SolanaValidationError("from must be a Solana address (base58)");
  const instructions = tx.instructions;
  const agentExecutes = instructions.map((ix, index) => coreExecuteOf(ix, index)).filter(Boolean);
  return {
    transaction: raw, feePayer: keys[0], wallet: from, signers: keys.slice(0, numSignerAccounts), writable, instructions, agentExecutes,
    agentWallets: [...new Set(agentExecutes.map((e) => e.assetSigner).filter(Boolean))], version: tx.version, fromGiven: Boolean(body.from), usesLookupTables: false, priorityFee: tx.priorityFee,
    ...(tx.version === 2 ? { cluster: "edgenet", network: EDGENET, typedSigners: typedSigners(tx) } : { cluster: "mainnet", network: SOLANA_MAINNET_NETWORK }),
  };
}

// What the v2 format itself says: it runs only on test clusters, and who signs with which scheme. An ML-DSA-44
// signer whose key and bump don't derive its address, or whose signature (when present) doesn't verify, is refused by
// every validator: orange, the payment won't go through.
const HIGH_PRIORITY_FEE = 10_000_000n; // lamports (0.01 SOL): typical priority fees are well under 0.001 SOL

export function solanaFormatReasons(req) {
  const fee = [];
  // v1/v2 carry the priority fee as total lamports in the header (SIMD-0385), paid by the fee payer even if the
  // transaction fails.
  if (req.priorityFee > 0n) {
    const high = req.priorityFee > HIGH_PRIORITY_FEE;
    fee.push({ code: "SOLANA_PRIORITY_FEE", severity: high ? "orange" : "info", subject: req.feePayer, details: { lamports: String(req.priorityFee), sol: Number(req.priorityFee) / 1e9, note: high ? "a priority fee far above what transactions normally pay; the fee payer pays it even if the transaction fails" : "the priority fee the fee payer pays, even if the transaction fails" } });
  }
  const budget = computeBudgetIgnored(req);
  if (budget) fee.push(budget);
  if (req.cluster !== "edgenet") return fee;
  const out = [...fee, { code: "SOLANA_TEST_CLUSTER_TX", severity: "info", subject: req.wallet, details: { version: req.version, network: req.network, note: "a v2 transaction (SIMD-0759): it runs only on Solana test clusters such as Edgenet; Solana mainnet refuses it, so no mainnet funds can move with it" } }];
  for (const s of req.typedSigners ?? []) {
    const base = { signerIndex: s.index, scheme: "ML-DSA-44 (NIST FIPS 204)", feePayer: s.feePayer };
    if (!s.addressMatches) {
      out.push({ code: "SOLANA_TYPED_SIGNER_INVALID", severity: "orange", subject: s.signer, details: { ...base, derivedAddress: s.derivedAddress, offCurve: s.offCurve, note: s.derivedAddress !== s.signer ? "the public key and bump in the transaction derive another address than this signer's: validators refuse it" : "the derived address is on the curve: validators refuse it" } });
    } else if (s.signed && s.valid === false) {
      out.push({ code: "SOLANA_TYPED_SIGNER_INVALID", severity: "orange", subject: s.signer, details: { ...base, note: "the ML-DSA-44 signature does not verify over this message with the signer's address as context: validators refuse it" } });
    } else {
      out.push({ code: "SOLANA_PQ_SIGNER", severity: "info", subject: s.signer, details: { ...base, bump: s.bump, signature: s.signed ? "verified" : "not signed yet", note: "a post-quantum signer: its address is derived from its ML-DSA-44 public key (SIMD-0759 typed signer), and the key was checked against it" } });
    }
  }
  return out;
}

// SIMD-0385: in a v1 (and v2) transaction, Compute Budget instructions are ignored for configuration, even invalid ones;
// they still run as a successful no-op and use compute units. The compute unit limit, priority fee, loaded data size
// and heap size come only from the header. A wallet or SDK that still adds SetComputeUnitPrice gets no priority fee from
// it. Info: nothing moves, but the fee or limit the builder meant to set is not the one that applies.
const BUDGET_IX = { 0: "RequestUnits", 1: "RequestHeapFrame", 2: "SetComputeUnitLimit", 3: "SetComputeUnitPrice", 4: "SetLoadedAccountsDataSizeLimit" };
function computeBudgetIgnored(req) {
  if (req.version !== 1 && req.version !== 2) return null;
  const ixs = (req.instructions ?? []).map((ix, index) => ({ ix, index })).filter(({ ix }) => ix.program === COMPUTE_BUDGET);
  if (!ixs.length) return null;
  const instructions = ixs.map(({ ix, index }) => {
    const name = BUDGET_IX[ix.data[0]] ?? "unknown";
    const out = { index, instruction: name };
    if (name === "SetComputeUnitPrice") { const v = u64(ix.data, 1); if (v !== null) out.microLamportsPerUnit = String(v); }
    if (name === "SetComputeUnitLimit" || name === "RequestHeapFrame" || name === "SetLoadedAccountsDataSizeLimit") { const v = u32(ix.data, 1); if (v !== null) out.value = v; }
    return out;
  });
  const meantFee = instructions.some((i) => i.microLamportsPerUnit && i.microLamportsPerUnit !== "0");
  const note = `a v${req.version} transaction (SIMD-0385) ignores Compute Budget instructions: the compute unit limit, priority fee, loaded data size and heap size come only from its header, and each of these instructions still runs as a no-op that uses compute units`
    + (meantFee && !(req.priorityFee > 0n) ? "; the SetComputeUnitPrice here pays no priority fee, and the header sets none" : "");
  return { code: "SOLANA_COMPUTE_BUDGET_IGNORED", severity: "info", subject: req.feePayer, details: { version: req.version, instructions, headerPriorityFeeLamports: String(req.priorityFee ?? 0n), note } };
}

// A Metaplex Core Execute, unwrapped: the asset (the agent), its signer PDA (the agent's wallet), who authorises it,
// and the instruction the agent's wallet runs. null for anything else.
function coreExecuteOf(ix, index) {
  if (ix.program !== MPL_CORE || ix.data[0] !== CORE_EXECUTE_V1 || ix.accounts.length < 7) return null;
  const len = u32(ix.data, 1);
  if (len === null || ix.data.length < 5 + len) return null;
  const data = ix.data.subarray(5, 5 + len);
  const [asset, collection, assetSigner, payer, authority, , program] = ix.accounts;
  let accounts = ix.accounts.slice(7);
  const n = !TOKEN_PROGRAMS.has(program) ? null : data[0] === 255 ? tokenInstructions({ program, accounts, data }).reduce((sum, ix) => sum + ix.wanted, 0) : TOKEN_ACCOUNTS[data[0]];
  if (n && accounts.length > n) accounts = accounts.slice(accounts.length - n);
  return { index, asset, collection: collection === MPL_CORE ? null : collection, assetSigner, payer, authority, inner: { program, accounts, data } };
}

// A deposit into a stake pool hands the stake account to the pool's deposit authority first, then the pool program takes
// it in the same transaction. Only where that program itself reads the authority and the stake account: it ignores
// accounts added after its own, so naming them somewhere proves nothing. [pool, authority, stake account] by instruction.
const SPL_DEPOSIT = { 9: [0, 2, 4], 23: [0, 2, 4] }; // DepositStake, DepositStakeWithSlippage
const STAKE_POOLS = {
  SPoo1Ku8WFXoNDMHPsrGSTSG1Y47rzgn41SLUNakuHy: SPL_DEPOSIT, // SPL stake pool, and Sanctum's two deployments of it
  SP12tWFxD9oJsVWNavTTBZvMbA6gkAmxtVgxdqvyvhY: SPL_DEPOSIT,
  SPMBzsVUuoHA4Jm6KunbsotaahvVikZs1JyTW6iJvbn: SPL_DEPOSIT,
  "5TAiuAh3YGDbwjEruC1ZpXTJWdNDS7Ur7VeqNNiHMmGV": { 2: [3, 5, 8], 6: [2, 4, 6] }, // Jito's stake deposit interceptor
};
function poolOfDeposit(req, { subject, details }) {
  for (const ix of req.instructions.slice(details.instruction + 1)) {
    const [pool, authority, stake] = STAKE_POOLS[ix.program]?.[ix.data[0]] ?? [];
    if (stake !== undefined && subject && ix.accounts[authority] === subject && ix.accounts[stake] === details.stakeAccount) return ix.accounts[pool];
  }
  return null;
}

// What each instruction does to the wallet, from its bytes alone; and what each Metaplex agent Execute makes the
// agent's wallet do.
export function instructionReasons(req) {
  const out = [];
  req.instructions.forEach((ix, n) => judge(ix, n, req.wallet, out));
  for (const r of out) {
    const pool = r.code === "SOLANA_STAKE_AUTHORITY" && poolOfDeposit(req, r);
    if (pool) Object.assign(r, { code: "SOLANA_STAKE_POOL_DEPOSIT", severity: "orange", subject: pool, details: { instruction: r.details.instruction, stakeAccount: r.details.stakeAccount, depositAuthority: r.subject, note: "hands this stake account to a stake pool and deposits it there in the same transaction: check that this is the pool you want and that its tokens come to your wallet" } });
  }
  for (const e of req.agentExecutes ?? []) {
    const via = { instruction: e.index, via: "metaplex-core-execute", agentAsset: e.asset, agentWallet: e.assetSigner };
    const before = out.length;
    judge(e.inner, e.index, e.assetSigner, out, via);
    // The owner's signature carries into the wrapped instruction too, so it is judged for the owner's wallet as well.
    judge(e.inner, e.index, req.wallet, out, { instruction: e.index, via: "metaplex-core-execute", agentAsset: e.asset });
    const d = e.inner.data;
    const transfers = TOKEN_PROGRAMS.has(e.inner.program) ? tokenInstructions(e.inner).filter((ix) => ix.data[0] === 3 || ix.data[0] === 12) : [];
    for (const { data: d, accounts } of transfers) {
      // A token transfer from the agent's wallet: what an x402 payment by a Metaplex agent looks like.
      const [source, mintOrDest, destOrAuth] = accounts;
      const checked = d[0] === 12;
      const amount = u64(d, 1);
      out.push({ code: "METAPLEX_AGENT_PAYMENT", severity: "info", subject: checked ? destOrAuth : mintOrDest, details: { ...via, tokenAccount: source, tokenProgram: e.inner.program, ...(checked && { mint: mintOrDest, decimals: d[9] ?? null }), amount: amount === null ? null : String(amount), note: "pays from the Metaplex agent's own wallet (its Core asset signer), authorised by the asset's owner or an execution delegate" } });
    }
    if (e.inner.program === SYSTEM && u32(d, 0) === 2) {
      const lamports = u64(d, 4);
      out.push({ code: "METAPLEX_AGENT_PAYMENT", severity: "info", subject: e.inner.accounts[1], details: { ...via, lamports: lamports === null ? null : String(lamports), note: "sends SOL from the Metaplex agent's own wallet" } });
    } else if (out.length === before && ![MEMO, ASSOCIATED_TOKEN, ...TOKEN_PROGRAMS].includes(e.inner.program)) {
      out.push({ code: "METAPLEX_AGENT_EXECUTE", severity: "orange", subject: e.inner.program, details: { ...via, note: "runs another program's instruction as the agent's wallet: that program can move whatever the agent holds" } });
    }
  }
  req.instructions.forEach((ix, n) => {
    if (ix.program !== MPL_AGENT_TOOLS) return;
    if (ix.data[0] === 1) { // DelegateExecutionV1: [executiveProfile, agentAsset, agentIdentity, executionDelegateRecord, payer, authority, system]
      out.push({ code: "METAPLEX_EXECUTION_DELEGATE", severity: "orange", subject: ix.accounts[0], details: { instruction: n, agentAsset: ix.accounts[1], delegateRecord: ix.accounts[3], note: "gives the executive behind this profile a standing right to run Execute for the agent, so it can pay from the agent's wallet without asking each time (Metaplex's Mech uses this for instant x402 payments), until it is revoked" } });
    }
    if (ix.data[0] === 2) out.push({ code: "METAPLEX_EXECUTION_REVOKED", severity: "info", subject: ix.accounts[1], details: { instruction: n, delegateRecord: ix.accounts[0] } });
  });
  return out;
}

function judge(ix, n, me, out, via = null) {
  if (TOKEN_PROGRAMS.has(ix.program) && ix.data[0] === 255) { for (const inner of tokenInstructions(ix)) judge(inner, n, me, out, via); return; }
  const at = (details) => ({ ...details, ...(via ?? {}), instruction: n });
  const d = ix.data;
  if (ix.program === SYSTEM) {
    const op = u32(d, 0);
    if ((op === 1 || op === 10 || op === 13) && ix.accounts[0] === me) out.push({ code: "SOLANA_ACCOUNT_ASSIGN", severity: "red", subject: me, details: at({ note: "hands the wallet itself to a program: it can then move everything in it" }) });
    if (op === 4 && n === 0 && !via) out.push({ code: "SOLANA_DURABLE_NONCE", severity: "orange", subject: ix.accounts[0], details: { note: "uses a durable nonce: once signed it stays valid until someone sends it, it does not expire" } });
  }
  if (ix.program === STAKE) {
    // Authorize (1), AuthorizeWithSeed (8), AuthorizeChecked (10), AuthorizeCheckedWithSeed (11): who may stake with
    // (0) or withdraw (1) the stake. The withdrawer owns the money in the account.
    const op = u32(d, 0);
    const checked = op === 10 || op === 11;
    if (op === 4 && ix.accounts[4] === me && ix.accounts[1] && ix.accounts[1] !== me) { // Withdraw
      const lamports = u64(d, 4);
      out.push({ code: "SOLANA_STAKE_WITHDRAW_TO_OTHER", severity: "orange", subject: ix.accounts[1], details: at({ stakeAccount: ix.accounts[0], lamports: lamports === null ? null : String(lamports), note: "withdraws SOL from this stake account to another address" }) });
    }
    if (op === 1 || op === 8 || checked) {
      const signer = op === 1 || op === 10 ? ix.accounts[2] : ix.accounts[1];
      const to = checked ? ix.accounts[3] : d.length >= 36 ? bs58(d.subarray(4, 36)) : null;
      const role = u32(d, checked ? 4 : 36);
      if (signer === me && to !== me) out.push({ code: "SOLANA_STAKE_AUTHORITY", severity: role === 0 ? "orange" : "red", subject: to, details: at({ stakeAccount: ix.accounts[0], authority: role === 0 ? "staker" : "withdrawer", note: role === 0 ? "lets someone else decide where this stake is delegated" : "hands this stake account to someone else: they can withdraw everything staked in it" }) });
    }
  }
  if (TOKEN_PROGRAMS.has(ix.program)) {
    const op = d[0];
    if (op === 4 || op === 13) { // Approve / ApproveChecked
      const amount = u64(d, 1);
      const [source, delegate, owner] = op === 4 ? ix.accounts : [ix.accounts[0], ix.accounts[2], ix.accounts[3]];
      if (owner === me) out.push(amount !== null && amount >= UNLIMITED
        ? { code: "SOLANA_UNLIMITED_DELEGATE", severity: "orange", subject: delegate, details: at({ tokenAccount: source, amount: amount === U64_MAX ? "unlimited" : String(amount) }) }
        : { code: "SOLANA_TOKEN_DELEGATE", severity: "info", subject: delegate, details: at({ tokenAccount: source, amount: amount === null ? null : String(amount) }) });
    }
    if (op === 6) { // SetAuthority
      const type = AUTHORITY_TYPES[d[1]] ?? `type ${d[1]}`;
      const hasNew = d[2] === 1 && d.length >= 35;
      const newAuthority = hasNew ? bs58(d.subarray(3, 35)) : null;
      if (ix.accounts[1] === me && (type === "AccountOwner" || type === "CloseAccount") && newAuthority !== me) {
        out.push({ code: "SOLANA_TOKEN_ACCOUNT_TAKEOVER", severity: "red", subject: newAuthority, details: at({ tokenAccount: ix.accounts[0], authority: type, note: "hands this token account (and everything in it) to someone else" }) });
      } else if (ix.accounts[1] === me) {
        out.push({ code: "SOLANA_SET_AUTHORITY", severity: "orange", subject: newAuthority, details: at({ account: ix.accounts[0], authority: type }) });
      }
    }
    if (op === 9 && ix.accounts[2] === me && ix.accounts[1] && ix.accounts[1] !== me) { // CloseAccount
      out.push({ code: "SOLANA_CLOSE_TO_OTHER", severity: "orange", subject: ix.accounts[1], details: at({ tokenAccount: ix.accounts[0], note: "closes a token account and sends its SOL to another address" }) });
    }
  }
}

// Who a Metaplex agent pays: the owner whose associated token account the payment goes to, among the token owners the
// simulation saw (x402 pays the seller's associated account). Added to the payment line as recipient.
export async function addAgentPaymentRecipients(reasons, tokenOwners = []) {
  const enc = getAddressEncoder();
  for (const r of reasons) {
    const d = r.details;
    if (r.code !== "METAPLEX_AGENT_PAYMENT" || !d?.mint || !d.tokenProgram) continue;
    for (const owner of tokenOwners) {
      try {
        const [ata] = await getProgramDerivedAddress({ programAddress: address(ASSOCIATED_TOKEN), seeds: [enc.encode(address(owner)), enc.encode(address(d.tokenProgram)), enc.encode(address(d.mint))] });
        if (ata === r.subject) { d.recipient = owner; break; }
      } catch { /* not an address: skip */ }
    }
  }
}

// Signers other than the wallet that is checked. Without `from` the wallet is the fee payer, which is a relayer in a
// sponsored transaction; and a `from` that signs nothing here says nothing about who does. Then an instruction that
// hands over another signer's account is orange: whoever is asked to sign may be that signer.
export function otherSignerReasons(req) {
  if (req.fromGiven && req.signers.includes(req.wallet)) return [];
  const out = [];
  for (const signer of req.signers) {
    if (signer === req.wallet) continue;
    const found = [];
    req.instructions.forEach((ix, n) => judge(ix, n, signer, found));
    const risky = found.filter((r) => r.severity !== "info" && r.code !== "SOLANA_DURABLE_NONCE");
    if (risky.length) out.push({ code: "OTHER_ACCOUNT_AT_RISK", severity: "orange", subject: signer, details: { account: signer, checked: req.wallet, found: [...new Set(risky.map((r) => r.code))], effect: "this transaction does something dangerous to another account that signs it, not to the wallet checked; if you sign for that account, send it as from" } });
  }
  return out;
}

// Token approvals the instructions show for the other signers, whose accounts the simulation follows too. Only those:
// a takeover of a signer's account stays red.
export const cosignerApprovals = (req) => cosignersOf(req).flatMap((signer) => {
  const found = [];
  req.instructions.forEach((ix, n) => judge(ix, n, signer, found));
  return found.filter((r) => r.code === "SOLANA_TOKEN_DELEGATE" || r.code === "SOLANA_UNLIMITED_DELEGATE");
});
// The other signers, when the wallet checked says nothing about who is asked to sign: no `from` (then it is the fee
// payer, which may be a relayer), or a `from` that signs nothing here.
const cosignersOf = (req) => (req.fromGiven === false || !(req.signers ?? []).includes(req.wallet) ? (req.signers ?? []).filter((s) => s !== req.wallet) : []);

const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function bs58(bytes) {
  let n = 0n;
  for (const b of bytes) n = n * 256n + BigInt(b);
  let s = "";
  while (n > 0n) { s = ALPHABET[Number(n % 58n)] + s; n /= 58n; }
  for (const b of bytes) { if (b !== 0) break; s = "1" + s; }
  return s;
}

async function rpc(method, params, { fetchImpl = globalThis.fetch, timeoutMs = SOLANA_RPC_MS, rpcUrl = SOLANA_RPC_URL, deadline = Infinity } = {}) {
  timeoutMs = Math.max(1, Math.min(timeoutMs, deadline - Date.now()));
  const res = await fetchImpl(rpcUrl, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }), signal: AbortSignal.timeout(timeoutMs) });
  if (!res.ok) throw new Error(`Solana RPC HTTP ${res.status}`);
  const body = await res.json();
  if (body.error) throw new Error(`Solana RPC ${body.error.message ?? "error"}`);
  return answered("solana-rpc", body.result);
}

const late = (err) => err.name === "TimeoutError";
// Once more after an error that isn't a timeout: a busy public node refuses a call now and then.
const twice = (run) => run().catch((err) => { if (late(err)) throw err; return run(); });
// Accounts as they are now. Some nodes read at most 10 in one call.
const accountsNow = (addresses, options, opts) => rpc("getMultipleAccounts", [addresses, options], opts).catch(async (err) => {
  if (late(err)) throw err;
  const parts = [];
  for (let i = 0; i < addresses.length; i += 10) parts.push(addresses.slice(i, i + 10));
  const read = await Promise.all(parts.map((p) => rpc("getMultipleAccounts", [p, options], opts)));
  return { value: read.flatMap((r, i) => r?.value ?? parts[i].map(() => null)) };
});

// The wallet's SOL and token accounts before and after the transaction, or null when the RPC can't tell. A Metaplex
// agent's wallet (the asset signer an Execute pays from) counts as the wallet's own: its changes are marked agent.
export async function simulateSolana(req, opts = {}) {
  if (req.cluster === "edgenet" && !opts.rpcUrl) opts = { ...opts, rpcUrl: SOLANA_EDGENET_RPC_URL };
  const agents = new Set(req.agentWallets ?? []);
  const cosigners = new Set(cosignersOf(req));
  const mine = (a) => a === req.wallet || agents.has(a) || cosigners.has(a);
  const mark = (a) => (agents.has(a) ? { agent: true } : a !== req.wallet && { signer: a });
  const all = [...new Set([req.wallet, ...agents, ...req.writable])];
  let addresses = all.slice(0, MAX_READ);
  const run = () => Promise.all([
    accountsNow(addresses, { encoding: "jsonParsed" }, opts),
    rpc("simulateTransaction", [req.transaction, { encoding: "base64", sigVerify: false, replaceRecentBlockhash: true, accounts: { encoding: "jsonParsed", addresses } }], opts),
  ]);
  try {
    const [before, sim] = await twice(run).catch((err) => {
      if (addresses.length <= FALLBACK_READ || late(err)) throw err;
      addresses = all.slice(0, FALLBACK_READ);
      return run();
    });
    const v = sim?.value;
    if (!v) return null;
    const pre = before?.value ?? [];
    // A failed simulation returns no accounts after (null for each), which is not "closed": no changes then.
    const post = v.err ? [] : v.accounts ?? [];
    const changes = [];
    const tokenOwners = new Set(); // who owns the token accounts the transaction writes to: the real recipients
    // Accounts the transaction writes to that don't exist yet and that it doesn't create itself (no new keypair signing
    // for them, not a System transfer or token-account create): when it fails, an earlier transaction of the same flow
    // may be the one that creates them.
    const createdHere = new Set([...(req.signers ?? []), ...req.instructions.filter((ix) => ix.program === SYSTEM || ix.program === ASSOCIATED_TOKEN).flatMap((ix) => ix.accounts)]);
    const missing = addresses.filter((address, i) => address !== req.wallet && !createdHere.has(address) && pre[i] === null);
    addresses.forEach((address, i) => {
      const a = pre[i], b = post[i];
      for (const owner of [a?.data?.parsed?.info?.owner, b?.data?.parsed?.info?.owner]) {
        if (owner && !mine(owner) && [a, b].some((x) => x?.data?.parsed?.type === "account")) tokenOwners.add(owner);
      }
      if (v.err) return;
      if (mine(address)) {
        const agent = mark(address);
        if (a && b && b.lamports !== a.lamports) changes.push({ type: "sol", account: address, change: (b.lamports - a.lamports) / 1e9, lamports: String(BigInt(b.lamports) - BigInt(a.lamports)), ...agent });
        if (a && b && b.owner !== a.owner) changes.push({ type: "owner", account: address, from: a.owner, to: b.owner, ...agent });
      }
      const ai = a?.data?.parsed?.info, bi = b?.data?.parsed?.info;
      if (a?.data?.parsed?.type === "account" && mine(ai?.owner)) {
        const agent = agents.has(ai.owner) ? { agent: true, agentWallet: ai.owner } : mark(ai.owner);
        const delta = Number(bi?.tokenAmount?.uiAmountString ?? 0) - Number(ai.tokenAmount?.uiAmountString ?? 0);
        // raw: the exact change in base units, with the mint's decimals (change is the rounded display amount).
        const raw = /^\d+$/.test(String(bi?.tokenAmount?.amount ?? 0)) && /^\d+$/.test(String(ai.tokenAmount?.amount ?? 0)) ? BigInt(bi?.tokenAmount?.amount ?? 0) - BigInt(ai.tokenAmount?.amount ?? 0) : null;
        if (bi && delta !== 0) changes.push({ type: "token", account: address, mint: ai.mint, change: delta, ...(raw !== null && { raw: String(raw), decimals: ai.tokenAmount?.decimals }), ...agent });
        if (!b) changes.push({ type: "closed", account: address, mint: ai.mint, ...agent });
        if (bi && bi.owner !== ai.owner) changes.push({ type: "owner", account: address, mint: ai.mint, from: ai.owner, to: bi.owner, ...agent });
        const units = (x) => (/^\d+$/.test(String(x?.delegatedAmount?.amount ?? "")) ? BigInt(x.delegatedAmount.amount) : null);
        if (bi?.delegate && (bi.delegate !== ai.delegate || (units(bi) ?? 0n) > (units(ai) ?? 0n))) changes.push({ type: "delegate", account: address, mint: ai.mint, delegate: bi.delegate, amount: bi.delegatedAmount?.uiAmountString ?? null, ...(units(bi) !== null && { raw: String(units(bi)) }), ...agent });
      }
    });
    const error = v.err ? JSON.stringify(v.err).slice(0, 200) : null;
    // partial: more writable accounts than were read, so a change in one of the others isn't in changes.
    return { ok: !v.err, changes, ...(tokenOwners.size && { tokenOwners: [...tokenOwners] }), ...(all.length > addresses.length && { partial: true }), ...(v.fee !== undefined && { fee: v.fee / 1e9 }), ...(error && { error }), ...(error && missing.length && { missingAccounts: missing }), ...(v.loadedAddresses && { lookupTableAccounts: (v.loadedAddresses.writable?.length ?? 0) + (v.loadedAddresses.readonly?.length ?? 0) }) };
  } catch (err) {
    console.warn(`[solana-tx] simulation: ${err.message}`);
    return null;
  }
}

// Reasons from the simulation: an owner or delegate change the instructions don't show, or a failing transaction.
// shown: the reasons the instructions gave. A change is only "shown" when one of them names the same token account and
// the same new owner or delegate (for at least that amount), so a visible approval can't cover for a hidden one.
export function solanaSimulationReasons(sim, req, shown) {
  const visible = (c, codes, to) => [...shown].some((r) => codes.includes(r?.code) && r.subject === to && r.details?.tokenAccount === c.account
    && (c.raw === undefined || r.code === "SOLANA_UNLIMITED_DELEGATE" || !/^\d+$/.test(String(r.details.amount ?? "")) || BigInt(c.raw) <= BigInt(r.details.amount)));
  if (!sim) return [];
  if (!sim.ok) {
    // Protocols often send setup (creating an account) and the action as separate transactions, signed and sent in
    // order: checked on its own, the action fails until the setup has landed. Still orange, but with that reason.
    const missing = sim.missingAccounts ?? [];
    return [{ code: "SIMULATION_FAILS", severity: "orange", subject: req.wallet, details: { error: sim.error, ...(missing.length && {
      missingAccounts: missing,
      note: "this transaction writes to accounts that don't exist yet: if an earlier transaction of the same flow creates them, check this one again after that one has landed",
    }) } }];
  }
  const out = [];
  for (const c of sim.changes) {
    if (c.type === "owner" && !c.mint && ![...shown].some((r) => r?.code === "SOLANA_ACCOUNT_ASSIGN" && r.subject === c.account)) out.push({ code: "SOLANA_ACCOUNT_ASSIGN", severity: "red", subject: c.to, details: { hidden: true, ...(c.agent && { agentWallet: c.account }), ...(c.signer && { account: c.account }) } });
    if (c.type === "owner" && c.account !== req.wallet && c.mint && !visible(c, ["SOLANA_TOKEN_ACCOUNT_TAKEOVER"], c.to)) out.push({ code: "SOLANA_TOKEN_ACCOUNT_TAKEOVER", severity: "red", subject: c.to, details: { tokenAccount: c.account, mint: c.mint, hidden: true } });
    if (c.type === "delegate" && !visible(c, ["SOLANA_UNLIMITED_DELEGATE", "SOLANA_TOKEN_DELEGATE"], c.delegate)) out.push({ code: "HIDDEN_APPROVAL", severity: "orange", subject: c.delegate, details: { tokenAccount: c.account, mint: c.mint, amount: c.amount } });
  }
  if (sim.partial) out.push({ code: "SOLANA_SIMULATION_PARTIAL", severity: "orange", subject: req.wallet, details: { effect: "the transaction writes to more accounts than the node would read: a token account handed over in one of the others isn't seen" } });
  out.push({ code: "SIMULATED", severity: "info", subject: req.wallet, details: { changes: sim.changes.filter((c) => c.type === "sol" || c.type === "token" || c.type === "closed") } });
  return out;
}
