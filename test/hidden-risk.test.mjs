// Dangerous parts of a transaction that used to pass: accounts from lookup tables, a hidden change next to a visible
// one, another signer's account, extra outflows in an x402 payment, and shorthand the ledger doesn't use.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as k from "@solana/kit";
import algosdk from "algosdk";
import { Keypair, Account, TransactionBuilder, Networks, Operation } from "@stellar/stellar-sdk";
import { actionCreators, createTransaction, encodeTransaction } from "@near-js/transactions";
import { KeyPair } from "@near-js/crypto";
import { parseXrplRequest, analyzeXrpl } from "../src/xrpl.js";
import { parseNearRequest, nearReasons } from "../src/near-tx.js";
import { analyze, parseRequest } from "../src/presign-guard.js";
import { simulateSolana } from "../src/solana-tx.js";

const W = "5tzFkiKscXHK5ZXCGbXZxdw7gTjjD1mBwuoFbhUvuAi9", OTHER = "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM", TA = "2ocS3orPq3jyszjsJ4NozKWyhdotr3csDjAizmkj65aH";
const EVIL = "HDp3B6rtQV5X9FmMgCLabGkkk4Lfzm1ncraeLFoQEV4a", TA2 = "ATWJ82T8nRdQwZnaysB68N5EpaSvLRsQP4h6eWmaJBH9", LUT = "MFv2hWf31Z9kbCa1snEPYctwafyhdvnV7FZnsebVacA";
const USDC = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", TOKEN = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", T22 = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
const SYSTEM = "11111111111111111111111111111111", PROG = "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB", STAKE = "Stake11111111111111111111111111111111111111", LIGHTHOUSE = "L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95";
const R = k.AccountRole;
const A = (a, role) => ({ address: k.address(a), role });
const bytes = (a) => k.getAddressEncoder().encode(k.address(a));
function build(ixs, payer = W) {
  let m = k.createTransactionMessage({ version: 0 });
  m = k.setTransactionMessageFeePayer(k.address(payer), m);
  m = k.setTransactionMessageLifetimeUsingBlockhash({ blockhash: SYSTEM, lastValidBlockHeight: 0n }, m);
  for (const ix of ixs) m = k.appendTransactionMessageInstruction(ix, m);
  return k.getBase64EncodedWireTransaction(k.compileTransaction(m));
}
const token = (o = {}) => ({ lamports: 2039280, owner: TOKEN, data: { parsed: { type: "account", info: { owner: W, mint: USDC, tokenAmount: { uiAmountString: "50", amount: "50000000", decimals: 6 }, ...o } } } });
const delegated = (to, raw) => token({ delegate: to, delegatedAmount: { uiAmountString: String(raw / 1e6), amount: String(raw) } });
const sol = (lamports = 1e9) => ({ lamports, owner: SYSTEM, data: ["", "base64"] });
const table = (...addresses) => ({ data: { parsed: { info: { addresses } } } });

// One stub for every chain's node: Solana accounts by address, before and after; the others answer "nothing special".
let state = { before: {}, after: {} };
const node = async (url, init) => {
  const u = String(url);
  let b = {};
  try { b = JSON.parse(init?.body ?? "{}"); } catch { /* not JSON */ }
  const ok = (value) => Response.json({ jsonrpc: "2.0", id: 1, result: { value } });
  if (b.method === "getMultipleAccounts") return ok(b.params[0].map((a) => state.before[a] ?? null));
  if (b.method === "simulateTransaction") return ok({ err: null, fee: 5000, accounts: b.params[1].accounts.addresses.map((a) => state.after[a] ?? null) });
  if (b.method === "account_info") return Response.json({ result: { account_data: { Flags: 0 } } });
  if (b.method === "account_lines") return Response.json({ result: { lines: [{ currency: "524C555344000000000000000000000000000000" }] } });
  if (u.includes("algonode")) return Response.json(u.includes("/simulate") ? { "txn-groups": [{ "txn-results": [{ "txn-result": {} }] }] } : { amount: 5000000 });
  if (u.includes("horizon")) return Response.json(u.includes("/payments") ? { _embedded: { records: [] } } : { signers: [{ weight: 1 }], data: {} });
  return new Response("{}", { status: 503 });
};
async function quiet(fn) {
  const { fetch } = globalThis, { warn } = console;
  globalThis.fetch = node; console.warn = () => {};
  try { return await fn(); } finally { globalThis.fetch = fetch; console.warn = warn; }
}
const run = (body) => quiet(() => analyze(parseRequest(body)));
const find = (r, code) => r.reasons.find((x) => x.code === code);
const sev = (r, code) => find(r, code)?.severity;
const solana = (ixs, o = {}, payer) => run({ type: "solana", transaction: build(ixs, payer), from: W, ...o });
const prog = (...accounts) => ({ programAddress: k.address(PROG), accounts: [A(W, R.WRITABLE_SIGNER), ...accounts], data: new Uint8Array([1]) });
const amounts = (op, amount, more = 0) => { const d = new Uint8Array(9 + more); d[0] = op; new DataView(d.buffer).setBigUint64(1, amount, true); return d; };
const approve = (account, to, amount) => ({ programAddress: k.address(TOKEN), accounts: [A(account, R.WRITABLE), A(to, R.READONLY), A(W, R.READONLY_SIGNER)], data: amounts(4, amount) });

test("Solana: a token account that comes from a lookup table is read, followed and judged", async () => {
  const viaTable = (index) => ({ address: k.address(TA), addressIndex: index, lookupTableAddress: k.address(LUT), role: R.WRITABLE });
  state = { before: { [W]: sol(), [TA]: token(), [LUT]: table(OTHER, TA) }, after: { [W]: sol(), [TA]: token({ owner: EVIL }) } };
  const r = await solana([prog(viaTable(1))]);
  assert.equal(r.verdict, "red");
  assert.equal(find(r, "SOLANA_TOKEN_ACCOUNT_TAKEOVER").subject, EVIL);
  assert.equal(sev(r, "SOLANA_LOOKUP_TABLES"), "info");
  // The instructions see it too: closing that account to someone else, with the simulation silent.
  state.after = { [W]: sol(), [TA]: token() };
  const close = { programAddress: k.address(TOKEN), accounts: [viaTable(1), A(EVIL, R.WRITABLE), A(W, R.READONLY_SIGNER)], data: new Uint8Array([9]) };
  assert.equal(find(await solana([close]), "SOLANA_CLOSE_TO_OTHER").details.tokenAccount, TA);
  // A table that can't be read, or one that is too short for the index: orange, not green.
  for (const lut of [undefined, table(OTHER)]) {
    state.before[LUT] = lut;
    const unread = await solana([prog(viaTable(1))]);
    assert.deepEqual([unread.verdict, sev(unread, "SOLANA_LOOKUP_TABLES")], ["orange", "orange"]);
    assert.ok(unread.not_checked.some((n) => n.check === "lookup_tables"));
  }
});

test("Solana: with more than twenty writable accounts, a takeover on any of them is seen", async () => {
  const many = Array.from({ length: 21 }, (_, i) => k.getAddressDecoder().decode(new Uint8Array(32).fill(i + 1)));
  const tx = [prog(...many.map((a) => A(a, R.WRITABLE)))];
  for (const last of many) {
    state = { before: { [W]: sol(), [last]: token() }, after: { [W]: sol(), [last]: token({ owner: EVIL }) } };
    assert.equal(sev(await solana(tx), "SOLANA_TOKEN_ACCOUNT_TAKEOVER"), "red");
  }
});

test("Solana: a visible approval doesn't cover for a hidden or a larger one", async () => {
  const tx = [approve(TA, OTHER, 1000n), prog(A(TA2, R.WRITABLE))];
  const at = async (a, b) => { state = { before: { [W]: sol(), [TA]: token(), [TA2]: token() }, after: { [W]: sol(), [TA]: a, [TA2]: b } }; return solana(tx); };
  const hidden = (r) => r.reasons.filter((x) => x.code === "HIDDEN_APPROVAL").map((x) => x.subject);
  assert.deepEqual(hidden(await at(delegated(OTHER, 1000), token())), [], "the approval the instructions show");
  assert.deepEqual(hidden(await at(delegated(OTHER, 1000), delegated(EVIL, 50000000))), [EVIL]);
  assert.deepEqual(hidden(await at(delegated(OTHER, 1000), delegated(OTHER, 1000))), [OTHER], "same delegate, another account");
  assert.deepEqual(hidden(await at(delegated(OTHER, 50000000), token())), [OTHER], "more than the instruction says");
  // An existing delegate whose allowance goes up.
  state = { before: { [W]: sol(), [TA]: delegated(OTHER, 1000) }, after: { [W]: sol(), [TA]: delegated(OTHER, 50000000) } };
  assert.deepEqual(hidden(await solana([prog(A(TA, R.WRITABLE))])), [OTHER]);
  state.after[TA] = delegated(OTHER, 400);
  assert.deepEqual(hidden(await solana([prog(A(TA, R.WRITABLE))])), [], "a delegate that spent is no new approval");
});

test("Solana: without from, another signer's account handed over in a sponsored transaction is orange; with from it is judged", async () => {
  const authority = new Uint8Array(35); authority.set([6, 2, 1]); authority.set(bytes(EVIL), 3);
  const give = { programAddress: k.address(TOKEN), accounts: [A(TA, R.WRITABLE), A(W, R.READONLY_SIGNER)], data: authority };
  state = { before: { [W]: sol(), [OTHER]: sol(), [TA]: token() }, after: { [W]: sol(), [OTHER]: sol(), [TA]: token() } };
  assert.equal((await solana([give], {}, OTHER)).verdict, "red");
  const guess = await solana([give], { from: undefined }, OTHER);
  assert.deepEqual([guess.verdict, find(guess, "OTHER_ACCOUNT_AT_RISK").subject], ["orange", W]);
  const stranger = await solana([give], { from: EVIL }, OTHER);
  assert.equal(sev(stranger, "OTHER_ACCOUNT_AT_RISK"), "orange", "a from that signs nothing here");
  assert.equal(sev(await solana([give], { from: OTHER }, OTHER), "OTHER_ACCOUNT_AT_RISK"), undefined, "the fee payer asked about itself");
  // Hidden inside a program, only the simulation shows it: the other signer's account is followed when from is missing.
  state.after[TA] = token({ owner: EVIL });
  const hidden = await solana([{ ...prog(A(TA, R.WRITABLE)) }], { from: undefined }, OTHER);
  assert.equal(sev(hidden, "SOLANA_TOKEN_ACCOUNT_TAKEOVER"), "red");
});

test("Solana: a stake account's withdrawer handed over is red, its staker orange", async () => {
  state = { before: { [W]: sol() }, after: { [W]: sol() } };
  const authorize = (role, to) => { const d = new Uint8Array(40), v = new DataView(d.buffer); v.setUint32(0, 1, true); d.set(bytes(to), 4); v.setUint32(36, role, true); return { programAddress: k.address(STAKE), accounts: [A(TA, R.WRITABLE), A("SysvarC1ock11111111111111111111111111111111", R.READONLY), A(W, R.READONLY_SIGNER)], data: d }; };
  assert.equal(sev(await solana([authorize(1, EVIL)]), "SOLANA_STAKE_AUTHORITY"), "red");
  assert.equal(sev(await solana([authorize(0, EVIL)]), "SOLANA_STAKE_AUTHORITY"), "orange");
  assert.equal(sev(await solana([authorize(1, W)]), "SOLANA_STAKE_AUTHORITY"), undefined);
  const checked = new Uint8Array(8); new DataView(checked.buffer).setUint32(0, 10, true); new DataView(checked.buffer).setUint32(4, 1, true);
  const byChecked = { programAddress: k.address(STAKE), accounts: [A(TA, R.WRITABLE), A("SysvarC1ock11111111111111111111111111111111", R.READONLY), A(W, R.READONLY_SIGNER), A(EVIL, R.READONLY)], data: checked };
  assert.equal(find(await solana([byChecked]), "SOLANA_STAKE_AUTHORITY").subject, EVIL);
});

test("Solana x402: money that leaves the wallet beside the payment is red, an unknown program orange", async () => {
  const seeds = async (owner) => String((await k.getProgramDerivedAddress({ programAddress: k.address("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"), seeds: [bytes(owner), bytes(TOKEN), bytes(USDC)] }))[0]);
  const mine = await seeds(W), theirs = await seeds(TA2);
  const accounts = (to) => [A(mine, R.WRITABLE), A(USDC, R.READONLY), A(to, R.WRITABLE), A(W, R.READONLY_SIGNER)];
  const pay = { programAddress: k.address(TOKEN), data: Object.assign(amounts(12, 10000n, 1), { 9: 6 }), accounts: accounts(theirs) };
  const fee = new Uint8Array(19); fee.set([26, 1]); new DataView(fee.buffer).setBigUint64(2, 50000000n, true); fee[10] = 6;
  const lamports = new Uint8Array(12); new DataView(lamports.buffer).setUint32(0, 2, true); new DataView(lamports.buffer).setBigUint64(4, 5000000000n, true);
  const x402 = { accepted: { scheme: "exact", network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", amount: "10000", asset: USDC, payTo: TA2, maxTimeoutSeconds: 60, extra: { feePayer: OTHER } } };
  state = { before: { [W]: sol(6e9) }, after: { [W]: sol(6e9) } };
  const paid = (...more) => solana([pay, ...more], { x402 });
  const extra = async (...more) => sev(await paid(...more), "X402_EXTRA_CALLS");
  assert.equal(await extra(), undefined);
  assert.equal(await extra({ programAddress: k.address(LIGHTHOUSE), accounts: [A(W, R.READONLY)], data: new Uint8Array([1]) }), undefined, "wallets add these assertions");
  assert.equal(await extra({ programAddress: k.address(SYSTEM), accounts: [A(W, R.WRITABLE_SIGNER), A(EVIL, R.WRITABLE)], data: lamports }), "red");
  assert.equal(await extra({ programAddress: k.address(TOKEN), accounts: [A(mine, R.WRITABLE), A(USDC, R.WRITABLE), A(W, R.READONLY_SIGNER)], data: amounts(8, 5000000n) }), "red");
  assert.equal(await extra(prog()), "orange");
  assert.equal((await paid({ programAddress: k.address(T22), data: fee, accounts: accounts(TA) })).verdict, "red", "Token-2022's transfer with a fee is a transfer too");
});

test("Algorand and Stellar: a dangerous transaction for an account other than the one checked is orange unless from is a sender in it", async () => {
  const [a, b, c] = Array.from({ length: 3 }, () => algosdk.generateAccount().addr.toString());
  const suggestedParams = { fee: 1000, minFee: 1000, flatFee: true, firstValid: 1000, lastValid: 2000, genesisHash: Buffer.from("wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=", "base64"), genesisID: "mainnet-v1.0" };
  const pay = (sender, o = {}) => algosdk.makePaymentTxnWithSuggestedParamsFromObject({ sender, receiver: c, amount: 0, suggestedParams, ...o });
  const enc = (t) => Buffer.from(algosdk.encodeUnsignedTransaction(t)).toString("base64");
  const bad = { rekeyTo: b, closeRemainderTo: b };
  assert.equal((await run({ type: "algorand", transaction: enc(pay(a, bad)) })).verdict, "red");
  const absent = await run({ type: "algorand", transaction: enc(pay(a, bad)), from: c });
  assert.deepEqual([find(absent, "OTHER_ACCOUNT_AT_RISK").subject, sev(absent, "OTHER_ACCOUNT_AT_RISK")], [a, "orange"]);
  const group = algosdk.assignGroupID([pay(b), pay(a, bad)]).map(enc);
  assert.equal(sev(await run({ type: "algorand", transactions: group }), "OTHER_ACCOUNT_AT_RISK"), "orange");
  assert.equal(sev(await run({ type: "algorand", transactions: group, from: b }), "OTHER_ACCOUNT_AT_RISK"), undefined);

  const [s1, s2, s3] = Array.from({ length: 3 }, () => Keypair.random().publicKey());
  const xdr = (ops, source) => { const t = new TransactionBuilder(new Account(source, "100"), { fee: "100", networkPassphrase: Networks.PUBLIC }); ops.forEach((o) => t.addOperation(o)); return t.setTimeout(300).build().toXDR(); };
  const merge = Operation.accountMerge({ destination: s2 });
  assert.equal((await run({ type: "stellar", transaction: xdr([merge], s1) })).verdict, "red");
  assert.equal(find(await run({ type: "stellar", transaction: xdr([merge], s1), from: s3 }), "OTHER_ACCOUNT_AT_RISK").subject, s1);
  const sourced = xdr([Operation.accountMerge({ destination: s2, source: s1 })], s2);
  assert.equal(sev(await run({ type: "stellar", transaction: sourced }), "OTHER_ACCOUNT_AT_RISK"), "orange");
  assert.equal(sev(await run({ type: "stellar", transaction: sourced, from: s2 }), "OTHER_ACCOUNT_AT_RISK"), undefined);
  for (const o of [{ signer: { ed25519PublicKey: s3, weight: 1 } }, { masterWeight: 0 }]) assert.equal(sev(await run({ type: "stellar", transaction: xdr([Operation.setOptions({ ...o, source: s1 })], s2) }), "OTHER_ACCOUNT_AT_RISK"), "orange");
});

test("XRPL: flags by name and DeliverMax are read as what is signed; an unknown flag name is refused", async () => {
  const ME = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh", D = "rrrrrrrrrrrrrrrrrrrrBZbvji", FAKE = "rMwjYedjc7qqtKYVLiAccJSmCwih4LnE2q";
  const x = (tx) => quiet(async () => analyzeXrpl(await parseXrplRequest({ type: "xrpl", tx: { Account: ME, ...tx } })));
  const partial = { TransactionType: "Payment", Destination: FAKE, Amount: "1000000" };
  for (const Flags of [131072, "131072", { tfPartialPayment: true }]) assert.equal(sev(await x({ ...partial, Flags }), "XRPL_PARTIAL_PAYMENT"), "orange", JSON.stringify(Flags));
  assert.equal(sev(await x({ ...partial, Flags: { tfPartialPayment: false } }), "XRPL_PARTIAL_PAYMENT"), undefined);
  assert.equal((await x({ TransactionType: "NFTokenCreateOffer", NFTokenID: "00", Amount: "0", Flags: { tfSellNFToken: true } })).reasons[0].code, "XRPL_NFT_GIVEAWAY");
  for (const SetFlag of [4, "asfDisableMaster"]) assert.equal((await x({ TransactionType: "AccountSet", SetFlag })).verdict, "red");
  const fake = { currency: "524C555344000000000000000000000000000000", issuer: FAKE, value: "100" };
  const [byAmount, byMax] = [await x({ TransactionType: "Payment", Destination: D, Amount: fake }), await x({ TransactionType: "Payment", Destination: D, DeliverMax: fake })];
  assert.notEqual(byAmount.verdict, "green");
  assert.deepEqual([byMax.verdict, byMax.reasons.map((r) => r.code)], [byAmount.verdict, byAmount.reasons.map((r) => r.code)]);
  await assert.rejects(x({ ...partial, DeliverMax: "2" }), /differ/);
  await assert.rejects(x({ ...partial, Flags: { tfSomethingNew: true } }), /Flags must be the number/);
  await assert.rejects(x({ TransactionType: "AccountSet", SetFlag: "asfNew" }), /SetFlag must be the number/);
});

test("NEAR: more signed intents than are judged is orange", async () => {
  const signed = { standard: "nep413", payload: { message: JSON.stringify({ signer_id: "a.near", deadline: "2030-01-01T00:00:00Z", intents: [] }), nonce: Buffer.alloc(32).toString("base64"), recipient: "intents.near" }, public_key: "ed25519:y", signature: "ed25519:z" };
  const key = KeyPair.fromRandom("ed25519").getPublicKey();
  const ask = (n) => quiet(async () => {
    const actions = [actionCreators.functionCall("execute_intents", { signed: Array(n).fill(signed) }, 30_000_000_000_000n, 0n)];
    const transaction = Buffer.from(encodeTransaction(createTransaction("a.near", key, "intents.near", 1n, actions, new Uint8Array(32)))).toString("base64");
    return (await nearReasons(parseNearRequest({ type: "near", transaction }), { fetchImpl: node })).reasons.filter((r) => r.details?.signed);
  });
  assert.deepEqual((await ask(17)).map((r) => [r.code, r.severity, r.details.signed]), [["NEAR_INTENT_NOT_ANALYZED", "orange", 17]]);
  assert.deepEqual(await ask(16), []);
});

const batchOf = (...ixs) => { // the Token program's Batch (255)
  const data = [255];
  for (const ix of ixs) data.push(ix.accounts.length, ix.data.length, ...ix.data);
  return { programAddress: k.address(TOKEN), accounts: ixs.flatMap((ix) => ix.accounts), data: Uint8Array.from(data) };
};
const usdcAccount = async (owner) => String((await k.getProgramDerivedAddress({ programAddress: k.address("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"), seeds: [bytes(owner), bytes(TOKEN), bytes(USDC)] }))[0]);

test("Solana x402: an approval, a batch and what the simulation saw leave count beside the payment", async () => {
  const mine = await usdcAccount(W), theirs = await usdcAccount(TA2);
  const transfer = (to, amount) => ({ programAddress: k.address(TOKEN), data: Object.assign(amounts(12, amount, 1), { 9: 6 }), accounts: [A(mine, R.WRITABLE), A(USDC, R.READONLY), A(to, R.WRITABLE), A(W, R.READONLY_SIGNER)] });
  const pay = transfer(theirs, 10000n);
  const x402 = { accepted: { scheme: "exact", network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", amount: "10000", asset: USDC, payTo: TA2, maxTimeoutSeconds: 60, extra: { feePayer: OTHER } } };
  const holds = (raw) => token({ tokenAmount: { uiAmountString: String(raw / 1e6), amount: String(raw), decimals: 6 } });
  const left = (raw) => { state = { before: { [W]: sol(), [mine]: holds(50000000) }, after: { [W]: sol(), [mine]: holds(50000000 - raw) } }; };
  left(10000);
  const plain = await solana([pay], { x402 });
  assert.deepEqual([plain.verdict, sev(plain, "X402_REQUIREMENTS_MATCH")], ["green", "info"]);
  assert.equal((await solana([batchOf(pay)], { x402 })).verdict, "green", "the payment itself in a batch");
  for (const more of [approve(mine, EVIL, 5000000n), batchOf(approve(mine, EVIL, 5000000n)), batchOf(transfer(TA, 5000000n))]) {
    const r = await solana([pay, more], { x402 });
    assert.deepEqual([r.verdict, sev(r, "X402_REQUIREMENTS_MATCH")], ["red", undefined]);
  }
  const unwrap = { programAddress: k.address(TOKEN), accounts: [A(mine, R.WRITABLE), A(EVIL, R.WRITABLE), A(W, R.READONLY_SIGNER)], data: new Uint8Array([45]) };
  assert.equal(sev(await solana([pay, unwrap], { x402 }), "X402_EXTRA_CALLS"), "orange", "a token instruction that isn't known here");
  const seeded = new Uint8Array(12); new DataView(seeded.buffer).setUint32(0, 11, true);
  assert.equal(sev(await solana([pay, { programAddress: k.address(SYSTEM), accounts: [A(TA, R.WRITABLE), A(W, R.READONLY_SIGNER), A(EVIL, R.WRITABLE)], data: seeded }], { x402 }), "X402_EXTRA_CALLS"), "red", "SOL of an account derived from the wallet");
  left(50000000);
  const more = await solana([pay], { x402 });
  assert.deepEqual([more.verdict, sev(more, "X402_AMOUNT_ABOVE_REQUIRED"), sev(more, "X402_REQUIREMENTS_MATCH")], ["red", "red", undefined]);
});

test("Solana: a takeover inside a batch is red without a simulation; stake withdrawn to someone else is orange", async () => {
  const authority = new Uint8Array(35); authority.set([6, 2, 1]); authority.set(bytes(EVIL), 3);
  const give = { programAddress: k.address(TOKEN), accounts: [A(TA, R.WRITABLE), A(W, R.READONLY_SIGNER)], data: authority };
  state = { before: { [W]: sol() }, after: { [W]: sol() } };
  assert.equal(sev(await solana([batchOf(approve(TA2, OTHER, 1n), give)]), "SOLANA_TOKEN_ACCOUNT_TAKEOVER"), "red");
  const withdraw = (to) => { const d = new Uint8Array(12); new DataView(d.buffer).setUint32(0, 4, true); new DataView(d.buffer).setBigUint64(4, 5n, true); return { programAddress: k.address(STAKE), accounts: [A(TA, R.WRITABLE), A(to, R.WRITABLE), A("SysvarC1ock11111111111111111111111111111111", R.READONLY), A("SysvarStakeHistory1111111111111111111111111", R.READONLY), A(W, R.WRITABLE_SIGNER)], data: d }; };
  assert.equal(sev(await solana([withdraw(EVIL)]), "SOLANA_STAKE_WITHDRAW_TO_OTHER"), "orange");
  assert.equal((await solana([withdraw(W)])).verdict, "green");
});

test("Solana: visible limited approvals aren't called hidden: twice for one delegate, or by the user of a sponsored transaction", async () => {
  state = { before: { [W]: sol(), [OTHER]: sol(), [TA]: token(), [TA2]: token() }, after: { [W]: sol(), [OTHER]: sol(), [TA]: delegated(EVIL, 1000), [TA2]: delegated(EVIL, 1000) } };
  assert.equal((await solana([approve(TA, EVIL, 1000n), approve(TA2, EVIL, 1000n)])).verdict, "green");
  state.after[TA2] = token();
  assert.equal((await solana([approve(TA, EVIL, 1000n)], { from: undefined }, OTHER)).verdict, "green");
  assert.equal(sev(await solana([prog(A(TA, R.WRITABLE))], { from: undefined }, OTHER), "HIDDEN_APPROVAL"), "orange");
  // A from that signs nothing here: the accounts of who does sign are followed.
  state.after[TA] = token({ owner: EVIL });
  assert.equal(sev(await solana([prog(A(TA, R.WRITABLE))], { from: PROG }, OTHER), "SOLANA_TOKEN_ACCOUNT_TAKEOVER"), "red");
});

test("Solana: a node that reads ten accounts at a time, or refuses one call, still gets a full simulation", async () => {
  const many = Array.from({ length: 21 }, (_, i) => k.getAddressDecoder().decode(new Uint8Array(32).fill(i + 1)));
  const last = many.at(-1);
  const req = parseRequest({ type: "solana", transaction: build([prog(...many.map((a) => A(a, R.WRITABLE)))]), from: W });
  state = { before: { [W]: sol(), [last]: token() }, after: { [W]: sol(), [last]: token({ owner: EVIL }) } };
  const refuse = (message) => Response.json({ jsonrpc: "2.0", id: 1, error: { code: -32600, message } });
  const sim = (fetchImpl) => quiet(() => simulateSolana(req, { fetchImpl }));
  const tens = await sim(async (u, init) => { const b = JSON.parse(init.body); return b.method === "getMultipleAccounts" && b.params[0].length > 10 ? refuse("A maximum of 10 accounts is allowed") : node(u, init); });
  assert.deepEqual([tens?.partial, tens?.changes.some((c) => c.type === "owner" && c.account === last)], [undefined, true]);
  let busy = 1;
  const once = await sim(async (u, init) => (JSON.parse(init.body).method === "simulateTransaction" && busy-- > 0 ? new Response("", { status: 429 }) : node(u, init)));
  assert.deepEqual([once?.partial, once?.changes.some((c) => c.type === "owner" && c.account === last)], [undefined, true]);
});

test("XRPL: the flag names of the other transaction types are read too; Amount and DeliverMax may order their fields differently", async () => {
  const ME = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh", D = "rrrrrrrrrrrrrrrrrrrrBZbvji", FAKE = "rMwjYedjc7qqtKYVLiAccJSmCwih4LnE2q";
  const flags = async (Flags) => (await parseXrplRequest({ type: "xrpl", tx: { TransactionType: "AccountSet", Account: ME, Flags } })).tx.Flags;
  for (const [name, bit] of [["tfTwoAsset", 0x100000], ["tfWithdrawAll", 0x20000], ["tfClose", 0x20000], ["tfRequireDestTag", 0x10000], ["tfMPTCanTransfer", 0x20], ["tfHybrid", 0x100000]]) assert.equal(await flags({ [name]: true }), bit, name);
  const pay = (DeliverMax) => parseXrplRequest({ type: "xrpl", tx: { TransactionType: "Payment", Account: ME, Destination: D, Amount: { currency: "USD", issuer: FAKE, value: "1" }, DeliverMax } });
  assert.ok(await pay({ value: "1", issuer: FAKE, currency: "USD" }));
  await assert.rejects(pay({ value: "2", issuer: FAKE, currency: "USD" }), /differ/);
});

test("Stellar: the sponsor of a fee bump is an account that signs, so what the user does to their own isn't its risk", async () => {
  const [user, sponsor, added] = Array.from({ length: 3 }, () => Keypair.random());
  const inner = new TransactionBuilder(new Account(user.publicKey(), "100"), { fee: "100", networkPassphrase: Networks.PUBLIC }).addOperation(Operation.setOptions({ signer: { ed25519PublicKey: added.publicKey(), weight: 1 } })).setTimeout(300).build();
  inner.sign(user);
  const transaction = TransactionBuilder.buildFeeBumpTransaction(sponsor.publicKey(), "200", inner, Networks.PUBLIC).toXDR();
  assert.equal(sev(await run({ type: "stellar", transaction, from: sponsor.publicKey() }), "OTHER_ACCOUNT_AT_RISK"), undefined);
  assert.equal((await run({ type: "stellar", transaction, from: user.publicKey() })).verdict, "red");
});

const u32le = (op, size) => { const d = new Uint8Array(size); new DataView(d.buffer).setUint32(0, op, true); return d; };
const CLOCK = "SysvarC1ock11111111111111111111111111111111";
const handOver = (role, to, stake = TA) => {
  const d = u32le(1, 40);
  d.set(bytes(to), 4);
  new DataView(d.buffer).setUint32(36, role, true);
  return { programAddress: k.address(STAKE), accounts: [A(stake, R.WRITABLE), A(CLOCK, R.READONLY), A(W, R.READONLY_SIGNER)], data: d };
};

test("Solana: a stake account handed over is red in either order of staker and withdrawer", async () => {
  state = { before: { [W]: sol() }, after: { [W]: sol() } };
  for (const roles of [[0, 1], [1, 0]]) {
    const r = await solana(roles.map((role) => handOver(role, EVIL)));
    assert.deepEqual([r.verdict, find(r, "SOLANA_STAKE_AUTHORITY").details.authority], ["red", "withdrawer"], roles.join());
  }
});

test("Solana: a deposit into a stake pool is orange, and only where the pool program itself takes that stake account", async () => {
  state = { before: { [W]: sol() }, after: { [W]: sol() } };
  const POOL = "Jito4APyf642JPZPx3hGc6WWJ8zPKtRbRs4P815Awbb", SPL = "SPoo1Ku8WFXoNDMHPsrGSTSG1Y47rzgn41SLUNakuHy", JITO = "5TAiuAh3YGDbwjEruC1ZpXTJWdNDS7Ur7VeqNNiHMmGV";
  const call = (program, data, accounts) => ({ programAddress: k.address(program), accounts: accounts.map((a) => A(a, R.READONLY)), data: Uint8Array.from(data) });
  const hand = [handOver(0, OTHER), handOver(1, OTHER)];
  // As on mainnet: 2cv8gy99GxFMFt7yRPYL8kz87GaJrMoDMuXyJQmWzV76k1EGk2fUaCf2oGoHKHUD9363pnurZc7cpnQ3YLeymURA (Jito, 6),
  // 5gBA632tPcKb8VCsKP9uGs1ABasu4zs5B2uCJjtPjeeRY9nuHgX3NDyuhmGziw31BQJ8dUB3uLvGPUXpUYZJi3EP (Jito, 2, which calls SPL's 9).
  for (const [name, ix] of Object.entries({
    "SPL 9": call(SPL, [9], [POOL, PROG, OTHER, PROG, TA]),
    "Jito 6": call(JITO, [6, 0], [PROG, PROG, POOL, PROG, OTHER, PROG, TA]),
    "Jito 2": call(JITO, [2], [PROG, SPL, PROG, POOL, PROG, OTHER, PROG, PROG, TA]),
  })) {
    const r = await solana([...hand, ix]);
    assert.deepEqual([r.verdict, find(r, "SOLANA_STAKE_POOL_DEPOSIT")?.subject, sev(r, "SOLANA_STAKE_AUTHORITY")], ["orange", POOL, undefined], name);
    assert.equal((await solana([ix, ...hand])).verdict, "red", `${name}: handed over after the deposit`);
  }
  for (const [name, ix] of Object.entries({
    "accounts added after its own": call(SPL, [9], [POOL, PROG, PROG, PROG, TA2, PROG, TA, OTHER]),
    "another instruction of the pool": call(SPL, [7], [POOL, PROG, OTHER, PROG, TA]),
    "another program": call(PROG, [9], [POOL, PROG, OTHER, PROG, TA]),
    "another stake account": call(SPL, [9], [POOL, PROG, OTHER, PROG, TA2]),
  })) assert.equal(sev(await solana([...hand, ix]), "SOLANA_STAKE_AUTHORITY"), "red", name);
});

test("Solana: CreateAccountAllowPrefund on the wallet itself hands it to a program", async () => {
  state = { before: { [W]: sol() }, after: { [W]: sol() } };
  const d = u32le(13, 52);
  d.set(bytes(PROG), 20);
  assert.equal(sev(await solana([{ programAddress: k.address(SYSTEM), accounts: [A(W, R.WRITABLE_SIGNER)], data: d }]), "SOLANA_ACCOUNT_ASSIGN"), "red");
});

test("Solana x402: SOL that leaves by any System instruction counts beside the payment", async () => {
  const mine = await usdcAccount(W), theirs = await usdcAccount(TA2);
  const pay = { programAddress: k.address(TOKEN), data: Object.assign(amounts(12, 10000n, 1), { 9: 6 }), accounts: [A(mine, R.WRITABLE), A(USDC, R.READONLY), A(theirs, R.WRITABLE), A(W, R.READONLY_SIGNER)] };
  const x402 = { accepted: { scheme: "exact", network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", amount: "10000", asset: USDC, payTo: TA2, maxTimeoutSeconds: 60, extra: { feePayer: OTHER } } };
  const holds = (raw) => token({ tokenAmount: { uiAmountString: String(raw / 1e6), amount: String(raw), decimals: 6 } });
  state = { before: { [W]: sol(), [mine]: holds(50000000) }, after: { [W]: sol(), [mine]: holds(49990000) } };
  const system = (op, size, ...accounts) => { const data = u32le(op, size); new DataView(data.buffer).setBigUint64(4, 4000000000n, true); return { programAddress: k.address(SYSTEM), accounts, data }; };
  const nonce = (op, size, to) => system(op, size, A(TA, R.WRITABLE), A(to, R.WRITABLE), A("SysvarRecentB1ockHashes11111111111111111111", R.READONLY), A("SysvarRent111111111111111111111111111111111", R.READONLY), A(W, R.READONLY_SIGNER));
  const create = await solana([pay, system(13, 52, A(EVIL, R.WRITABLE_SIGNER), A(W, R.WRITABLE_SIGNER))], { x402 });
  assert.deepEqual([create.verdict, find(create, "X402_EXTRA_CALLS")?.details.calls[0].to, find(create, "X402_EXTRA_CALLS")?.details.calls[0].lamports], ["red", EVIL, "4000000000"]);
  const withdraw = await solana([pay, nonce(5, 12, EVIL)], { x402 });
  assert.deepEqual([withdraw.verdict, find(withdraw, "X402_EXTRA_CALLS")?.subject, sev(withdraw, "X402_REQUIREMENTS_MATCH")], ["red", EVIL, undefined]);
  assert.equal(sev(await solana([pay, nonce(5, 12, W)], { x402 }), "X402_EXTRA_CALLS"), "orange", "back to the wallet itself");
  assert.equal(sev(await solana([pay, system(7, 36, A(TA, R.WRITABLE), A(W, R.READONLY_SIGNER))], { x402 }), "X402_EXTRA_CALLS"), "orange", "the nonce account's authority");
  assert.equal((await solana([pay], { x402 })).verdict, "green");
});
