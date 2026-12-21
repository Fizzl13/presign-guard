// Algorand transaction checks (src/algorand-tx.js) against a stand-in node: no network, no money.
import { test } from "node:test";
import assert from "node:assert/strict";
import algosdk from "algosdk";
import { parseAlgorandRequest, algorandReasons, simulateAlgorand, algorandSimulationReasons } from "../src/algorand-tx.js";
import { analyze, parseRequest } from "../src/presign-guard.js";

const W = algosdk.generateAccount().addr.toString();
const OTHER = algosdk.generateAccount().addr.toString();
const THIRD = algosdk.generateAccount().addr.toString();
const MAINNET = Buffer.from("wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=", "base64");
const sp = (genesisHash = MAINNET) => ({ fee: 1000, minFee: 1000, flatFee: true, firstValid: 1000, lastValid: 2000, genesisHash, genesisID: "mainnet-v1.0" });
const b64 = (t) => Buffer.from(algosdk.encodeUnsignedTransaction(t)).toString("base64");
const pay = (o = {}) => algosdk.makePaymentTxnWithSuggestedParamsFromObject({ sender: W, receiver: OTHER, amount: 1_000_000, suggestedParams: sp(), ...o });
const axfer = (o = {}) => algosdk.makeAssetTransferTxnWithSuggestedParamsFromObject({ sender: W, receiver: OTHER, amount: 5, assetIndex: 31566704, suggestedParams: sp(), ...o });
const appl = (onComplete, appIndex = 123) => algosdk.makeApplicationCallTxnFromObject({ sender: W, appIndex, onComplete, suggestedParams: sp() });
const codes = (reasons) => reasons.map((r) => r.code);
const sev = (reasons, code) => reasons.find((r) => r.code === code)?.severity;

const ASSETS = {
  31566704: { "unit-name": "USDC", name: "USDC", creator: THIRD, freeze: THIRD, decimals: 6 },
  999: { "unit-name": "USDC", name: "USD Coin", creator: THIRD, decimals: 6 },
  777: { "unit-name": "GAME", name: "Game token", creator: THIRD, clawback: THIRD, decimals: 0 },
  555: { "unit-name": "OWN", name: "Own token", creator: W, manager: W, reserve: W, freeze: W, clawback: W, decimals: 0 },
};
// A stand-in algod: assets, holdings, accounts and simulate. sim: what simulate answers.
function fakeNode({ holdings = {}, rekeyed = {}, sim = { ok: true }, down = false } = {}) {
  const calls = [];
  const fetchImpl = async (url, opts = {}) => {
    calls.push(url);
    if (down) throw new Error("connect ECONNREFUSED");
    const u = new URL(url);
    let m;
    if ((m = u.pathname.match(/^\/v2\/assets\/(\d+)$/))) return ASSETS[m[1]] ? Response.json({ index: Number(m[1]), params: ASSETS[m[1]] }) : new Response("{}", { status: 404 });
    if ((m = u.pathname.match(/^\/v2\/accounts\/([A-Z2-7]+)\/assets\/(\d+)$/))) {
      const h = holdings[`${m[1]}:${m[2]}`];
      return h === undefined ? new Response("{}", { status: 404 }) : Response.json({ "asset-holding": { amount: h, "asset-id": Number(m[2]) } });
    }
    if ((m = u.pathname.match(/^\/v2\/accounts\/([A-Z2-7]+)$/))) return Response.json({ address: m[1], amount: 5_000_000, ...(rekeyed[m[1]] && { "auth-addr": rekeyed[m[1]] }) });
    if (u.pathname === "/v2/transactions/simulate") {
      assert.equal(opts.headers["content-type"], "application/msgpack");
      assert.match(opts.headers["user-agent"], /^presign-guard /, "asks the public node under our own name");
      return Response.json({ "txn-groups": [{ ...(sim.ok ? {} : { "failure-message": sim.error, "failed-at": sim.failedAt ?? [0] }), "txn-results": sim.results ?? [{ "txn-result": {} }] }] });
    }
    return new Response("not found", { status: 404 });
  };
  return { fetchImpl, calls };
}
async function check(body, node = fakeNode()) {
  const req = parseAlgorandRequest(body);
  const rules = await algorandReasons(req, { fetchImpl: node.fetchImpl });
  const sim = await simulateAlgorand(req, { fetchImpl: node.fetchImpl });
  return [...rules.reasons, ...algorandSimulationReasons(sim, req, rules.reasons)];
}

test("parse: the network from the genesis hash, the wallet (first sender, or from), unsigned and signed transactions; bad input is refused", () => {
  const req = parseAlgorandRequest({ transaction: b64(pay()) });
  assert.equal(req.network, "wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=");
  assert.equal(req.wallet, W);
  assert.equal(req.group, "none");
  const signed = Buffer.from(algosdk.encodeMsgpack(new algosdk.SignedTransaction({ txn: pay() }))).toString("base64");
  assert.equal(parseAlgorandRequest({ transaction: signed }).txns[0].type, "pay");
  assert.equal(parseAlgorandRequest({ transaction: b64(pay()), from: OTHER }).wallet, OTHER);
  assert.equal(parseAlgorandRequest({ transaction: b64(pay()), network: "algorand:wGHE2Pwdvd7S12BL5FaOP20EGYesN73k" }).network, req.network, "the short CAIP-2 form");
  assert.throws(() => parseAlgorandRequest({}), /transaction .* is required/);
  assert.throws(() => parseAlgorandRequest({ transaction: "not base64!" }), /base64 msgpack/);
  assert.throws(() => parseAlgorandRequest({ transaction: Buffer.from("hello").toString("base64") }), /could not be decoded/);
  assert.throws(() => parseAlgorandRequest({ transaction: b64(pay({ suggestedParams: sp(Buffer.alloc(32, 7)) })) }), /unsupported Algorand network/);
  assert.throws(() => parseAlgorandRequest({ transaction: b64(pay()), network: "testnet" }), /does not match/);
  assert.throws(() => parseAlgorandRequest({ transaction: b64(pay()), from: "nope" }), /valid Algorand address/);
  assert.throws(() => parseAlgorandRequest({ transactions: Array(17).fill(b64(pay())) }), /at most 16/);
  assert.throws(() => parseRequest({ type: "algorand" }), (e) => e.status === 400);
});

test("a plain payment is green; it is simulated", async () => {
  const reasons = await check({ transaction: b64(pay()) });
  assert.deepEqual(reasons.filter((r) => r.severity !== "info"), []);
  assert.ok(codes(reasons).includes("SIMULATED"));
});

test("rekey to another key and closing the account are red; the simulation adds what a close would send", async () => {
  assert.equal(sev(await check({ transaction: b64(pay({ rekeyTo: OTHER })) }), "ALGORAND_REKEY"), "red");
  assert.equal(sev(await check({ transaction: b64(pay({ rekeyTo: W })) }), "ALGORAND_REKEY_BACK"), "info");
  const reasons = await check({ transaction: b64(pay({ closeRemainderTo: OTHER })) }, fakeNode({ sim: { ok: true, results: [{ "txn-result": { "closing-amount": 12_500_000 } }] } }));
  const close = reasons.find((r) => r.code === "ALGORAND_CLOSE_ACCOUNT");
  assert.equal(close.severity, "red");
  assert.equal(close.subject, OTHER);
  assert.equal(close.details.closingAlgo, 12.5);
});

test("asset close: red when there is a balance, an opt-out when there is none, orange when the node can't say", async () => {
  const id = 777;
  const t = () => b64(axfer({ assetIndex: id, receiver: W, amount: 0, closeRemainderTo: OTHER }));
  const full = await check({ transaction: t() }, fakeNode({ holdings: { [`${W}:${id}`]: 40 } }));
  assert.equal(sev(full, "ALGORAND_ASSET_CLOSE"), "red");
  assert.equal(full.find((r) => r.code === "ALGORAND_ASSET_CLOSE").details.balance, "40");
  const empty = await check({ transaction: t() }, fakeNode({ holdings: { [`${W}:${id}`]: 0 } }));
  assert.ok(codes(empty).includes("ALGORAND_ASSET_OPT_OUT"));
  assert.ok(!codes(empty).includes("ALGORAND_ASSET_CLOSE"));
  const down = await check({ transaction: t() }, fakeNode({ down: true }));
  assert.equal(sev(down, "ALGORAND_ASSET_CLOSE"), "orange");
  assert.ok(codes(down).includes("ALGORAND_NODE_UNAVAILABLE"));
  assert.ok(codes(down).includes("SIMULATION_UNAVAILABLE"));
});

test("assets: fake USDC is red, the real one is fine; opting in to an asset with a clawback is orange; a clawback transfer is orange", async () => {
  const fake = await check({ transaction: b64(axfer({ assetIndex: 999, receiver: W, amount: 0 })) });
  assert.equal(sev(fake, "ALGORAND_FAKE_STABLECOIN"), "red");
  const real = await check({ transaction: b64(axfer({ assetIndex: 31566704, receiver: W, amount: 0 })) });
  assert.deepEqual(real.filter((r) => r.severity !== "info"), [], "opting in to Circle's USDC");
  assert.equal(sev(await check({ transaction: b64(axfer({ assetIndex: 777, receiver: W, amount: 0 })) }), "ALGORAND_ASSET_CLAWBACK"), "orange");
  assert.equal(sev(await check({ transaction: b64(axfer({ assetIndex: 777, assetSender: OTHER, receiver: W })) }), "ALGORAND_CLAWBACK_TRANSFER"), "orange");
});

test("apps: update, delete and clear-state are orange; a normal call is information", async () => {
  const OC = algosdk.OnApplicationComplete;
  assert.equal(sev(await check({ transaction: b64(appl(OC.ClearStateOC)) }), "ALGORAND_APP_CLEAR_STATE"), "orange");
  assert.equal(sev(await check({ transaction: b64(appl(OC.DeleteApplicationOC)) }), "ALGORAND_APP_UPDATE_OR_DELETE"), "orange");
  const call = await check({ transaction: b64(appl(OC.NoOpOC)) });
  assert.equal(sev(call, "ALGORAND_APP_CALL"), "info");
  assert.deepEqual(call.filter((r) => r.severity !== "info"), []);
});

test("asset config, key registration and fees", async () => {
  const destroy = algosdk.makeAssetDestroyTxnWithSuggestedParamsFromObject({ sender: W, assetIndex: 555, suggestedParams: sp() });
  assert.equal(sev(await check({ transaction: b64(destroy) }), "ALGORAND_ASSET_DESTROY"), "orange");
  const handOver = algosdk.makeAssetConfigTxnWithSuggestedParamsFromObject({ sender: W, assetIndex: 555, manager: OTHER, reserve: W, freeze: W, clawback: undefined, strictEmptyAddressChecking: false, suggestedParams: sp() });
  const cfg = await check({ transaction: b64(handOver) });
  assert.ok(cfg.some((r) => r.code === "ALGORAND_ASSET_CONTROL_CHANGE" && r.details.field === "manager"));
  assert.ok(cfg.some((r) => r.code === "ALGORAND_ASSET_CONTROL_CLEARED" && r.details.field === "clawback"));
  const kr = algosdk.makeKeyRegistrationTxnWithSuggestedParamsFromObject({ sender: W, nonParticipation: true, suggestedParams: sp() });
  assert.equal(sev(await check({ transaction: b64(kr) }), "ALGORAND_KEYREG_NONPARTICIPATION"), "orange");
  const fee = pay({ suggestedParams: { ...sp(), fee: 2_000_000 } });
  assert.equal(sev(await check({ transaction: b64(fee) }), "ALGORAND_HIGH_FEE"), "orange");
});

test("groups: a whole group is checked, only the wallet's own transactions count, and a partial or tampered group is orange", async () => {
  const [mine, theirs] = algosdk.assignGroupID([pay(), algosdk.makePaymentTxnWithSuggestedParamsFromObject({ sender: OTHER, receiver: W, amount: 5, rekeyTo: THIRD, suggestedParams: sp() })]);
  const whole = await check({ transactions: [b64(mine), b64(theirs)], from: W });
  assert.ok(!codes(whole).includes("ALGORAND_REKEY"), "the other sender's rekey is theirs to sign");
  assert.ok(codes(whole).includes("ALGORAND_GROUP_OTHER_SENDERS"));
  assert.deepEqual(whole.filter((r) => r.severity !== "info"), []);
  // Without `from` the wallet is a guess (the first sender): the other account's rekey isn't passed over then.
  const guess = (await check({ transactions: [b64(mine), b64(theirs)] })).find((r) => r.code === "OTHER_ACCOUNT_AT_RISK");
  assert.deepEqual([guess.severity, guess.subject, guess.details.found], ["orange", OTHER, ["ALGORAND_REKEY"]]);
  assert.equal(sev(await check({ transaction: b64(mine) }), "ALGORAND_GROUP_UNSEEN"), "orange");
  const [a] = algosdk.assignGroupID([pay(), pay({ amount: 2 })]);
  const [, b] = algosdk.assignGroupID([pay(), pay({ amount: 3 })]);
  assert.equal(sev(await check({ transactions: [b64(a), b64(b)] }), "ALGORAND_GROUP_MISMATCH"), "orange");
});

test("simulation: a failing group is orange, and a rekeyed sender is simulated with its signing key", async () => {
  const fails = await check({ transaction: b64(pay()) }, fakeNode({ sim: { ok: false, error: "overspend" } }));
  assert.equal(sev(fails, "SIMULATION_FAILS"), "orange");
  assert.equal(fails.find((r) => r.code === "SIMULATION_FAILS").details.error, "overspend");
  const node = fakeNode({ rekeyed: { [W]: THIRD } });
  const reasons = await check({ transaction: b64(pay()) }, node);
  assert.ok(codes(reasons).includes("ALGORAND_ACCOUNT_REKEYED"));
  assert.ok(codes(reasons).includes("SIMULATED"));
});

test("POST /v1/check with type algorand: the verdict, the network and what each transaction does", async () => {
  const real = globalThis.fetch;
  globalThis.fetch = fakeNode().fetchImpl;
  try {
    const result = await analyze(parseRequest({ type: "algorand", transaction: b64(pay({ rekeyTo: OTHER })) }));
    assert.equal(result.verdict, "red");
    assert.equal(result.subject.kind, "algorand_transaction");
    assert.equal(result.subject.network, "algorand:wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=");
    assert.equal(result.subject.transactions[0].rekeyTo, OTHER);
    assert.equal(result.subject.transactions[0].amountAlgo, 1);
    assert.ok(result.sources.includes("algod"));
    const green = await analyze(parseRequest({ type: "algorand", transaction: b64(pay()) }));
    assert.equal(green.verdict, "green");
  } finally {
    globalThis.fetch = real;
  }
});

test("apps: a payment to the app's own account before the call is named as the call's value; simulation failures get a plain hint", async () => {
  const APP = 781748086;
  const appAddr = algosdk.getApplicationAddress(APP).toString();
  const grp = algosdk.assignGroupID([pay({ receiver: appAddr }), appl(algosdk.OnApplicationComplete.NoOpOC, APP)]);
  const ok = await check({ transactions: grp.map(b64) });
  const p = ok.find((r) => r.code === "ALGORAND_APP_CALL_PAYMENT");
  assert.equal(p?.severity, "info");
  assert.equal(p.details.appId, APP);
  assert.equal(p.details.appTxn, 1);
  assert.match(p.details.effect, /msg\.value/);
  assert.deepEqual(ok.filter((r) => r.severity !== "info"), []);
  // A payment to someone else before an app call is not the call's value.
  const other = await check({ transactions: algosdk.assignGroupID([pay(), appl(algosdk.OnApplicationComplete.NoOpOC, APP)]).map(b64) });
  assert.ok(!codes(other).includes("ALGORAND_APP_CALL_PAYMENT"));
  // The app refuses the payment (a non-payable function): orange, with the hint naming the payment.
  const refused = await check({ transactions: grp.map(b64) }, fakeNode({ sim: { ok: false, error: "transaction X: logic eval error: assert failed pc=425. Details: app=781748086, pc=425", failedAt: [1] } }));
  const f = refused.find((r) => r.code === "SIMULATION_FAILS");
  assert.equal(f.severity, "orange");
  assert.match(f.details.hint, /non-payable/);
  // A call that leaves out the box it needs (as found on testnet with a puya-sol contract).
  const box = await check({ transaction: b64(appl(algosdk.OnApplicationComplete.NoOpOC, APP)) }, fakeNode({ sim: { ok: false, error: "transaction X: logic eval error: invalid Box reference 0x00000000000000000000000000000000" } }));
  assert.match(box.find((r) => r.code === "SIMULATION_FAILS").details.hint, /resource population/);
  const assertOnly = await check({ transaction: b64(appl(algosdk.OnApplicationComplete.NoOpOC, APP)) }, fakeNode({ sim: { ok: false, error: "logic eval error: assert failed pc=99" } }));
  assert.match(assertOnly.find((r) => r.code === "SIMULATION_FAILS").details.hint, /refused this call/);
  const broke = await check({ transaction: b64(pay()) }, fakeNode({ sim: { ok: false, error: "transaction X: overspend (account W, data {...})" } }));
  assert.match(broke.find((r) => r.code === "SIMULATION_FAILS").details.hint, /enough ALGO/);
  const dead = await check({ transaction: b64(pay()) }, fakeNode({ sim: { ok: false, error: "txn dead: round 70396277 outside of 70396182--70396192" } }));
  assert.match(dead.find((r) => r.code === "SIMULATION_FAILS").details.hint, /validity window/);
  const appShort = await check({ transaction: b64(pay()) }, fakeNode({ sim: { ok: false, error: `transaction X: account ${appAddr} balance 100000 below min 128500 (1 assets)` } }));
  assert.match(appShort.find((r) => r.code === "SIMULATION_FAILS").details.hint, new RegExp(appAddr));
  const holding = await check({ transaction: b64(pay()) }, fakeNode({ sim: { ok: false, error: "logic eval error: unavailable Holding 31566704+ABC" } }));
  assert.match(holding.find((r) => r.code === "SIMULATION_FAILS").details.hint, /resource population/);
  const own = await check({ transaction: b64(pay()) }, fakeNode({ sim: { ok: false, error: `transaction X: overspend (account ${W}, data {...})` } }));
  assert.match(own.find((r) => r.code === "SIMULATION_FAILS").details.hint, /^the sender doesn't have enough ALGO/);
  const rejected = await check({ transaction: b64(appl(algosdk.OnApplicationComplete.NoOpOC, APP)) }, fakeNode({ sim: { ok: false, error: "transaction rejected by ApprovalProgram" } }));
  assert.match(rejected.find((r) => r.code === "SIMULATION_FAILS").details.hint, /refused this call/);
  const local = await check({ transaction: b64(pay()) }, fakeNode({ sim: { ok: false, error: "logic eval error: unavailable Local State ABC x 123" } }));
  assert.match(local.find((r) => r.code === "SIMULATION_FAILS").details.hint, /resource population/);
  // An assert inside an inner transaction of the paid call is not blamed on the payment.
  const inner = await check({ transactions: grp.map(b64) }, fakeNode({ sim: { ok: false, error: "inner tx 0 failed: logic eval error: assert failed pc=7", failedAt: [1, 0] } }));
  assert.match(inner.find((r) => r.code === "SIMULATION_FAILS").details.hint, /refused this call/);
  const unknown = await check({ transaction: b64(pay()) }, fakeNode({ sim: { ok: false, error: "something else" } }));
  assert.equal(unknown.find((r) => r.code === "SIMULATION_FAILS").details.hint, undefined);
});

test("apps: the payment-with-call rule only fires for the wallet's own transfer directly before its call to that app", async () => {
  const APP = 781748086;
  const appAddr = algosdk.getApplicationAddress(APP).toString();
  const NoOp = algosdk.OnApplicationComplete.NoOpOC;
  // An asset transfer to the app counts too, without the msg.value wording; an assert then names the transfer.
  const ax = algosdk.assignGroupID([axfer({ receiver: appAddr }), appl(NoOp, APP)]);
  const axr = await check({ transactions: ax.map(b64) }, fakeNode({ sim: { ok: false, error: "logic eval error: assert failed pc=10", failedAt: [1] } }));
  const axp = axr.find((r) => r.code === "ALGORAND_APP_CALL_PAYMENT");
  assert.equal(axp.details.assetId, 31566704);
  assert.doesNotMatch(axp.details.effect, /msg\.value/);
  assert.match(axr.find((r) => r.code === "SIMULATION_FAILS").details.hint, /asset transfer/);
  // The call is someone else's: not named.
  const otherCall = algosdk.makeApplicationCallTxnFromObject({ sender: OTHER, appIndex: APP, onComplete: NoOp, suggestedParams: sp() });
  const os = await check({ transactions: algosdk.assignGroupID([pay({ receiver: appAddr }), otherCall]).map(b64) });
  assert.ok(!codes(os).includes("ALGORAND_APP_CALL_PAYMENT"));
  // Not directly before the call to that app.
  const gap = await check({ transactions: algosdk.assignGroupID([pay({ receiver: appAddr }), appl(NoOp, 999), appl(NoOp, APP)]).map(b64) });
  assert.ok(!codes(gap).includes("ALGORAND_APP_CALL_PAYMENT"));
  // An assert in another transaction than the paid call gets the plain hint.
  const grp = algosdk.assignGroupID([pay({ receiver: appAddr }), appl(NoOp, APP)]);
  const first = await check({ transactions: grp.map(b64) }, fakeNode({ sim: { ok: false, error: "logic eval error: assert failed pc=3", failedAt: [0] } }));
  assert.match(first.find((r) => r.code === "SIMULATION_FAILS").details.hint, /refused this call/);
  // A close on that payment stays red next to the information.
  const closing = await check({ transactions: algosdk.assignGroupID([pay({ receiver: appAddr, closeRemainderTo: THIRD }), appl(NoOp, APP)]).map(b64) });
  assert.equal(sev(closing, "ALGORAND_CLOSE_ACCOUNT"), "red");
  assert.equal(sev(closing, "ALGORAND_APP_CALL_PAYMENT"), "info");
});
