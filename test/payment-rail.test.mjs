// src/payment-rail.js: what the chain says of one payment, against a node made of plain objects.
import test from "node:test";
import assert from "node:assert/strict";
import { createRail, describePayment, lookUp, authorizationOf } from "../src/payment-rail.js";

const NET = "eip155:8453";
const USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const BUYER = `0x${"a1".repeat(20)}`, SELLER = `0x${"b2".repeat(20)}`, OTHER = `0x${"c3".repeat(20)}`;
const NONCE = `0x${"07".repeat(32)}`, TX = `0x${"ee".repeat(32)}`;
const USED = "0x98de503528ee59b575ef0c0a2576a82497bfc029a5685b209e9ec333479b10a5";
const CANCELED = "0x1cdd46ff242716cdaa72d159d339a485b3438398348d68f09d7c8c0a59353d81";
const TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const word = (h) => `0x${h.slice(2).padStart(64, "0")}`;
const hex = (n) => `0x${n.toString(16)}`;
const SENT = 1_800_000_000; // seconds
const terms = { network: NET, asset: USDC, from: BUYER, to: SELLER, value: "10000", nonce: NONCE, validBefore: SENT + 300 };
const event = (topic, nonce = NONCE, address = USDC) => ({ address, topics: [topic, word(BUYER), nonce], data: "0x" });
const transfer = (to, value, address = USDC, from = BUYER) => ({ address, topics: [TRANSFER, word(from), word(to)], data: word(hex(value)) });

// A chain with a block every 2 s, the latest one `age` seconds after the payment was sent. tx: the logs of the one
// transaction that used the nonce, 10 s after the payment was sent. off: how far this service's own clock is ahead.
function node({ age = 60, used = false, tx = null, usedAt = 10, status = 1, range = Infinity, fail = {}, off = 0, times = {}, eventTime } = {}) {
  const latest = 5_000_000, latestTime = SENT + age;
  const numberAt = (time) => latest - Math.floor((latestTime - time) / 2);
  const logs = (tx ?? []).map((l, i) => ({ ...l, logIndex: hex(40 + i), transactionHash: TX, blockNumber: hex(numberAt(SENT + usedAt)) }));
  const seen = [];
  const rail = createRail({
    rpcs: { [NET]: ["https://one.test", "https://two.test"] }, log: { warn() {} }, now: () => (SENT + (age || 0) + off) * 1000,
    fetchImpl: async (url, { body }) => {
      const { method, params } = JSON.parse(body);
      seen.push([new URL(url).hostname, method, params]);
      const answer = (result) => new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }));
      const error = (message) => new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, error: { message } }));
      if (fail[new URL(url).hostname]) throw new Error("down");
      if (method === "eth_getBlockByNumber") { const n = params[0] === "latest" ? latest : Number(params[0]); return answer({ number: hex(n), timestamp: n === numberAt(SENT + usedAt) && eventTime !== undefined ? eventTime : times[new URL(url).hostname] ?? hex(latestTime - (latest - n) * 2) }); }
      if (method === "eth_call") return used === "garbage" ? answer("0x") : answer(word(used ? "0x1" : "0x0"));
      if (method === "eth_getLogs") {
        const [{ address, topics, fromBlock, toBlock }] = params;
        if (Number(toBlock) - Number(fromBlock) >= range) return error("block range too large");
        return answer(logs.filter((l) => l.address === address && topics[0].includes(l.topics[0]) && l.topics[1] === topics[1] && l.topics[2] === topics[2] && Number(l.blockNumber) >= Number(fromBlock) && Number(l.blockNumber) <= Number(toBlock)));
      }
      if (method === "eth_getTransactionReceipt") return answer({ status: hex(status), logs });
      return error("no such method");
    },
  });
  return { rail, seen, ask: (t = terms) => rail.outcome(t, (SENT + off) * 1000) };
}
const paidTx = [event(USED), transfer(SELLER, 10000)];
// What the rail says besides `check`, and the part of `check` that differs.
const said = ({ check, ...rest }) => (check ? { ...rest, is: `${check.branch} ${check.verdict} ${check.observed_seconds}` } : rest);

test("landed: the authorization was used and the transfer right after it paid the seller this amount", async () => {
  // Used 10 s after it was sent. Within the margin it is given all the same, and called provisional.
  assert.deepEqual(said(await node({ used: true, tx: paidTx }).ask()), { state: "landed", tx: TX, is: "this_payment paid_provisional 50" });
  assert.deepEqual(said(await node({ used: true, tx: paidTx, age: 70 }).ask()), { state: "landed", tx: TX, is: "this_payment paid_provisional 60" });
  assert.deepEqual(said(await node({ used: true, tx: paidTx, age: 72 }).ask()), { state: "landed", tx: TX, is: "this_payment paid 62" });
  assert.deepEqual(said(await node({ used: true, tx: paidTx, age: 86_000 }).ask()), { state: "landed", tx: TX, is: "this_payment paid 85990" }, "also found a day later");
  const small = node({ used: true, tx: paidTx, age: 4000, range: 100 });
  assert.deepEqual(said(await small.ask()), { state: "landed", tx: TX, is: "this_payment paid 3990" }, "with a node that reads 100 blocks at a time");
  // Searched by payer and nonce, never by amount: two unrelated payments can have the same payer, seller and amount.
  const logs = small.seen.filter(([, m]) => m === "eth_getLogs");
  assert.ok(logs.every(([, , [f]]) => f.address === USDC && f.topics[1] === word(BUYER) && f.topics[2] === NONCE));
});

test("never: past validBefore unused, cancelled, or its nonce spent on another transfer, each more than a minute ago", async () => {
  assert.deepEqual(said(await node({ age: 361 }).ask()), { state: "never", is: "expired free 61" });
  assert.deepEqual(said(await node({ age: 72, used: true, tx: [event(CANCELED)] }).ask()), { state: "never", is: "cancelled free 62" });
  assert.deepEqual(said(await node({ age: 72, used: true, tx: [event(USED), transfer(BUYER, 0)] }).ask()), { state: "never", is: "other_transfer free 62" }, "to the payer itself");
  assert.deepEqual(said(await node({ age: 72, used: true, tx: [event(USED), transfer(SELLER, 9999)] }).ask()), { state: "never", is: "other_transfer free 62" }, "another amount");
  assert.deepEqual(said(await node({ age: 72, used: true, tx: [event(USED), transfer(OTHER, 10000)] }).ask()), { state: "never", is: "other_transfer free 62" }, "to someone else");
  // The seller paid in the same transaction, but by another authorization: this one paid nobody.
  assert.deepEqual(said(await node({ age: 72, used: true, tx: [event(USED), transfer(BUYER, 0), event(USED, `0x${"08".repeat(32)}`), transfer(SELLER, 10000)] }).ask()), { state: "never", is: "other_transfer free 62" });
});

test("open: unused and still valid, by the chain's own clock", async () => {
  assert.deepEqual(said(await node({ age: 60 }).ask()), { state: "open", until: SENT + 360, is: "unused held 0" });
  assert.deepEqual(said(await node({ age: 299 }).ask()), { state: "open", until: SENT + 360, is: "unused held 0" });
  assert.deepEqual(said(await node({ age: 100, off: 299 }).ask()), { state: "open", until: SENT + 360, is: "unused held 0" }, "a node that is a little behind frees nothing");
});

// A chain can take back its last blocks: then the payment that was cancelled there can still land.
test("open too: expired, cancelled or spent on another transfer, but inside the margin", async () => {
  assert.deepEqual(said(await node({ age: 300 }).ask()), { state: "open", until: SENT + 360, is: "expired pending_finality 0" });
  assert.deepEqual(said(await node({ age: 360 }).ask()), { state: "open", until: SENT + 360, is: "expired pending_finality 60" });
  for (const [branch, tx] of [["cancelled", [event(CANCELED)]], ["other_transfer", [event(USED), transfer(OTHER, 10000)]]]) {
    assert.deepEqual(said(await node({ age: 10, used: true, tx }).ask()), { state: "open", until: SENT + 70, is: `${branch} pending_finality 0` });
    assert.deepEqual(said(await node({ age: 70, used: true, tx }).ask()), { state: "open", until: SENT + 70, is: `${branch} pending_finality 60` });
    assert.deepEqual(said(await node({ age: 50, off: 200, used: true, tx }).ask()), { state: "open", until: SENT + 70, is: `${branch} pending_finality 40` }, "by the chain's own clock");
    assert.equal((await node({ age: 72, used: true, tx }).ask()).state, "never");
  }
});

test("a node that gives the block of the cancellation without a time frees nothing", async () => {
  for (const eventTime of [null, "", "0x0", "-0x1", -5, "soon"]) assert.deepEqual(await node({ age: 20, used: true, tx: [event(CANCELED)], eventTime }).ask(), { state: "unknown" }, String(eventTime));
});

test("this service's clock runs ahead of the chain: a payment that landed right after it was sent is still found", async () => {
  for (const off of [90, 200, 299]) assert.deepEqual(said(await node({ age: 100, off, usedAt: 2, used: true, tx: paidTx }).ask()), { state: "landed", tx: TX, is: "this_payment paid 98" }, `${off} s`);
});

test("cancelled after it had expired: found too, and free once that is a minute old", async () => {
  const late = { used: true, tx: [event(CANCELED)], usedAt: 500 };
  assert.deepEqual(said(await node({ ...late, age: 510 }).ask()), { state: "open", until: SENT + 560, is: "cancelled pending_finality 10" });
  assert.deepEqual(said(await node({ ...late, age: 800 }).ask()), { state: "never", is: "cancelled free 300" });
  assert.deepEqual(said(await node({ ...late, age: 800, range: 100 }).ask()), { state: "never", is: "cancelled free 300" });
  assert.deepEqual(await node({ ...late, age: 86_000, range: 100 }).ask(), { state: "unknown", unclear: true }, "too far back for this node");
});

test("check: where it was read, in the chain's own time", async () => {
  const at = { network: NET, asset: USDC, nonce: NONCE, block_tag: "latest", block: 5_000_000, margin_rule: "more_than", margin_seconds: 60 };
  assert.deepEqual((await node({ age: 361 }).ask()).check, { branch: "expired", verdict: "free", ...at, block_time: SENT + 361, valid_before: SENT + 300, observed_seconds: 61 });
  assert.deepEqual((await node({ age: 299 }).ask()).check, { branch: "unused", verdict: "held", ...at, block_time: SENT + 299, valid_before: SENT + 300, observed_seconds: 0 });
  // The block of the event, a block every 2 s: 10 s after the payment was sent.
  const event10 = { ...at, block_time: SENT + 60, event_block: 5_000_000 - 25, event_block_time: SENT + 10, observed_seconds: 50 };
  assert.deepEqual((await node({ age: 60, used: true, tx: paidTx }).ask()).check, { branch: "this_payment", verdict: "paid_provisional", ...event10 });
  assert.deepEqual((await node({ age: 60, used: true, tx: [event(CANCELED)] }).ask()).check, { branch: "cancelled", verdict: "pending_finality", ...event10 });
  assert.deepEqual((await node({ age: 60, used: true, tx: [event(USED), transfer(OTHER, 10000)] }).ask()).check, { branch: "other_transfer", verdict: "pending_finality", ...event10 });
  // "For ever" has more digits than a number in a structured header may have.
  for (const [validBefore, there] of [[999_999_999_999_999, true], [1e15, false], [Number(2n ** 256n - 1n), false]]) assert.equal("valid_before" in (await node({ age: 60 }).ask({ ...terms, validBefore })).check, there);
});

test("check: names the authorization that was read, by its own nonce", async () => {
  // Two signatures for one payment id have a nonce each, and the chain can say something else about either.
  const second = `0x${"08".repeat(32)}`;
  const one = node({ age: 400 });
  for (const nonce of [NONCE, second]) {
    const { check: c } = await one.ask({ ...terms, nonce });
    assert.deepEqual([c.network, c.asset, c.nonce, c.verdict], [NET, USDC, nonce, "free"]);
    const call = one.seen.filter(([, method]) => method === "eth_call").at(-1)[2];
    assert.equal(call[0].to, c.asset);
    assert.ok(call[0].data.endsWith(c.nonce.slice(2)), "the nonce in it is the one that was asked about");
    assert.equal(Number(call[1]), c.block, "at the block that it names");
    assert.equal(one.seen.find(([, method]) => method === "eth_getBlockByNumber")[2][0], c.block_tag);
  }
});

test("what somebody needs to look a payment up himself: its names and its end, and neither the payer nor an endless number", () => {
  assert.deepEqual(lookUp({ ...terms, nonce: NONCE, validBefore: 999_999_999_999_999 }), { network: NET, asset: USDC, nonce: NONCE, valid_before: 999_999_999_999_999 });
  assert.deepEqual(lookUp({ ...terms, nonce: NONCE, validBefore: 1e15 }), { network: NET, asset: USDC, nonce: NONCE });
});

test("check: whoever does the subtraction again gets observed_seconds, and the rule gives the verdict", async () => {
  const seen = new Set();
  for (const how of [{}, { used: true, tx: paidTx }, { used: true, tx: [event(CANCELED)] }, { used: true, tx: [event(USED), transfer(OTHER, 10000)] }]) for (const age of [10, 40, 69, 70, 71, 72, 200, 299, 300, 301, 359, 360, 361, 400]) {
    const { check: c } = await node({ ...how, age }).ask();
    const from = c.valid_before ?? c.event_block_time;
    assert.equal(c.observed_seconds, Math.max(c.block_time - from, 0));
    assert.equal(c.margin_rule, "more_than");
    const over = c.block_time - from > c.margin_seconds;
    assert.equal(c.verdict, c.branch === "this_payment" ? (over ? "paid" : "paid_provisional") : over ? "free" : c.branch === "unused" ? "held" : "pending_finality");
    seen.add(c.verdict);
  }
  assert.equal(seen.size, 5);
});

test("unknown: whatever leaves doubt", async () => {
  const token = `0x${"d4".repeat(20)}`;
  for (const [why, n] of Object.entries({
    "used, no event found": node({ used: true }),
    "the event, but no transfer after it": node({ used: true, tx: [event(USED)] }),
    "the transfer before the event": node({ used: true, tx: [transfer(SELLER, 10000), event(USED)] }),
    "a transfer of another token": node({ used: true, tx: [event(USED), transfer(SELLER, 10000, token)] }),
    "a failed transaction": node({ used: true, tx: paidTx, status: 0 }),
    "no authorizationState": node({ used: "garbage" }),
  })) assert.deepEqual(await n.ask(), { state: "unknown", unclear: true }, why);
  for (const [why, n] of Object.entries({
    "no node answers": node({ age: 361, fail: { "one.test": true, "two.test": true } }),
    "a block without a time": node({ age: NaN }),
    "a time beyond all numbers": node({ times: { "one.test": "1e999", "two.test": "1e999" } }),
    "every node hangs far behind": node({ age: 361, off: 301 }),
    "every node is far ahead": node({ age: 361, off: -301 }),
  })) assert.deepEqual(await n.ask(), { state: "unknown" }, why);
  assert.deepEqual(await node({ age: 361 }).ask({ ...terms, network: "solana:x" }), { state: "unknown" });
  assert.deepEqual(await node({ age: 361 }).ask(null), { state: "unknown" });
  const second = node({ age: 361, fail: { "one.test": true } });
  assert.equal((await second.ask()).state, "never", "one node down: the next is asked");
  const behind = node({ age: 361, times: { "one.test": hex(SENT - 86_400) } });
  assert.deepEqual(said(await behind.ask()), { state: "never", is: "expired free 61" }, "and so when one stands still");
});

test("a node whose transaction hash isn't one is not believed", async () => {
  for (const hash of [undefined, "", "0x12", `${TX}\r\nx-more: 1`, `${TX}", verdict=paid`]) {
    const answers = async (_url, { body }) => {
      const { method, params } = JSON.parse(body);
      const result = method === "eth_getBlockByNumber" ? { number: params[0] === "latest" ? hex(5_000_000) : params[0], timestamp: hex(SENT + 100 - (params[0] === "latest" ? 0 : (5_000_000 - Number(params[0])) * 2)) }
        : method === "eth_call" ? word("0x1")
          : method === "eth_getLogs" ? [{ ...event(USED), logIndex: "0x28", transactionHash: hash, blockNumber: hex(5_000_000 - 45) }]
            : { status: "0x1", logs: [{ ...event(USED), logIndex: "0x28" }, { ...transfer(SELLER, 10000), logIndex: "0x29" }] };
      return new Response(JSON.stringify({ result }));
    };
    const rail = createRail({ rpcs: { [NET]: ["https://one.test"] }, log: { warn() {} }, now: () => (SENT + 100) * 1000, fetchImpl: answers });
    assert.deepEqual(await rail.outcome(terms, SENT * 1000), { state: "unknown" }, String(hash));
  }
});

test("at most so many look-ups a minute", async () => {
  let clock = (SENT + 999) * 1000;
  const rail = createRail({ maxPerMinute: 2, now: () => clock, rpcs: { [NET]: ["https://one.test"] }, log: { warn() {} }, fetchImpl: async (_u, { body }) => new Response(JSON.stringify({ result: JSON.parse(body).method === "eth_call" ? word("0x0") : { number: "0x64", timestamp: hex(SENT + 999) } })) });
  const ask = async () => { const { state, skipped } = await rail.outcome(terms, SENT * 1000); return skipped ? `${state}, nobody was asked` : state; };
  assert.deepEqual([await ask(), await ask(), await ask()], ["never", "never", "unknown, nobody was asked"]);
  clock += 60_000;
  assert.equal(await ask(), "never");
});

test("one payer gets a part of that, and a look-up ends in time", async () => {
  let clock = (SENT + 999) * 1000, hang = false;
  const rail = createRail({ maxPerPayer: 2, maxMs: 40, now: () => clock, rpcs: { [NET]: ["https://one.test", "https://two.test"] }, log: { warn() {} }, fetchImpl: async (_u, { body }) => (hang ? new Promise(() => {}) : new Response(JSON.stringify({ result: JSON.parse(body).method === "eth_call" ? word("0x0") : { number: "0x64", timestamp: hex(SENT + 999) } }))) });
  const ask = async (from) => (await rail.outcome({ ...terms, from }, SENT * 1000)).state;
  assert.deepEqual([await ask(BUYER), await ask(BUYER), await ask(BUYER), await ask(OTHER)], ["never", "never", "unknown", "never"]);
  clock += 60_000;
  hang = true;
  const from = Date.now();
  assert.deepEqual(await rail.outcome(terms, SENT * 1000), { state: "unknown", skipped: true }, "cut short, so a next look may say more");
  assert.ok(Date.now() - from < 2000);
});

test("the name of an authorization: the same however it is written, null without one, unreadable when it isn't two hex strings", () => {
  const option = { network: NET, asset: USDC.toUpperCase().replace("0X", "0x") };
  const name = (authorization) => authorizationOf({ payload: { authorization } }, option);
  const one = name({ from: BUYER, nonce: NONCE });
  assert.equal(one, `${NET} ${USDC} ${BUYER} ${NONCE}`);
  assert.equal(name({ from: BUYER.toUpperCase(), nonce: NONCE.slice(2).toUpperCase() }), one);
  for (const none of [{ payload: { transaction: "AA==" } }, { payload: null }, {}, null, 5]) assert.equal(authorizationOf(none, option), null);
  assert.equal(authorizationOf({ payload: { authorization: { from: BUYER, nonce: NONCE } } }, undefined), null);
  // Something a buyer added on a network that knows no authorizations.
  for (const network of ["solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", "xrpl:0", undefined]) for (const authorization of [{}, { from: BUYER, nonce: NONCE }]) assert.equal(authorizationOf({ payload: { transaction: "AA==", authorization } }, { ...option, network }), null);
  for (const odd of [{}, 5, "x", { from: BUYER }, { from: BUYER, nonce: [NONCE] }, { from: BUYER, nonce: "0x7" }, { from: { toString: 1 }, nonce: NONCE }, { from: BUYER, nonce: 7 }]) assert.equal(name(odd), "unreadable", JSON.stringify(odd));
});

test("described from the server's own option; anything else than an EIP-3009 payment is not readable", () => {
  const payload = { authorization: { from: BUYER.toUpperCase().replace("0X", "0x"), to: SELLER, value: "10000", nonce: NONCE, validAfter: "0", validBefore: String(SENT + 300) }, signature: "0x" };
  const option = { network: NET, asset: USDC };
  assert.deepEqual(describePayment({ payload, accepted: { asset: OTHER } }, option), terms);
  for (const [p, o] of [[{ payload: { transaction: "AA==" } }, option], [{ payload }, { network: "eip155:1", asset: USDC }], [{ payload }, undefined], [{ payload: { authorization: { ...payload.authorization, nonce: "1" } } }, option], [{ payload: { authorization: { ...payload.authorization, value: "x" } } }, option], [{ payload: { ...payload, permit2Authorization: {} } }, option], [null, option]]) assert.equal(describePayment(p, o), null);
});
