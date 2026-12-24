// payment-lock.js: one payment at a time, and one answer for it, in one process and over a store that several share.
import test from "node:test";
import assert from "node:assert/strict";
import Module from "node:module";
const { createRequire } = Module;
import { xdr, Address, Keypair, Contract, Account, TransactionBuilder, Networks, Operation } from "@stellar/stellar-sdk";
import { createPaymentLock, keyOf, endOf } from "../src/payment-lock.js";

const quiet = { warn() {} };
const KEY = "eip155:8453:0xabc:1";
const POLYGON = "eip155:137";
// Redis as src/answer-store.js offers it. broken: the calls that fail; done: those that were made.
const shared = (now = Date.now) => {
  const kept = new Map(), s = { kept, broken: new Set(), done: [] };
  const live = (k) => (kept.get(k)?.until > now() ? kept.get(k) : null);
  const calls = { get: live, put: (k, v) => { kept.set(k, v); }, claim: (k, v) => { const was = live(k); if (!was) kept.set(k, v); return was; }, replace: (k, is, v) => { const was = live(k); if (!was || !is(was)) return false; if (v) kept.set(k, v); else kept.delete(k); return true; }, del: (k) => { kept.delete(k); } };
  for (const [name, f] of Object.entries(calls)) s[name] = async (...args) => { s.done.push(name); if (s.broken.has(name)) throw new Error("down"); return f(...args); };
  return s;
};
const strict = { strict: true };
const pause = (ms) => new Promise((r) => setTimeout(r, ms));
// What each of them hears, one after the other; a hold that was free is let go.
const states = async (...locks) => {
  const out = [];
  for (const l of locks) { const x = await l.take(KEY); if (!x.refused) { await x.done(false); await pause(5); } out.push(x.refused); }
  return out;
};

test("one hold at a time; let go it is free, paid it stays used until its time", async () => {
  let clock = 1_000_000;
  const store = shared(() => clock);
  const options = { store, now: () => clock, log: quiet, keepMs: 60_000 };
  const a = createPaymentLock(options), b = createPaymentLock(options), alone = createPaymentLock({ ...options, store: null });
  for (const locks of [[a, b], [alone]]) {
    const one = await locks[0].take(KEY);
    assert.deepEqual([one.refused, one.key], [null, KEY]);
    assert.deepEqual(await states(...locks), locks.map(() => "in_use"));
    assert.equal((await locks[0].take("another")).refused, null);
    await one.done(false);
    await pause(5);
    assert.deepEqual(await states(...locks), locks.map(() => null));
    const two = await locks[0].take(KEY);
    assert.equal(await two.done(true), true);
    assert.equal(await two.done(false), false, "the first word counts");
    await pause(5);
    assert.deepEqual(await states(...locks), locks.map(() => "used"));
    clock += 59_999;
    assert.deepEqual(await states(...locks), locks.map(() => "used"));
    clock += 1;
    assert.deepEqual(await states(...locks), locks.map(() => null));
  }
  assert.equal((await a.take("eip155:8453:ambiguous")).refused, "ambiguous");
});

test("a payment made to break whoever reads it is refused, and stands in nobody's way", async () => {
  const lock = createPaymentLock(), odd = { toString: 1, valueOf: 1 }, authorization = { from: "0x1", nonce: "0x2" };
  for (const p of [{ accepted: { network: odd }, payload: { authorization } }, { accepted: { network: "eip155:8453" }, payload: { authorization: { ...authorization, from: odd } } }]) {
    const key = keyOf(p);
    assert.match(key, /:ambiguous$/);
    assert.deepEqual([(await lock.take(key)).refused, (await lock.take(key)).refused, await lock.standing(key)], ["ambiguous", "ambiguous", null]);
  }
});

test("a used payment stays known until keepMs after it was used and after it ran out, in the store too", async () => {
  const from = 1_800_000_000_000, keepMs = 1000, year = 366 * 86_400_000;
  for (const [end, runsOut] of [[undefined, 0], [null, 0], [from - 1, 0], [from + 300, 300], [from + year, year], [from + year + 1, year], [253_402_300_799_000, year]]) {
    let clock = from;
    const now = () => clock, store = shared(now);
    const [a, b] = [1, 2].map(() => createPaymentLock({ store, now, keepMs, log: quiet })), alone = createPaymentLock({ now, keepMs, log: quiet });
    assert.deepEqual([a.keepMs, a.usedUntil(end)], [keepMs, from + runsOut + keepMs], String(end));
    for (const l of [a, alone]) await (await l.take(KEY, { end })).done(true);
    await pause(5);
    const all = () => Promise.all([a, b, alone].map((l) => l.standing(KEY)));
    clock = from + runsOut + keepMs - 1;
    assert.deepEqual(await all(), ["used", "used", "used"], String(end));
    clock += 1;
    assert.deepEqual(await all(), [null, null, null], String(end));
  }
});

test("until when a payment can go through: as its payer signed it, else nothing", () => {
  const evm = (validBefore) => ({ payload: { authorization: { from: "0x1", nonce: "0x2", validBefore } } });
  const signed = { version: 1, header: { sender: "4xCCD", nonce: 7, expiry: 1_800_000_000 } };
  const ccd = (payload) => ({ accepted: { network: "ccd:1" }, payload });
  // The third and fourth as a facilitator reads them too. Next to what Concordium signed, anything can be written.
  for (const payment of [evm("1800000000"), evm(1_800_000_000), evm("0x6b49d200"), evm("0001800000000"), { ...evm("1800000000"), accepted: { network: "eip155:8453" } }, { ...evm("1800000000"), network: "base" }, { payload: { permit2Authorization: { deadline: "1800000000" } } }, ccd({ signedTransaction: signed }), ccd({ transaction: JSON.stringify(signed) }), ccd({ transaction: signed }), ccd({ signedTransaction: signed, authorization: { validBefore: "1" } })]) assert.equal(endOf(payment), 1_800_000_000_000, JSON.stringify(payment));
  assert.equal(endOf(evm("0")), 0);
  for (const [far, end] of [["9".repeat(13), 9_999_999_999_999_000], [String(2n ** 256n - 1n), 1.157920892373162e80], ["9".repeat(400), Infinity]]) assert.equal(endOf(evm(far)), end);
  for (const payment of [null, {}, { payload: null }, { payload: "x" }, evm(), evm(null), evm(""), evm(" "), evm("-1"), evm(-1), evm("1.5"), evm(1.5), evm("0x"), evm(true), evm(NaN), evm({ toString: 1, valueOf: 1 }), evm(["1", "2"]), { payload: { transaction: "AQAB" } }, ccd({ signedTransaction: {} }), ccd({ submittedTransaction: { hash: "aa".repeat(32) } }), ccd({ authorization: { validBefore: "1800000000" } }), { payload: { signedTxBlob: "12" } }]) assert.equal(endOf(payment), null, JSON.stringify(payment));
  for (const network of ["solana:x", "solana", "stellar:pubnet", "xrpl:0", "near:mainnet", "algorand:x"]) assert.equal(endOf({ ...evm("1800000000"), accepted: { network } }), null, `${network}: that isn't what was signed there`);
});

test("standing: used or in use, for as long as that counts, also when another process says so; it takes nothing", async () => {
  let clock = 1_000_000;
  const now = () => clock, store = shared(now);
  const [a, b] = [1, 2].map(() => createPaymentLock({ store, now, keepMs: 1000, log: quiet }));
  const alone = createPaymentLock({ now, keepMs: 1000, log: quiet });
  const all = () => Promise.all([a, b, alone].map((l) => l.standing(KEY)));
  assert.deepEqual(await all(), [null, null, null]);
  const [x, y] = [await a.take(KEY), await alone.take(KEY)];
  assert.deepEqual(await all(), ["in_use", "in_use", "in_use"]);
  assert.deepEqual(await a.within(x, () => Promise.all([a.standing(KEY), a.standing("another")])), [null, null], "not for the request that has it");
  assert.deepEqual([(await b.take(KEY)).refused, x.refused], ["in_use", null]);
  // Its hold ended, and another request took the payment since: that counts for it as well.
  await a.within(x, async () => {
    await x.done(false);
    await pause(5);
    assert.equal(await a.standing(KEY), null);
    const z = await b.take(KEY);
    assert.deepEqual([z.refused, await a.standing(KEY)], [null, "in_use"]);
    await z.done(true);
  });
  await y.done(true);
  await pause(5);
  assert.deepEqual(await all(), ["used", "used", "used"]);
  store.broken.add("get");
  assert.deepEqual(await all(), [null, "used", "used"], "the store doesn't say");
  store.broken.clear();
  clock += 1000;
  assert.deepEqual(await all(), [null, null, null]);
  assert.deepEqual(await states(a, b, alone), [null, null, null]);
  // Let go here, while the store could not hear it: free for this process.
  const z = await a.take("let-go");
  store.broken.add("replace");
  await z.done(false);
  await pause(5);
  assert.deepEqual([await a.standing("let-go"), await b.standing("let-go")], [null, "in_use"]);
});

test("many at once, over three processes: one gets it", async () => {
  const store = shared();
  const locks = [1, 2, 3].map(() => createPaymentLock({ store, log: quiet }));
  const got = await Promise.all(Array.from({ length: 30 }, (_, i) => locks[i % 3].take(KEY)));
  assert.equal(got.filter((x) => !x.refused).length, 1);
  assert.equal(got.filter((x) => x.refused === "in_use").length, 29);
});

test("a process that stopped: its hold ends in the store after storeMs; what it writes late doesn't touch the next one's", async () => {
  let clock = 1_000_000;
  const store = shared(() => clock);
  const [a, b] = [1, 2].map(() => createPaymentLock({ store, now: () => clock, storeMs: 1000, log: quiet }));
  const first = await a.take(KEY);
  clock += 999;
  assert.deepEqual(await states(b), ["in_use"]);
  clock += 1;
  const next = await b.take(KEY);
  assert.equal(next.refused, null);
  await first.done(false);
  await pause(5);
  assert.equal(store.kept.size, 1, "the next one's hold is still there");
  assert.deepEqual(await states(a), ["in_use"]);
});

test("work that takes longer than storeMs keeps its hold, for as long as it goes on", async () => {
  const store = shared();
  // One that stops: from then on nothing it says arrives.
  let stopped = false;
  const mine = Object.fromEntries(["get", "put", "claim", "replace", "del"].map((what) => [what, (...args) => (stopped ? new Promise(() => {}) : store[what](...args))]));
  const a = createPaymentLock({ store: mine, storeMs: 400, log: quiet }), b = createPaymentLock({ store, log: quiet });
  const slow = await a.take(KEY);
  for (let i = 0; i < 4; i++) { await pause(150); assert.deepEqual(await states(b), ["in_use"]); }
  await slow.done(true);
  await pause(5);
  const asked = store.done.length;
  await pause(200);
  assert.equal(store.done.length, asked, "it has nothing more to say");
  assert.deepEqual(await states(b), ["used"], "and what it said last stays");
  await a.take("another");
  stopped = true;
  await pause(450);
  assert.equal((await b.take("another")).refused, null);
  // Nor longer than stuckMs, when nobody ends it.
  await createPaymentLock({ store, storeMs: 60, stuckMs: 100, log: quiet }).take("forgotten");
  await pause(250);
  assert.equal((await b.take("forgotten")).refused, null);
});

test("work that goes on keeps its hold also when the store fails to hear so twice in a row", async () => {
  const store = shared(), b = createPaymentLock({ store, log: quiet });
  let failing = 2;
  const a = createPaymentLock({ storeMs: 800, log: quiet, store: { ...store,
    claim: async (...args) => { const there = await store.claim(...args); await pause(30); return there; },
    replace: async (...args) => { if (failing-- > 0) throw new Error("reset"); return store.replace(...args); } } });
  const slow = await a.take(KEY), end = Date.now() + 1200;
  while (Date.now() < end) { assert.deepEqual(await states(b), ["in_use"]); await pause(3); }
  assert.ok(failing < 0);
  await slow.done(true);
});

test("a store that is away stops nobody, and hears it later", async () => {
  const store = shared();
  const [a, b] = [1, 2].map(() => createPaymentLock({ store, log: quiet, againMs: [10, 10] }));
  store.broken = new Set(["claim"]);
  const one = await a.take(KEY);
  assert.equal(one.refused, null);
  assert.deepEqual(await states(a), ["in_use"], "this process knows it all the same");
  store.broken = new Set(["put"]);
  assert.equal(await one.done(true), true);
  await pause(5);
  store.broken = new Set();
  await pause(30);
  assert.deepEqual(await states(a, b), ["used", "used"]);
});

test("what another process holds is asked again; while the store is away, the last word on a used one counts", async () => {
  const store = shared();
  const [a, b] = [1, 2].map(() => createPaymentLock({ store, log: quiet, againMs: [] }));
  await (await a.take(KEY)).done(true);
  await pause(5);
  assert.deepEqual(await states(b), ["used"]);
  store.broken = new Set(["claim"]);
  assert.deepEqual(await states(b, b), ["used", "used"]);
  store.broken = new Set();
  store.kept.clear();
  assert.deepEqual(await states(b, a), [null, "used"], "gone from the store: free again, but not for the process it paid at");
});

test("a call to the store that fails once is made once more, and finds its own word when it was written all the same", async () => {
  for (const written of [false, true]) {
    const store = shared();
    const { claim } = store;
    let failed = 0;
    const [a, b] = [1, 2].map((n) => createPaymentLock({ store: { ...store, claim: async (...args) => { if (n === 1 && !failed++) { if (written) await claim(...args); throw new Error("reset"); } return claim(...args); } }, log: quiet, againMs: [] }));
    const one = await a.take(KEY, { strict: true });
    assert.equal(one.refused, null, `written: ${written}`);
    assert.deepEqual(await states(b), ["in_use"]);
    assert.equal(await one.done(true), true);
    assert.deepEqual(await states(b), ["used"]);
  }
});

test("a store that hangs is not waited for longer than waitMs", async () => {
  const never = () => new Promise(() => {});
  const lock = createPaymentLock({ store: { get: never, put: never, claim: never, del: never }, waitMs: 50, log: quiet, againMs: [] });
  const from = Date.now();
  const hold = await lock.take(KEY);
  assert.equal(hold.refused, null);
  assert.equal(await hold.done(true), true);
  assert.equal((await lock.take(KEY, { strict: true })).refused, "used");
  assert.equal((await lock.take("another", { strict: true })).refused, "unknown");
  assert.ok(Date.now() - from < 1000);
});

test("a store that is full for the day still hears about a payment", async () => {
  const store = shared();
  const full = Object.fromEntries(["put", "claim"].map((what) => [what, async (k, v, o) => { if (!o?.always) throw new Error("today's bytes are used up"); return store[what](k, v, o); }]));
  const [a, b] = [1, 2].map(() => createPaymentLock({ store: { ...store, ...full }, log: quiet, againMs: [] }));
  const one = await a.take(KEY);
  assert.deepEqual(await states(b), ["in_use"]);
  await one.done(true);
  await pause(5);
  assert.deepEqual(await states(b), ["used"]);
  const two = await a.take("another", { strict: true });
  store.kept.clear();
  assert.equal(await two.done(true), true);
});

test("strict: nothing without the store's word, at the start and at the end", async () => {
  const store = shared();
  const [a, b] = [1, 2].map(() => createPaymentLock({ store, log: quiet, againMs: [10] }));
  store.broken = new Set(["claim"]);
  assert.equal((await a.take(KEY, strict)).refused, "unknown");
  store.broken = new Set();
  const one = await a.take(KEY, strict);
  assert.equal(one.refused, null);
  store.broken = new Set(["replace", "claim"]);
  assert.equal(await one.done(true), false, "not written down: no answer");
  store.broken = new Set();
  await pause(30);
  assert.deepEqual(await states(a, b), [null, null], "and the payment is free again");
  const two = await b.take(KEY, strict);
  assert.equal(await two.done(true), true);
  assert.deepEqual(await states(a, b), ["used", "used"]);
});

test("strict: written down, but the store's answer got lost: no answer, and the same payment can go again right away", async () => {
  const store = shared(), { claim, replace } = store;
  let line = "good";
  const reset = () => { throw new Error("reset"); };
  store.replace = async (...args) => { if (line === "gone") reset(); const out = await replace(...args); if (line === "breaks") { line = "gone"; reset(); } return out; };
  store.claim = async (...args) => (line === "gone" ? reset() : claim(...args));
  const [a, b] = [1, 2].map(() => createPaymentLock({ store, log: quiet, againMs: [60_000] }));
  const one = await a.take(KEY, strict);
  line = "breaks";
  assert.equal(await one.done(true), false);
  await pause(5);
  line = "good";
  assert.deepEqual(await states(b), ["used"], "another process reads what was written");
  const again = await a.take(KEY, strict);
  assert.equal(again.refused, null, "but here it is known that no answer went out");
  await again.done(false);
  await pause(5);
  assert.deepEqual(await states(b), [null], "and that is heard elsewhere too");
});

// What a store does late: the call that comes when `next` is set waits until go() is called, and only then does its work.
const late = (store, what) => {
  const does = store[what];
  let go;
  const gate = new Promise((ok) => { go = ok; });
  const s = { next: true, asked: false, go };
  store[what] = async (...args) => { if (s.next) { s.next = false; s.asked = true; await gate; } return does(...args); };
  return s;
};
const wordIn = (store) => [...store.kept.values()].map((e) => e.body.toString().split(" ")[0]);

test("what the store does late never undoes the last word: used stays used", async () => {
  // Its hold is gone from the store; the call that writes it anew comes in only while "used" is being written.
  const store = shared(), a = createPaymentLock({ store, storeMs: 400, waitMs: 30, log: quiet, againMs: [] }), b = createPaymentLock({ store, log: quiet });
  const one = await a.take(KEY, strict);
  store.kept.clear();
  const claim = late(store, "claim"), slow = store.claim;
  while (!claim.asked) await pause(5);
  await pause(40); // no longer waited for, and well before it is told again
  store.claim = async (...args) => { claim.go(); await pause(5); return slow(...args); };
  assert.equal(await one.done(true), true);
  assert.deepEqual(wordIn(store), ["used"]);
  // The same, with the call that writes over it.
  const two = await a.take("another", strict), replace = late(store, "replace");
  while (!replace.asked) await pause(5);
  await pause(40);
  assert.equal(await two.done(true), true);
  replace.go();
  await pause(10);
  assert.deepEqual(wordIn(store), ["used", "used"]);
  assert.equal((await b.take("another")).refused, "used");
});

test('strict: "used" that the store wrote too late, after no answer was given, goes away again', async () => {
  const store = shared(), [a, b] = [1, 2].map(() => createPaymentLock({ store, waitMs: 30, log: quiet, againMs: [40, 40] }));
  for (const same of [true, false]) {
    const one = await a.take(KEY, strict);
    store.kept.clear();
    const claim = late(store, "claim");
    assert.equal(await one.done(true), false);
    claim.go();
    await pause(5);
    assert.deepEqual(wordIn(store), ["used"]);
    if (!same) await pause(100);
    const again = await (same ? a : b).take(KEY, strict);
    assert.equal(again.refused, null, same ? "at once here" : "a little later elsewhere");
    await again.done(false);
    await pause(5);
  }
});

test('strict: what was let go because the store was slow writes nothing more', async () => {
  const store = shared(), a = createPaymentLock({ store, waitMs: 150, log: quiet, againMs: [100, 100] });
  const one = await a.take(KEY, strict), replace = late(store, "replace");
  assert.equal(await one.done(true), false);
  await pause(5);
  assert.equal(store.kept.size, 0, "let go");
  replace.go();
  await pause(5);
  assert.equal(store.kept.size, 0, "and it stays free");
  // A word that was on its way already, and lands after the one that was there went away.
  const two = await a.take(KEY, strict), [[name, inUse]] = store.kept;
  store.kept.clear();
  const claim = late(store, "claim"), paid = two.done(true);
  while (!claim.asked) await pause(1);
  store.kept.set(name, inUse);
  assert.equal(await paid, false);
  await pause(5);
  assert.equal(store.kept.size, 0);
  claim.go();
  await pause(5);
  assert.deepEqual(wordIn(store), ["used"]);
  await pause(300);
  assert.equal(store.kept.size, 0, "looked for once more");
});

test("let go while the store is being told that it goes on: that is heard after it, not before", async () => {
  const store = shared(), a = createPaymentLock({ store, storeMs: 60, log: quiet, againMs: [60_000] });
  const one = await a.take(KEY);
  store.kept.clear();
  const claim = late(store, "claim");
  while (!claim.asked) await pause(5);
  await one.done(false);
  await pause(5);
  claim.go();
  await pause(10);
  assert.equal(store.kept.size, 0);
});

test("a payment sent again before the store heard that it was let go: taken over, by one", async () => {
  for (const how of ["the reply gets lost", "another process was first"]) {
    const store = shared(), { replace } = store, [a, b] = [1, 2].map(() => createPaymentLock({ store, log: quiet, againMs: [60_000] }));
    const one = await a.take(KEY);
    store.broken = new Set(["replace"]);
    await one.done(false);
    await pause(5);
    store.broken = new Set();
    let other = null;
    store.replace = async (...args) => {
      store.replace = replace;
      if (how === "the reply gets lost") { await replace(...args); throw new Error("reset"); }
      store.kept.clear();
      other = await b.take(KEY);
      return replace(...args);
    };
    const again = await a.take(KEY);
    assert.equal(again.refused, other ? "in_use" : null, how);
    await (other ?? again).done(false);
    await pause(5);
    assert.deepEqual(await states(a, b), [null, null], how);
  }
});

test("a hold that was lost, and one that is told slowly", async () => {
  // One call that fails is not the end of a hold: it is told four times as often as needed.
  const store = shared(), { replace } = store, [a, b] = [1, 2].map(() => createPaymentLock({ store, storeMs: 300, log: quiet, againMs: [] }));
  const one = await a.take(KEY);
  store.replace = async () => { store.replace = replace; throw new Error("reset"); };
  await pause(400);
  assert.deepEqual(await states(b), ["in_use"]);
  // It paid, whoever holds it by now.
  store.kept.clear();
  const other = await b.take(KEY);
  assert.equal(other.refused, null);
  await one.done(true);
  await pause(5);
  assert.deepEqual(wordIn(store), ["used"]);
  // Slower than it is told: that doesn't add up to a queue.
  const slow = shared(), was = slow.replace, c = createPaymentLock({ store: slow, storeMs: 30, log: quiet });
  const two = await c.take(KEY, strict);
  let calls = 0;
  slow.replace = async (...args) => { calls++; await pause(30); return was(...args); };
  await pause(200);
  calls = 0;
  await two.done(true);
  assert.ok(calls <= 2, `${calls} calls before its last word was heard`);
});

test("memory: a hold that nobody ended doesn't take the next one's away, and the oldest go first when it is full", async () => {
  let clock = 1_000_000;
  const lock = createPaymentLock({ now: () => clock, stuckMs: 1000, max: 2, log: quiet });
  const one = await lock.take(KEY);
  clock += 1000;
  assert.equal((await lock.take(KEY)).refused, null);
  await one.done(false);
  assert.equal((await lock.take(KEY)).refused, "in_use");
  await lock.take("b");
  await lock.take("c");
  assert.deepEqual([(await lock.take("c")).refused, (await lock.take(KEY)).refused], ["in_use", null]);
});

test("up: not while the store refuses to write, and again when it does", async () => {
  let clock = 0;
  const store = shared(() => clock), lock = createPaymentLock({ store, now: () => clock, log: quiet, upMs: 1000, downMs: 100 });
  for (let i = 0; i < 5; i++) assert.equal(lock.up, true);
  assert.equal(store.done.length, 1, "asked once, not for every visitor");
  store.broken = new Set(["put", "claim"]);
  clock += 1000;
  assert.equal(lock.up, true, "asked, but not heard yet");
  await pause(5);
  assert.equal(lock.up, false);
  const asked = store.done.length;
  for (let i = 0; i < 5; i++) assert.equal(lock.up, false);
  assert.equal(store.done.length, asked, "not asked again for every visitor");
  store.broken = new Set();
  clock += 100;
  lock.up;
  await pause(5);
  assert.equal(lock.up, true);
  // A payment that can't be claimed says so right away; one that only leaves doesn't say that writing works again.
  const hold = await lock.take(KEY);
  store.broken = new Set(["claim"]);
  await lock.take("another");
  assert.equal(lock.up, false);
  await hold.done(false);
  await pause(5);
  assert.equal(lock.up, false);
  store.ready = false;
  store.broken = new Set();
  clock += 100;
  lock.up;
  await pause(5);
  assert.equal(lock.up, false, "not connected");
  assert.equal(createPaymentLock().up, true);
});

test("strict: held so long that another process has it by now: no answer here, and that one's hold stays", async () => {
  let clock = 1_000_000;
  const store = shared(() => clock);
  const [a, b] = [1, 2].map(() => createPaymentLock({ store, now: () => clock, storeMs: 1000, log: quiet, againMs: [] }));
  const slow = await a.take(KEY, { strict: true });
  clock += 1000;
  const next = await b.take(KEY, { strict: true });
  assert.equal(next.refused, null);
  assert.equal(await slow.done(true), false);
  assert.equal(await next.done(true), true);
  await pause(5);
  assert.deepEqual(await states(a, b), ["used", "used"]);
});

test("within a hold: the same payment is handed on once, to code of that request only", async () => {
  const lock = createPaymentLock({ log: quiet });
  const hold = await lock.take(KEY);
  await lock.within(hold, async () => {
    await pause(1);
    assert.equal((await lock.take("another")).refused, null);
    const again = await lock.take(KEY);
    assert.equal(again, hold);
    assert.equal((await lock.take(KEY)).refused, "in_use", "once");
    again.done(true);
  });
  assert.equal(await hold.done(false), false, "whoever settled it said so first");
  assert.equal((await lock.take(KEY)).refused, "used");
  const over = await lock.take("over");
  over.done(false);
  const next = await lock.within(over, () => lock.take("over"));
  assert.ok(!next.refused && next !== over, "a hold that ended is not handed on");
});

test("within a hold that ends: what it said last stays, in the store too", async () => {
  let clock = 1_000_000;
  const store = shared(() => clock);
  const [a, b] = [1, 2].map(() => createPaymentLock({ store, now: () => clock, storeMs: 60_000, log: quiet }));
  const before = await a.take(KEY);
  await before.done(true);
  await pause(5);
  assert.equal((await a.within(before, () => a.take(KEY))).refused, "used");
  // It ends while the store is being asked whether it is still this one's.
  const during = await a.take("another");
  const again = a.within(during, () => a.take("another"));
  await during.done(true);
  assert.equal((await again).refused, "used");
  await pause(5);
  clock += 60_000;
  assert.deepEqual([(await b.take(KEY)).refused, (await b.take("another")).refused], ["used", "used"]);
});

test("let go while a slow store was still being told that it goes on: it stays let go", async () => {
  const store = shared(), { replace } = store;
  const a = createPaymentLock({ store, storeMs: 400, waitMs: 100, log: quiet, againMs: [] });
  const hold = await a.take(KEY);
  let told = false;
  store.replace = async (...args) => { told = true; await pause(200); return replace(...args); };
  while (!told) await pause(2);
  store.replace = replace;
  store.kept.clear();
  await pause(120); // and is no longer waited for
  await hold.done(false);
  await pause(200);
  assert.equal(store.kept.size, 0);
});

test("within a hold that another process has by now: refused, and the one that has it goes on", async () => {
  for (const used of [false, true]) {
    let clock = 1_000_000;
    const store = shared(() => clock);
    const [a, b] = [1, 2].map(() => createPaymentLock({ store, now: () => clock, storeMs: 60_000, log: quiet }));
    const slow = await a.take(KEY);
    clock += 60_000; // this process stood still for that long
    const next = await b.take(KEY);
    if (used) { await next.done(true); await pause(5); }
    assert.equal((await a.within(slow, () => a.take(KEY))).refused, used ? "used" : "in_use");
    await slow.done(false);
    await pause(5);
    if (!used) assert.equal(await next.done(true), true);
    await pause(5);
    assert.deepEqual(await states(b, a), ["used", "used"]);
  }
  // Nobody took it meanwhile: it is this one's again. And a store that is away doesn't stop it.
  for (const broken of [[], ["replace", "claim"]]) {
    let clock = 1_000_000;
    const store = shared(() => clock);
    const [a, b] = [1, 2].map(() => createPaymentLock({ store, now: () => clock, storeMs: 60_000, log: quiet }));
    const slow = await a.take(KEY);
    clock += 60_000;
    store.broken = new Set(broken);
    assert.equal(await a.within(slow, () => a.take(KEY)), slow);
    store.broken = new Set();
    assert.deepEqual(await states(b), [broken.length ? null : "in_use"]);
    await slow.done(false);
  }
});

test('the key is what is signed, not what a sender can write around it', async () => {
  const on = (network, payload) => keyOf({ x402Version: 2, accepted: { network }, payload });
  // One that is on chain already: its hash is public, so with another ticket (or none) it is not the buyer's.
  const sent = (hash, ticket, more) => on('ccd:x', { submittedTransaction: { hash: hash.repeat(32), ticket, ...more } });
  assert.equal(sent('AA', 'mine'), sent('aa', 'mine', { resource: 'z' }));
  assert.equal(new Set([sent('aa', 'mine'), sent('aa', 'Mine'), sent('aa'), sent('bb', 'mine')]).size, 4);
  const evm = (nonce) => ({ authorization: { from: '0xA', nonce } });
  const permit = (nonce) => ({ permit2Authorization: { from: '0xA', nonce } });
  assert.notEqual(on(POLYGON, evm('1')), on(POLYGON, evm('2')));
  assert.equal(on(POLYGON, permit('1')), on(POLYGON, { ...permit('1'), z: 1 }));
  assert.equal(on(POLYGON, permit('7')), on(POLYGON, permit('007')), 'a nonce is a number');
  assert.equal(on(POLYGON, evm(`0x${'ab'.repeat(32)}`)), on(POLYGON, evm(`0x${'AB'.repeat(32)}`)));
  for (const nonce of [0, '', false]) assert.equal(on(POLYGON, { ...permit(nonce), z: 1 }), on(POLYGON, permit('0')), 'nought is a number too');
  for (const nonce of ['ab', '12']) assert.equal(on(POLYGON, evm(nonce.repeat(32))), on(POLYGON, evm(`0x${nonce.repeat(32)}`)), 'with or without 0x');
  const by = (from) => on(POLYGON, { authorization: { from, nonce: '1' } });
  assert.equal(by('AB'.repeat(20)), by(`0x${'ab'.repeat(20)}`));
  assert.equal(keyOf({ accepted: { network: 'made:up' }, payload: evm('1') }, POLYGON), on(POLYGON, evm('1')), 'the network it settles on, when that is known');
  // Concordium's signed transaction: an object, or its JSON as text, with anything around it.
  const signed = { version: 1, header: { sender: '4xCCD', nonce: 7, expiry: 1 }, payload: { amount: '1' } };
  const ccd = on('ccd:x', { signedTransaction: signed });
  for (const same of [{ signedTransaction: { ...signed, z: 1 } }, { transaction: JSON.stringify(signed) }, { transaction: ` ${JSON.stringify(signed, null, 1)}` }, { signedTransaction: { ...signed, header: { ...signed.header, nonce: '07' } } }]) assert.equal(on('ccd:x', same), ccd, JSON.stringify(same));
  assert.notEqual(on('ccd:x', { signedTransaction: { ...signed, header: { ...signed.header, nonce: 8 } } }), ccd);
  // Which one counts would be the facilitator's choice: refused, not guessed.
  const lock = createPaymentLock();
  for (const [network, payload] of [[POLYGON, { ...evm('1'), ...permit('1') }], [POLYGON, evm('x')], [POLYGON, evm()], [POLYGON, permit(null)], [POLYGON, { authorization: 'x' }], ['ccd:x', { signedTransaction: signed, submittedTransaction: { hash: 'aa'.repeat(32) } }], ['ccd:x', { signedTransaction: {} }], ['ccd:x', { submittedTransaction: { hash: ['aa'.repeat(32)] } }], ['ccd:x', {}]]) assert.equal((await lock.take(on(network, payload))).refused, 'ambiguous', JSON.stringify(payload));
});

test("a network whose library isn't here: every payment on it is refused, and the log says so once", async (t) => {
  const said = t.mock.method(console, 'error', () => {});
  const resolve = Module._resolveFilename;
  t.mock.method(Module, '_resolveFilename', (request, ...more) => {
    if (request === '@x402/avm') throw Object.assign(new Error(`Cannot find module '${request}'\nRequire stack:`), { code: 'MODULE_NOT_FOUND' });
    return resolve.call(Module, request, ...more);
  });
  const lock = createPaymentLock();
  for (const n of [1, 2]) assert.equal((await lock.take(keyOf({ payload: { paymentGroup: [`eHg${n}`], paymentIndex: 0 } }, 'algorand:x'))).refused, 'ambiguous');
  assert.deepEqual(said.mock.calls.map((c) => c.arguments), [["[payment-lock] refuses every payment on algorand: Cannot find module '@x402/avm'"]]);
  // And one that nobody has heard of, whatever it is called, goes by its text.
  assert.match(keyOf({ payload: { transaction: 'x' } }, 'constructor:x'), /^constructor:x:tx:/);
});

// The library a scheme reads its transactions with; null in a service that doesn't take payments on that network.
function library(scheme, name) {
  const here = createRequire(import.meta.url);
  let at;
  try { at = here.resolve(scheme); } catch { return null; }
  return createRequire(at)(name);
}
// Each payment below is a real transaction, and each other form of it is one that its scheme's library reads as the same one.
// Another signature under it doesn't make it another payment: a second one is made in a moment, by the payer or (not a valid
// one) by anyone.
async function known(network, payload, same, others) {
  const key = (p) => keyOf({ x402Version: 2, accepted: { network }, payload: p });
  const own = key(payload);
  assert.match(own, new RegExp(`^${network}:tx:[0-9a-f]{64}$`));
  for (const [what, p] of Object.entries(same)) assert.equal(key(p), own, what);
  for (const [what, p] of Object.entries(others)) assert.notEqual(key(p), own, what);
  // What the library can't read, nobody can settle: refused, and not known by its text.
  const lock = createPaymentLock();
  const field = Object.keys(payload)[0];
  for (const value of ['zz', 'eHg=', '12', '', undefined, null, ['eHg='], { a: 1 }, 7]) assert.equal((await lock.take(key({ ...payload, [field]: value }))).refused, 'ambiguous', JSON.stringify(value));
}

test("a Solana payment is known by its message, whoever filled the fee payer's signature in", async () => {
  const kit = library('@x402/svm', '@solana/kit');
  const [payer, feePayer] = await Promise.all([kit.generateKeyPairSigner(), kit.generateKeyPairSigner()]);
  const signed = async (version, data) => {
    let m = kit.setTransactionMessageFeePayer(feePayer.address, kit.createTransactionMessage({ version }));
    m = kit.setTransactionMessageLifetimeUsingBlockhash({ blockhash: payer.address, lastValidBlockHeight: 1n }, m);
    m = kit.appendTransactionMessageInstruction({ programAddress: 'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr', accounts: [{ address: payer.address, role: 2, signer: payer }], data: Buffer.from(data) }, m);
    return Buffer.from(kit.getBase64EncodedWireTransaction(await kit.partiallySignTransactionMessageWithSigners(m)), 'base64');
  };
  const read = (b) => Buffer.from(kit.getTransactionDecoder().decode(b).messageBytes).toString('hex');
  for (const version of ['legacy', 0, 1]) {
    const own = await signed(version, 'one');
    // Two signatures, the fee payer's first: before the message, or after it in version 1.
    const at = version === 1 ? own.length - 128 : 1;
    const other = (from, to) => { const b = Buffer.from(own).fill(9, from, to); assert.equal(read(b), read(own)); return { transaction: b.toString('base64') }; };
    // How many signatures there are, in two bytes instead of one: read as the same by some.
    const count = { transaction: Buffer.concat([Buffer.from([0x82, 0]), own.subarray(1)]).toString('base64') };
    assert.deepEqual([own[0], own.subarray(at, at + 64).every((x) => x === 0)], [version === 1 ? 0x81 : 2, true]);
    await known('solana:x', { transaction: own.toString('base64') }, { ...(version !== 1 && { count }), 'more fields': { ...other(0, 0), authorization: { from: 'x', nonce: '1' } }, spaces: { transaction: `${own.toString('base64')} ` }, "the fee payer's": other(at, at + 64), "the payer's": other(at + 64, at + 128) }, { next: { transaction: (await signed(version, 'two')).toString('base64') }, longer: { transaction: Buffer.concat([own, Buffer.from('2')]).toString('base64') } });
    for (const part of [own.subarray(0, 1), own.subarray(0, 90), Buffer.concat([Buffer.from([version === 1 ? 0x81 : 0, 0]), own.subarray(2)])]) assert.equal((await createPaymentLock().take(keyOf({ payload: { transaction: part.toString('base64') } }, 'solana:x'))).refused, 'ambiguous', 'without a signature, or without a message');
  }
});

test('an XRPL payment is known by what is signed, in whatever order its fields come', async (t) => {
  const { Wallet, verifySignature, encode, decode } = library('@x402/xrpl', 'xrpl');
  // Lists in lists, and things that aren't objects in one, are turned down before the library reads them: each field, of a byte
  // at least, is passed once.
  const read = t.mock.method(library('@x402/xrpl', 'ripple-binary-codec/dist/serdes/binary-parser').BinaryParser.prototype, 'readField').mock;
  for (const b of ['EA'.repeat(100), 'F9EA'.repeat(50), `F9${'F3F1'.repeat(50)}`, `F9${'2400000001'.repeat(20)}`]) {
    read.resetCalls();
    assert.match(keyOf({ payload: { signedTxBlob: b } }, 'xrpl:0'), /:ambiguous$/);
    assert.ok(read.callCount() > 0 && read.callCount() <= b.length / 2, `${b.slice(0, 12)}: ${read.callCount()}`);
  }
  for (const wallet of [Wallet.generate(), Wallet.generate('ecdsa-secp256k1')]) {
    const signed = (Sequence) => wallet.sign({ TransactionType: 'Payment', Account: wallet.address, Destination: 'r9xmBsRr8Ao7jRgjjxreMiAwGiCK2FGwqw', Amount: '1', Sequence, Fee: '12', LastLedgerSequence: 100 }).tx_blob;
    const blob = signed(5), at = blob.indexOf('7321'); // SigningPubKey: moved to the end
    const moved = blob.slice(0, at) + blob.slice(at + 70) + blob.slice(at, at + 70);
    assert.ok(verifySignature(moved), 'the signature still counts');
    const refused = (b) => { assert.ok(decode(b)); return keyOf({ payload: { signedTxBlob: b } }, 'xrpl:0').endsWith(':ambiguous'); };
    // Whatever a payment can have in it is read.
    const RLUSD = { currency: '524C555344000000000000000000000000000000', issuer: 'rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De', value: '0.01' };
    const Signer = { Account: wallet.address, SigningPubKey: wallet.publicKey, TxnSignature: 'AB'.repeat(64) };
    const memo = (more) => ({ Memos: [{ Memo: { MemoData: 'AB', ...more } }, { Memo: { MemoType: 'CD' } }] });
    for (const more of [memo(), { Signers: [{ Signer }, { Signer }], SigningPubKey: '' }, { SponsorSignature: { Signers: [{ Signer }], SigningPubKey: '' } }, { Amount: RLUSD, SendMax: '10', Paths: [[{ account: wallet.address }, { currency: 'XRP' }], [{ currency: RLUSD.currency, issuer: RLUSD.issuer }]] }]) assert.equal(refused(encode({ ...decode(blob), ...more })), false, JSON.stringify(more));
    // One that takes the library long, as it is long itself or has lists in lists, isn't.
    const long = (chars) => refused(encode({ ...decode(blob), Memos: [{ Memo: { MemoData: 'AB'.repeat(chars / 2) } }] }));
    assert.deepEqual([long(7_000), long(8_000)], [false, true]);
    assert.ok(refused(encode({ ...decode(blob), ...memo(memo()) })));
    for (const more of ['F9F3F1F1', 'F9EAF1E1F1', 'F9E1F1', 'E1', 'F9EA8100E1F1']) assert.ok(refused(blob + more), more);
    await known('xrpl:0', { signedTxBlob: blob }, { small: { signedTxBlob: blob.toLowerCase(), z: 1 }, moved: { signedTxBlob: moved }, 'another signature': { signedTxBlob: encode({ ...decode(blob), TxnSignature: 'AB'.repeat(64) }) } }, { next: { signedTxBlob: signed(6) } });
  }
});

test("an Algorand payment is known by the payer's own transaction in the group", async () => {
  const { Transaction, encodeSignedTransaction, decodeSignedTransaction } = library('@x402/avm', '@algorandfoundation/algokit-utils/transact');
  const { Address } = library('@x402/avm', '@algorandfoundation/algokit-utils/common');
  const address = (n) => new Address(new Uint8Array(32).fill(n));
  const signed = (n, sig = 9) => Buffer.from(encodeSignedTransaction({ sig: new Uint8Array(64).fill(sig), txn: new Transaction({ type: 'axfer', sender: address(1), fee: 0n, firstValid: 1000n, lastValid: 1100n, genesisHash: new Uint8Array(32).fill(3), assetTransfer: { assetId: 31566704n, amount: 10000n, receiver: address(n) } }) }));
  // { sig, txn } written as { txn, sig }: one byte for the map, five and 64 for the signature.
  const own = signed(2), moved = Buffer.concat([own.subarray(0, 1), own.subarray(1 + 6 + 64), own.subarray(1, 1 + 6 + 64)]);
  assert.equal(decodeSignedTransaction(new Uint8Array(moved)).txn.txId(), decodeSignedTransaction(new Uint8Array(own)).txn.txId());
  const pay = (mine, first = 'eHg=') => ({ paymentGroup: [first, mine.toString('base64')], paymentIndex: 1 });
  await known('algorand:x', pay(own), { 'another fee payer': { ...pay(own, 'eXk='), z: 1 }, moved: pay(moved), 'another signature': pay(signed(2, 8)) }, { 'someone else is paid': pay(signed(4)) });
});

test('a NEAR payment is known by what is signed', async () => {
  const near = library('@x402/near', '@near-js/transactions');
  const publicKey = near && library('@x402/near', '@near-js/crypto').KeyPair.fromRandom('ed25519').getPublicKey();
  const signed = (nonce, more = [], sig = 9) => {
    const delegateAction = near.buildDelegateAction({ senderId: 'buyer.near', receiverId: 'usdc.near', actions: [near.actionCreators.functionCall('ft_transfer', Buffer.from('{}'), 1n, 1n)], nonce, maxBlockHeight: 9n, publicKey });
    return { signedDelegateAction: Buffer.concat([near.encodeSignedDelegate({ delegateAction, signature: new near.Signature({ keyType: 0, data: new Uint8Array(64).fill(sig) }) }), Buffer.from(more)]).toString('base64') };
  };
  if (near) await known('near:mainnet', signed(1n), { more: { ...signed(1n, [0, 1]), z: 1 }, 'another signature': signed(1n, [], 8) }, { next: signed(2n) });
  else assert.equal((await createPaymentLock().take(keyOf({ payload: { signedDelegateAction: 'eHg=' } }, 'near:mainnet'))).refused, 'ambiguous');
});

test('a Stellar payment is known by the nonce in its signed authorization', async () => {
  const payer = Keypair.random().publicKey();
  const contract = new Contract('CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75');
  const build = (nonce, sourceKey, times = 1) => {
    const fn = xdr.HostFunction.hostFunctionTypeInvokeContract(new xdr.InvokeContractArgs({ contractAddress: contract.address().toScAddress(), functionName: 'transfer', args: [] }));
    const auth = Array.from({ length: times }, () => new xdr.SorobanAuthorizationEntry({
      credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(new xdr.SorobanAddressCredentials({ address: new Address(payer).toScAddress(), nonce: xdr.Int64.fromString(nonce), signatureExpirationLedger: 5, signature: xdr.ScVal.scvVoid() })),
      rootInvocation: new xdr.SorobanAuthorizedInvocation({ function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(new xdr.InvokeContractArgs({ contractAddress: contract.address().toScAddress(), functionName: 'transfer', args: [] })), subInvocations: [] }),
    }));
    return new TransactionBuilder(new Account(sourceKey, '1'), { fee: '100', networkPassphrase: Networks.PUBLIC }).addOperation(Operation.invokeHostFunction({ func: fn, auth })).setTimeout(60).build().toXDR();
  };
  const key = (transaction) => keyOf({ accepted: { network: 'stellar:pubnet' }, payload: { transaction } });
  const [a, b] = [Keypair.random().publicKey(), Keypair.random().publicKey()];
  assert.equal(key(build('7', a)), key(build('7', b)), 'another wrapper around the same authorization');
  assert.notEqual(key(build('7', a)), key(build('8', a)));
  // The same transaction in the old kind of envelope, which the library reads too: without the kind of its source.
  const v1 = Buffer.from(build('7', a), 'base64'), v0 = Buffer.concat([Buffer.alloc(4), v1.subarray(8)]).toString('base64');
  assert.equal(TransactionBuilder.fromXDR(v0, Networks.PUBLIC).source, a);
  const refused = { 'more than one authorization': build('7', a, 2), none: build('7', a, 0), 'the old envelope': v0, 'half of it': build('7', a).slice(0, 100), nothing: undefined };
  for (const [what, tx] of Object.entries(refused)) assert.equal((await createPaymentLock().take(key(tx))).refused, 'ambiguous', what);
});
