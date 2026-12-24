// verdict-evidence.js: how often a word about an earlier payment was found before, next to that word.
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createVerdictEvidence, VERDICTS } from "../src/verdict-evidence.js";
import { MARGIN } from "../src/payment-rail.js";

const T = 1_800_000_000;
const quiet = { warn() {} };
// Redis as src/answer-store.js offers it, shared by "processes"; every step takes a moment, so that they get in each other's way.
// And every step says that no buyer waits for it.
const shared = (now = () => T * 1000) => {
  const kept = new Map(), pause = () => new Promise((r) => setImmediate(r));
  const live = (k) => (kept.get(k)?.until > now() ? kept.get(k) : null);
  const step = async (it, options) => { assert.equal(options?.aside, true); await pause(); if (it.away) throw new Error("away"); };
  return {
    kept, away: false,
    async get(k, o) { await step(this, o); return live(k); },
    async claim(k, v, o) { await step(this, o); const there = live(k); if (there) return there; kept.set(k, v); return null; },
    async replace(k, is, v, o) { await step(this, o); const there = live(k); if (!there || !is(there)) return false; kept.set(k, v); return true; },
  };
};
const make = (more = {}) => createVerdictEvidence({ service: "x402-doctor", now: () => T * 1000, log: quiet, ...more });
const said = (evidence, live_count, more = {}) => ({ evidence, live_count, live_scope: "x402-doctor", verdict_version: 1, live_since: T, live_as_of: T, ...more });

test("a word never found before is test_only with a count of 0; after that it is live_observed, with how many before", async () => {
  for (const store of [null, shared()]) {
    const e = make({ store });
    await e.ready;
    assert.deepEqual(e.of("settlement_vanished", "a"), said("test_only", 0));
    assert.deepEqual(e.of("settlement_vanished", "b"), said("live_observed", 1));
    assert.deepEqual(e.of("settlement_vanished", "c"), said("live_observed", 2));
    assert.deepEqual(e.of("paid_confirmed", "a"), said("test_only", 0), "each word has a count of its own");
    await e.refresh();
    assert.deepEqual(e.of("settlement_vanished", "d"), said("live_observed", 3));
  }
});

test("a payment counts once for a word, and hears the same count every time, also after a restart", async () => {
  let clock = T;
  const store = shared(() => clock * 1000), now = () => clock * 1000;
  const one = make({ store, now });
  await one.ready;
  one.of("free", "a");
  await one.refresh();
  clock += 100;
  await one.refresh();
  clock += 50;
  const b = said("live_observed", 1, { live_as_of: T + 100 }); // when the counts were last read, not when it was asked
  assert.deepEqual(one.of("free", "b"), b);
  assert.deepEqual(one.of("free", "b"), b, "also before it is written");
  await one.refresh();
  clock += 100;
  assert.deepEqual(one.of("free", "b"), b);
  const two = make({ store, now });
  await two.ready;
  assert.deepEqual(two.of("free", "b"), b);
  assert.deepEqual(two.of("free", "a"), said("test_only", 0));
  assert.deepEqual(two.of("free", "c"), said("live_observed", 2, { live_as_of: T + 250 }));
});

test("nothing is lost when many come at once, in one process or in several, and nothing is counted twice", async () => {
  const store = shared(), all = Array.from({ length: 4 }, () => make({ store }));
  await Promise.all(all.map((e) => e.ready));
  const places = Array.from({ length: 40 }, (_, i) => all[0].of("held", `one ${i}`).live_count);
  assert.deepEqual(places, Array.from({ length: 40 }, (_, i) => i), "each has a place of its own, at once");
  for (let i = 0; i < 40; i++) all[1 + (i % 3)].of("held", `other ${i}`);
  all[1].of("held", "one 39");
  for (let i = 0; i < 5; i++) await Promise.all(all.map((e) => e.refresh()));
  for (const e of all) assert.equal(e.status().verdicts.held.live_count, 80);
});

test("what is said while it writes goes with the next time, and counts at once", async () => {
  const store = shared(), { replace } = store, during = [];
  const e = make({ store });
  await e.ready;
  // After it read what to write, and before that is there.
  store.replace = function (...a) { const next = during.shift(); if (next) during.done = [...(during.done ?? []), e.of("held", next).live_count]; return replace.apply(this, a); };
  during.push("b", "c");
  e.of("held", "a");
  await e.refresh();
  assert.deepEqual(during.done, [1, 2]);
  const two = make({ store });
  await two.ready;
  assert.equal(two.status().verdicts.held.live_count, 3);
});

test("the store is away: nobody waits, a count is said for as long as it is fresh enough, and what was found is written later", async () => {
  let clock = T;
  const now = () => clock * 1000, store = shared(now), warned = [];
  const unknown = { evidence: "unknown", live_scope: "x402-doctor", verdict_version: 1 };
  const e = make({ store, now, log: { warn: (m) => warned.push(m) } });
  await e.ready;
  e.of("paid", "a");
  await e.refresh();
  store.away = true;
  clock += 30 * 60;
  assert.deepEqual(e.of("paid", "b"), said("live_observed", 1), "read half an hour ago");
  await e.refresh();
  assert.equal(e.status().live_as_of, T, "it says from when it is, and not that it is new");
  clock += 1;
  assert.deepEqual(e.of("paid", "c"), unknown, "too old: never a zero, and never test_only");
  assert.deepEqual(e.of("paid", "a"), said("test_only", 0), "said before, and still so");
  assert.deepEqual(e.status().verdicts.paid, { evidence: "unknown", verdict_version: 1 }, "the page for everyone says so too");
  await e.refresh();
  assert.ok(warned.length);
  store.away = false;
  await e.refresh();
  assert.deepEqual(e.of("paid", "d"), said("live_observed", 3, { live_as_of: clock }), "b and c were counted");
  assert.deepEqual(e.of("paid", "c"), said("live_observed", 2, { live_as_of: clock }), "from when it could be counted, and not from when it was asked");
  assert.equal(e.status().live_as_of, clock);
});

test("a payment that came while the count wasn't known counts once too, however many come after it", async () => {
  let clock = T;
  const store = shared(() => clock * 1000), e = make({ store, now: () => clock * 1000 });
  assert.equal(e.of("held", "x").evidence, "unknown", "not read yet");
  clock += 60;
  await e.ready;
  for (let i = 0; i < 40; i++) e.of("held", `payment ${i}`);
  await e.refresh();
  const { live_since, live_as_of, ...x } = e.of("held", "x");
  assert.deepEqual([x, live_as_of], [{ evidence: "test_only", live_count: 0, live_scope: "x402-doctor", verdict_version: 1 }, T + 60]);
  assert.ok(live_since <= live_as_of);
  await e.refresh();
  assert.equal(e.status().verdicts.held.live_count, 41);
  // Nor does one that is there from before a restart.
  const two = make({ store, now: () => clock * 1000 });
  assert.equal(two.of("held", "payment 39").evidence, "unknown");
  await two.refresh();
  assert.equal(two.of("held", "payment 39").live_count, 40);
  assert.equal(two.status().verdicts.held.live_count, 41);
});

test("a write that is answered too late, and is there after all, is not counted again", async () => {
  for (const many of [5, 40, 100]) {
    const store = shared(), { replace } = store, e = make({ store });
    await e.ready;
    store.replace = async function (...a) { await replace.apply(this, a); throw new Error("too late"); };
    for (let i = 0; i < many; i++) e.of("held", `payment ${i}`);
    for (let i = 0; i < 3; i++) await e.refresh();
    // Others count in the meantime.
    const other = make({ store: { ...store, replace } });
    await other.ready;
    for (let i = 0; i < 20; i++) other.of("held", `other ${i}`);
    await other.refresh();
    store.replace = replace;
    await e.refresh();
    assert.equal(e.status().verdicts.held.live_count, many + 20);
  }
});

test("what a payment heard is what it hears after a restart, also when another process counted in between", async () => {
  const store = shared(), one = make({ store }), other = make({ store });
  await Promise.all([one.ready, other.ready]);
  for (const payment of ["b", "c"]) other.of("free", payment);
  assert.deepEqual(one.of("free", "a"), said("test_only", 0), "it doesn't know of those yet");
  await other.refresh();
  await one.refresh();
  const two = make({ store });
  await two.ready;
  assert.deepEqual(two.of("free", "a"), said("test_only", 0));
  assert.equal(two.of("free", "d").live_count, 3);
});

test("it tries again by itself, and reads now and then what other processes found", async () => {
  const store = shared(), until = async (is) => { for (let i = 0; !is(); i++) { assert.ok(i < 200); await new Promise((r) => setTimeout(r, 5)); } };
  store.away = true;
  const e = make({ store, retryMs: 10 }), other = make({ store, everyMs: 10, retryMs: 10 });
  const keep = setInterval(() => {}, 1000); // its own timers don't keep a process alive
  try {
    await e.ready;
    assert.equal(e.status(), null, "nothing is known, so nothing is said");
    assert.equal(e.of("held", "a").evidence, "unknown");
    await e.refresh();
    store.away = false;
    await until(() => e.status()?.verdicts.held.live_count === 1);
    await until(() => other.status()?.verdicts.held.live_count === 1);
    e.of("held", "b");
    await until(() => other.status().verdicts.held.live_count === 2);
  } finally { clearInterval(keep); store.away = true; }
});

test("a store that never answers, one with something else in it, and a word nobody defined: unknown, and no error", async () => {
  const unknown = { evidence: "unknown", live_scope: "x402-doctor", verdict_version: 1 };
  assert.deepEqual(make({ store: { get: () => new Promise(() => {}) } }).of("paid", "a"), unknown);
  assert.deepEqual(make({ store: shared() }).of("paid", "a"), unknown, "not read yet");
  const with_ = (body) => ({ get: async () => ({ body: Buffer.from(body) }), replace: async () => true });
  for (const body of ["not JSON", "null", "[1]", '{"paid":null}', '{"paid":{"version":1,"count":"5","since":1,"last":[]}}', '{"paid":{"version":1,"count":5,"since":1,"last":[null]}}', '{"paid":{"version":1,"count":5,"since":1}}']) {
    const e = make({ store: with_(body) });
    await e.ready;
    assert.deepEqual(e.of("paid", "a"), unknown, body);
    assert.equal(e.status(), null, body);
  }
  const busy = make({ store: { get: async () => null, claim: async () => ({ body: Buffer.from("{}") }) } });
  await busy.ready;
  assert.deepEqual(busy.of("paid", "a"), unknown);
  assert.deepEqual(make().of("a word nobody defined", "a"), { ...unknown, verdict_version: 0 });
});

test("a word that gets another meaning starts at 0 again, and the others go on", async () => {
  const store = shared(), at = async (more) => { const e = make({ store, ...more }); await e.ready; return e; };
  const before = await at();
  for (const payment of ["a", "b"]) for (const word of ["paid", "free"]) before.of(word, payment);
  await before.refresh();
  const was = VERDICTS.paid.version;
  VERDICTS.paid.version = 2;
  try {
    const after = await at({ now: () => (T + 500) * 1000 });
    assert.deepEqual(after.of("paid", "b"), said("test_only", 0, { verdict_version: 2, live_since: T + 500, live_as_of: T + 500 }));
    assert.equal(after.of("free", "c").live_count, 2);
    await after.refresh();
    // The version before this one still runs for a moment next to it: it doesn't put the old meaning's count back.
    VERDICTS.paid.version = 1;
    const old = await at();
    assert.deepEqual(old.of("paid", "d"), { evidence: "unknown", live_scope: "x402-doctor", verdict_version: 1 });
    await old.refresh();
    assert.deepEqual(old.status().verdicts.paid, { evidence: "unknown", verdict_version: 1 });
    VERDICTS.paid.version = 2;
    assert.equal((await at()).of("paid", "e").live_count, 1);
  } finally { VERDICTS.paid.version = was; }
});

test("services on one store count apart", async () => {
  const store = shared(), one = make({ store }), other = make({ store, service: "fizzl-buy" });
  await Promise.all([one.ready, other.ready]);
  one.of("held", "a");
  await one.refresh();
  await other.refresh();
  assert.deepEqual(other.of("held", "b"), said("test_only", 0, { live_scope: "fizzl-buy" }));
});

test("the counts stay small, and stay for as long as the service starts now and then", async () => {
  let clock = T * 1000;
  const store = shared(() => clock), now = () => clock, start = async () => { const e = make({ store, now }); await e.ready; return e; };
  const e = await start();
  for (let i = 0; i < 100; i++) e.of("held", `payment ${i}`);
  await e.refresh();
  const [[, entry]] = store.kept;
  assert.ok(entry.body.length < 2500, `${entry.body.length} bytes`);
  assert.equal((await start()).of("held", "payment 99").live_count, 99);
  clock += 300 * 86_400_000;
  await start();
  clock += 300 * 86_400_000;
  assert.equal((await start()).of("held", "payment 100").live_count, 100);
  // And what waits for a store that is away doesn't grow without end.
  store.away = true;
  const away = await start();
  for (let i = 0; i < 2100; i++) away.of("free", `payment ${i}`);
  await away.refresh();
  store.away = false;
  await away.refresh();
  assert.equal(away.status().verdicts.free.live_count, 2000);
});

test("asked in turn, more payments than the store remembers still count once each", async () => {
  let clock = T * 1000;
  const store = shared(() => clock), e = make({ store, now: () => clock });
  await e.ready;
  const round = async () => { const n = Array.from({ length: 100 }, (_, i) => e.of("held", `payment ${i}`).live_count); await e.refresh(); return n; };
  const first = await round();
  assert.deepEqual([await round(), await round()], [first, first]);
  assert.equal(e.status().verdicts.held.live_count, 100);
  clock += 14 * 86_400_000;
  await e.refresh();
  assert.equal(e.of("held", "payment 0").live_count, 100, "forgotten here too, after two weeks");
});

test("which payments were counted is forgotten after two weeks; how many there were is not", async () => {
  let clock = T * 1000;
  const store = shared(() => clock), now = () => clock, start = async () => { const e = make({ store, now }); await e.ready; return e; };
  const first = await start();
  first.of("held", "a");
  await first.refresh();
  clock += 13 * 86_400_000;
  assert.equal((await start()).of("held", "a").live_count, 0, "an id is known for two weeks at most");
  clock += 86_400_000;
  await start();
  const [[, entry]] = store.kept, { held } = JSON.parse(entry.body);
  assert.deepEqual([held.count, held.last], [1, []]);
  assert.ok(!entry.body.includes("payment"), "a payment is only there as a hash");
  assert.equal((await start()).of("held", "b").live_count, 1);
});

test("status: every word with its count, for anyone to read", async () => {
  for (const store of [null, shared()]) {
    let clock = T;
    const e = make({ store, now: () => clock * 1000 });
    await e.ready;
    const s = e.status();
    assert.deepEqual(Object.keys(s.verdicts), Object.keys(VERDICTS));
    assert.deepEqual(s, { live_scope: "x402-doctor", live_as_of: T, verdicts: Object.fromEntries(Object.keys(VERDICTS).map((v) => [v, { evidence: "test_only", live_count: 0, verdict_version: 1, live_since: T }])) });
    e.of("held", "a");
    assert.deepEqual(e.status().verdicts.held, { evidence: "live_observed", live_count: 1, verdict_version: 1, live_since: T });
    clock += 60;
    assert.equal(e.status().live_as_of, store ? T : T + 60, "from when it was read; without a store this process knows all there is");
  }
});

// A new meaning under an old number would lend the old count to the new word. After changing what a word means: raise its version,
// change its text in src/verdict-evidence.js and the README, and put the new line here.
test("a word's meaning and its version belong together, and the margin in it is the one that is used", () => {
  for (const [, { means }] of Object.entries(VERDICTS)) for (const [, n] of means.matchAll(/(\d+) seconds/g)) assert.equal(Number(n), MARGIN);
  const now = Object.fromEntries(Object.entries(VERDICTS).map(([v, { version, means }]) => [v, `${version} ${crypto.createHash("sha256").update(means).digest("hex").slice(0, 8)}`]));
  assert.deepEqual(now, PINNED);
});
const PINNED = {
  held: "1 07410820",
  pending_finality: "1 0c1b4224",
  free: "1 beae4e02",
  paid: "1 98334af7",
  paid_provisional: "1 d12f251b",
  expired_unknown: "1 e23703e9",
  pending: "1 2d7386a4",
  paid_confirmed: "1 53835c83",
  settlement_vanished: "1 856271b7",
  unresolved: "1 f9e5691f",
};
