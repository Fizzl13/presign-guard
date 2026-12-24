// verdict-evidence.js: how often a word about an earlier payment was found before, next to that word.
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createVerdictEvidence, VERDICTS } from "../src/verdict-evidence.js";

const T = 1_800_000_000;
const quiet = { warn() {} };
// Redis as src/answer-store.js offers it, shared by "processes"; every step takes a moment, so that they get in each other's way.
const shared = (now = () => T * 1000) => {
  const kept = new Map(), pause = () => new Promise((r) => setImmediate(r));
  const live = (k) => (kept.get(k)?.until > now() ? kept.get(k) : null);
  return {
    kept, away: false,
    async get(k) { await pause(); if (this.away) throw new Error("away"); return live(k); },
    async claim(k, v) { await pause(); if (this.away) throw new Error("away"); const there = live(k); if (there) return there; kept.set(k, v); return null; },
    async replace(k, is, v) { await pause(); if (this.away) throw new Error("away"); const there = live(k); if (!there || !is(there)) return false; kept.set(k, v); return true; },
  };
};
const make = (more = {}) => createVerdictEvidence({ service: "x402-doctor", now: () => T * 1000, log: quiet, ...more });
const said = (evidence, live_count, more = {}) => ({ evidence, live_count, live_scope: "x402-doctor", verdict_version: 1, live_since: T, live_as_of: T, ...more });

test("a word never found before is test_only with a count of 0; after that it is live_observed, with how many before", async () => {
  for (const store of [null, shared()]) {
    const e = make({ store });
    assert.deepEqual(await e.of("settlement_vanished", "run a"), said("test_only", 0));
    assert.deepEqual(await e.of("settlement_vanished", "run b"), said("live_observed", 1));
    assert.deepEqual(await e.of("settlement_vanished", "run c"), said("live_observed", 2));
    assert.deepEqual(await e.of("paid_confirmed", "run a"), said("test_only", 0), "each word has a count of its own");
  }
});

test("a payment counts once for a word, and hears the same count every time, also after a restart", async () => {
  let clock = T;
  const store = shared(() => clock * 1000), now = () => clock * 1000;
  const one = make({ store, now });
  await one.of("free", "run a");
  clock += 100;
  const b = said("live_observed", 1, { live_as_of: T + 100 });
  assert.deepEqual(await one.of("free", "run b"), b);
  clock += 100;
  assert.deepEqual(await one.of("free", "run b"), b);
  const two = make({ store, now });
  assert.deepEqual(await two.of("free", "run b"), b);
  assert.deepEqual(await two.of("free", "run a"), said("test_only", 0));
  assert.deepEqual(await two.of("free", "run c"), said("live_observed", 2, { live_as_of: T + 200 }));
});

test("many processes at once: every payment gets a place of its own, and none is counted twice", async () => {
  const store = shared();
  await Promise.all([make({ store }).ready, make({ store }).ready]);
  const places = await Promise.all(Array.from({ length: 4 }, (_, i) => make({ store }).of("held", `run ${i}`)));
  assert.deepEqual(places.map((p) => p.live_count).sort(), [0, 1, 2, 3]);
  const again = await Promise.all(Array.from({ length: 4 }, (_, i) => make({ store }).of("held", `run ${i}`)));
  assert.deepEqual(again, places);
});

test("a count that can't be read is unknown, without a number: never a zero, and never test_only", async () => {
  const unknown = { evidence: "unknown", live_scope: "x402-doctor", verdict_version: 1 };
  const store = shared(), e = make({ store });
  await e.of("paid", "run a");
  store.away = true;
  assert.deepEqual(await e.of("paid", "run b"), unknown);
  assert.deepEqual(await e.of("paid", "run a"), said("test_only", 0), "this one was read before");
  store.away = false;
  assert.deepEqual(await e.of("paid", "run b"), said("live_observed", 1), "and it is asked again");
  const hangs = { get: () => new Promise(() => {}) };
  assert.deepEqual(await make({ store: hangs, waitMs: 20 }).of("paid", "run a"), unknown);
  const busy = { get: async () => null, claim: async () => ({ body: Buffer.from("{}") }) };
  assert.deepEqual(await make({ store: busy }).of("paid", "run a"), unknown);
  const broken = { get: async () => ({ body: Buffer.from("not JSON") }) };
  assert.deepEqual(await make({ store: broken }).of("paid", "run a"), unknown);
  assert.deepEqual(await e.of("a word nobody defined", "run a"), { ...unknown, verdict_version: 0 });
});

test("a word that gets another meaning starts at 0 again, and the others go on", async () => {
  const store = shared(), before = make({ store });
  for (const run of ["a", "b"]) for (const word of ["paid", "free"]) await before.of(word, run);
  const was = VERDICTS.paid.version;
  VERDICTS.paid.version = 2;
  try {
    const after = make({ store, now: () => (T + 500) * 1000 });
    await after.ready;
    assert.deepEqual(await after.of("paid", "b"), said("test_only", 0, { verdict_version: 2, live_since: T + 500, live_as_of: T + 500 }));
    assert.equal((await after.of("free", "c")).live_count, 2);
    // The version before this one still runs for a moment next to it: it doesn't put the old meaning's count back.
    VERDICTS.paid.version = 1;
    const old = make({ store });
    await old.ready;
    assert.deepEqual(await old.of("paid", "d"), { evidence: "unknown", live_scope: "x402-doctor", verdict_version: 1 });
    assert.deepEqual(old.status().verdicts.paid, { evidence: "unknown", verdict_version: 1 });
    VERDICTS.paid.version = 2;
    assert.equal((await make({ store }).of("paid", "e")).live_count, 1);
  } finally { VERDICTS.paid.version = was; }
});

test("services on one store count apart", async () => {
  const store = shared();
  await make({ store }).of("held", "run a");
  assert.deepEqual(await make({ store, service: "fizzl-buy" }).of("held", "run b"), said("test_only", 0, { live_scope: "fizzl-buy" }));
});

test("the counts stay small, and stay for as long as the service starts now and then", async () => {
  let clock = T * 1000;
  const store = shared(() => clock), now = () => clock;
  const e = make({ store, now });
  for (let i = 0; i < 100; i++) await e.of("held", `run ${i}`);
  const [[, entry]] = store.kept;
  assert.ok(entry.body.length < 2500, `${entry.body.length} bytes`);
  assert.equal((await make({ store, now }).of("held", "run 99")).live_count, 99);
  clock += 300 * 86_400_000;
  await make({ store, now }).ready;
  clock += 300 * 86_400_000;
  assert.deepEqual([(await make({ store, now }).of("held", "run 100")).live_count], [100]);
});

test("which payments were counted is forgotten after two weeks; how many there were is not", async () => {
  let clock = T * 1000;
  const store = shared(() => clock), now = () => clock;
  await make({ store, now }).of("held", "run a");
  clock += 13 * 86_400_000;
  assert.equal((await make({ store, now }).of("held", "run a")).live_count, 0, "an id is known for two weeks at most");
  clock += 86_400_000;
  await make({ store, now }).ready;
  const [[, entry]] = store.kept, { held } = JSON.parse(entry.body);
  assert.deepEqual([held.count, held.last], [1, []]);
  assert.equal((await make({ store, now }).of("held", "run b")).live_count, 1);
});

test("status: every word with its count, for anyone to read", async () => {
  const store = shared(), e = make({ store });
  await e.ready;
  const s = e.status();
  assert.deepEqual(Object.keys(s.verdicts), Object.keys(VERDICTS));
  assert.deepEqual(s, { live_scope: "x402-doctor", live_as_of: T, verdicts: Object.fromEntries(Object.keys(VERDICTS).map((v) => [v, { evidence: "test_only", live_count: 0, verdict_version: 1, live_since: T }])) });
  await e.of("held", "run a");
  assert.deepEqual(e.status().verdicts.held, { evidence: "live_observed", live_count: 1, verdict_version: 1, live_since: T });
  // What another process counted is read now and then.
  let clock = T * 1000;
  const two = make({ store, now: () => clock });
  await two.ready;
  await e.of("held", "run b");
  assert.equal(two.status().verdicts.held.live_count, 1);
  clock += 5 * 60_000 + 1;
  two.status();
  for (let i = 0; two.status().verdicts.held.live_count !== 2; i++) { assert.ok(i < 200); await new Promise((r) => setTimeout(r, 5)); }
  const away = shared(); away.away = true;
  const none = make({ store: away });
  await none.ready;
  assert.equal(none.status(), null, "nothing is known, so nothing is said");
});

// A new meaning under an old number would lend the old count to the new word. After changing what a word means: raise its version,
// change its text in src/verdict-evidence.js and the README, and put the new line here.
test("a word's meaning and its version belong together", () => {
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
