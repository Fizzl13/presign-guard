// src/answer-store.js: where the answers for a payment id are kept outside the process.
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { redisAnswerStore, seal, open, nameOf } from "../src/answer-store.js";

const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const until = async (f, ms = 15_000) => { const end = Date.now() + ms; while (!f() && Date.now() < end) await wait(5); assert.ok(f(), 'timed out'); };
const quiet = { warn() {}, log() {} };

// A Redis of our own: what is set, by name.
const fakeRedis = () => {
  const data = new Map(); const ttl = new Map(); const counts = new Map();
  const connect = () => { const on = {}; return { on: (e, f) => { on[e] = f; }, connect: async () => on.ready(), get: async (k) => data.get(k) ?? null, set: async (k, v, { EX, NX }) => { if (NX && data.has(k)) return null; data.set(k, v); ttl.set(k, EX); return 'OK'; }, del: async (k) => { ttl.delete(k); return Number(data.delete(k)); }, incrBy: async (k, n) => { counts.set(k, (counts.get(k) ?? 0) + n); return counts.get(k); }, expire: async (k, s) => { ttl.set(k, s); }, eval: async (_, { keys: [k], arguments: [was, next, s] }) => { if (data.get(k) !== was) return 0; if (next) { data.set(k, next); ttl.set(k, Number(s)); } else { data.delete(k); ttl.delete(k); } return 1; } }; };
  return { data, ttl, counts, store: (o) => redisAnswerStore('redis://127.0.0.1:6379', { connect, log: quiet, ...o }) };
};

test('the store writes a payment id only once, and keeps ids apart from the bytes for answers', async () => {
  const redis = fakeRedis();
  const day = Date.UTC(2026, 11, 24, 12);
  const store = redis.store({ maxDayBytes: 10, maxDaySmallBytes: 600, now: () => day });
  await until(() => store.ready);
  const entry = (text) => ({ status: 0, headers: {}, body: Buffer.from(text), until: day + 60_000 });
  await assert.rejects(store.put('answer', entry('x')), /answers are used up/);
  assert.equal(await store.claim('id', entry('first')), null);
  const before = new Map(redis.counts);
  assert.equal((await store.claim('id', entry('second'))).body.toString(), 'first');
  assert.deepEqual(redis.counts, before, 'what was not written does not count');
  await store.put('id', entry('paid'), { kind: 'small' });
  assert.equal((await store.get('id')).body.toString(), 'paid');
  await store.del('id');
  assert.equal(await store.get('id'), null);
  await assert.rejects(async () => { for (let i = 0; i < 9; i++) await store.claim(`id${i}`, entry('y')); }, /payment ids are used up/);
  await assert.rejects(store.put('id', entry('x'), { kind: 'small' }), /payment ids are used up/);
  await store.put('id', entry('shared'), { kind: 'small', always: true });
  assert.equal((await store.get('id')).body.toString(), 'shared', 'a few words about a payment that was made are never refused');
  assert.equal(await store.claim('sent', entry('mine'), { always: true }), null);
  assert.equal((await store.claim('sent', entry('yours'), { always: true })).body.toString(), 'mine');
  await store.claim('an-id-of-the-buyer', entry('words'), { always: true });
  assert.ok(![...redis.data].flat().some((x) => /an-id-of-the-buyer|words/.test(x)), 'Redis has neither the id nor what was written');
});

test('the store: no URL is no store; a Redis that does not answer is given up on; another key opens nothing', async () => {
  assert.equal(redisAnswerStore(''), null);
  const hangs = redisAnswerStore('redis://127.0.0.1:6379', { log: quiet, timeoutMs: 20, connect: () => { const on = {}; return { on: (e, f) => { on[e] = f; }, connect: async () => on.ready(), get: () => new Promise(() => {}), incrBy: () => new Promise(() => {}) }; } });
  await until(() => hangs.ready);
  await assert.rejects(hangs.get('k'), /did not answer$/);
  await assert.rejects(hangs.put('k', { status: 200, headers: {}, body: Buffer.from('x'), until: Date.now() + 1000 }), /did not answer/);
  const answer = { status: 200, headers: { 'content-type': 'text/plain' }, body: Buffer.from([0, 255, 10]), until: 5 };
  const sealed = seal('key-a', answer);
  assert.deepEqual(open('key-a', sealed), answer);
  assert.throws(() => open('key-b', sealed));
  assert.notEqual(nameOf('key-a'), nameOf('key-b'));
  assert.notEqual(sealed, seal('key-a', answer), 'a new nonce each time');
});

test('the store counts answers that wait for their payment apart, and counts what is removed or written over no longer', async () => {
  const redis = fakeRedis();
  const day = Date.UTC(2026, 11, 22, 12);
  const store = redis.store({ maxDayBytes: 2000, maxDayWaitingBytes: 2000, now: () => day });
  await until(() => store.ready);
  const answer = { status: 200, headers: {}, body: crypto.randomBytes(600), until: day + 86_400_000 };
  for (let i = 0; i < 5; i++) { // each waits first, and is then paid
    await store.put(`waits ${i}`, answer, { kind: 'waiting' });
    if (i < 2) await store.put(`paid ${i}`, answer);
    await store.del(`waits ${i}`);
    await store.del(`waits ${i}`);
  }
  assert.equal(redis.counts.get('fizzl-answers:waiting-bytes:2026-12-22'), 0);
  // Removed after the count of its day is gone: that count is made again, and must end too.
  await store.put('late', answer, { kind: 'waiting' });
  redis.counts.clear();
  redis.ttl.clear();
  await store.del('late');
  assert.equal(redis.ttl.get('fizzl-answers:waiting-bytes:2026-12-22'), 172_800);
  redis.counts.clear();
  for (const kind of ['waiting', 'waiting']) await store.put('w', answer, { kind });
  await store.put('w2', answer, { kind: 'waiting' });
  await assert.rejects(store.put('w3', answer, { kind: 'waiting' }), /wait for their payment are used up/);
  assert.equal((await store.get('paid 1')).status, 200);
});

test('the store takes a limited number of bytes a day; past it nothing is written', async () => {
  const redis = fakeRedis();
  const day = Date.UTC(2026, 11, 22, 12);
  const answer = { status: 200, headers: {}, body: crypto.randomBytes(600), until: day + 86_400_000 };
  const store = redis.store({ maxDayBytes: 2000, now: () => day });
  await until(() => store.ready);
  await store.put('a', answer);
  await store.put('b', answer);
  await assert.rejects(store.put('c', answer), /used up/);
  assert.equal(redis.data.size, 2);
  await store.put('small', { ...answer, body: Buffer.from('x') }); // what was refused doesn't count
  redis.data.delete(nameOf('small'));
  assert.deepEqual((await store.get('a')).body, answer.body);
  assert.deepEqual([...redis.counts.keys()], ['fizzl-answers:bytes:2026-12-22']);
  assert.equal(redis.ttl.get('fizzl-answers:bytes:2026-12-22'), 172_800);
  const next = redis.store({ maxDayBytes: 2000, now: () => day + 86_300_000 });
  await until(() => next.ready);
  await next.put('d', { ...answer, until: day + 2 * 86_400_000 });
  assert.equal(redis.data.size, 3, 'the next day has room again');
});
