// MPP payment (src/mpp-pay.cjs: x402 Doctor's lib/mpp-pay.js with XRPL added): evm on Base, and Tempo in push mode with the payment
// lock. These are Ichimoku Signal's tests of the same file, so that a rule lost in bringing it over is noticed. What Presign Guard
// does with it is in mpp-pay.test.mjs, Tempo's pull mode in mpp-tempo-pull.test.mjs.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import express from 'express';
import { keccak256, stringToHex, getAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { VerifyError } from '@x402/core/types';
import mppPay from '../src/mpp-pay.cjs';
import { createPaymentLock } from '../src/payment-lock.js';
import { createPaymentRetry } from '../src/payment-retry.js';
import { createRail } from '../src/payment-rail.js';

const { createMppPay, unlessMppPaid, atomicUsdc, BASE_USDC, addMppOffers, canonical } = mppPay;

// The Payment challenges in a WWW-Authenticate header.
const parseChallenges = (header) => String(header).split(/(?:^|,\s*)Payment\s+/).slice(1).map((one) => {
  const params = Object.fromEntries([...one.matchAll(/(\w+)="((?:[^"\\]|\\.)*)"/g)].map((m) => [m[1], m[2]]));
  return { params, request: JSON.parse(Buffer.from(params.request, 'base64url').toString()) };
});

const PAY_TO = '0x6B0F4651eD42893ab58139938175E4a69f175F25';
const agent = privateKeyToAccount('0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d');
const quiet = { warn() {} };

// A paid route behind MPP and a stand-in for the x402 paywall, with a fake facilitator. retry: a real payment-retry.js.
function serve({ verify = { isValid: true }, settle = { success: true, transaction: '0xabc', payer: agent.address }, status = 200, retry = null, now, ends = () => null, log = quiet } = {}) {
  const calls = { verify: 0, settle: 0, x402: 0 };
  const facilitator = {
    async verify(payload, req) { calls.verify++; calls.payload = payload; calls.requirements = req; return typeof verify === 'function' ? verify() : verify; },
    async settle() { calls.settle++; return typeof settle === 'function' ? settle() : settle; },
  };
  const mpp = createMppPay({ secret: 'test-secret', realm: 'svc.test', recipient: PAY_TO, routes: { 'GET /paid': '$0.01' }, facilitator, ...(retry && { noteSent: retry.noteSent, refusalOf: retry.refusalOf }), now, log });
  const app = express();
  app.use(mpp.middleware);
  app.use(unlessMppPaid((req, res, next) => {
    if (req.path !== '/paid') return next();
    calls.x402++;
    res.status(402).json({ x402Version: 2, accepts: [] });
  }));
  app.get('/paid', (req, res) => (ends() ? ends()(res) : res.status(status).json({ ok: status === 200, locals: res.locals.mppPayment || null })));
  return new Promise((resolve) => {
    const server = http.createServer(app).listen(0, () => resolve({ base: `http://127.0.0.1:${server.address().port}`, calls, close: () => server.close() }));
  });
}

// What an mppx evm client sends for a challenge.
async function credentialFor(challenge, { value, nonce, to = challenge.request.recipient } = {}) {
  const n = nonce || keccak256(stringToHex(JSON.stringify([challenge.id, challenge.realm])));
  const validBefore = String(Math.floor(Date.parse(challenge.expires) / 1000));
  const v = value || challenge.request.amount;
  const signature = await agent.signTypedData({
    domain: { name: 'USD Coin', version: '2', chainId: 8453, verifyingContract: challenge.request.currency },
    types: { TransferWithAuthorization: [{ name: 'from', type: 'address' }, { name: 'to', type: 'address' }, { name: 'value', type: 'uint256' }, { name: 'validAfter', type: 'uint256' }, { name: 'validBefore', type: 'uint256' }, { name: 'nonce', type: 'bytes32' }] },
    primaryType: 'TransferWithAuthorization',
    message: { from: agent.address, to, value: BigInt(v), validAfter: 0n, validBefore: BigInt(validBefore), nonce: n },
  });
  const { request, ...rest } = challenge;
  const wire = { challenge: { ...rest, request: challenge.requestRaw }, payload: { type: 'authorization', from: agent.address, to, value: v, validAfter: '0', validBefore, nonce: n, signature }, source: `did:pkh:eip155:8453:${agent.address}` };
  return `Payment ${Buffer.from(JSON.stringify(wire)).toString('base64url')}`;
}

async function challengeFrom(base) {
  const res = await fetch(`${base}/paid`);
  assert.equal(res.status, 402);
  const [{ params, request }] = parseChallenges(res.headers.get('www-authenticate'));
  return { ...params, request, requestRaw: params.request };
}

test('atomicUsdc turns a $ price into 6-decimal units', () => {
  assert.equal(atomicUsdc('$0.01'), '10000');
  assert.equal(atomicUsdc('$0.001'), '1000');
  assert.equal(atomicUsdc('1.5'), '1500000');
  assert.throws(() => atomicUsdc('ten'));
});

test('the 402 carries an MPP evm challenge next to x402', async (t) => {
  const s = await serve(); t.after(s.close);
  const c = await challengeFrom(s.base);
  assert.equal(c.method, 'evm');
  assert.equal(c.intent, 'charge');
  assert.equal(c.realm, 'svc.test');
  assert.deepEqual(c.request, { amount: '10000', currency: BASE_USDC, methodDetails: { chainId: 8453, credentialTypes: ['authorization'], decimals: 6 }, recipient: PAY_TO });
  assert.ok(Date.parse(c.expires) > Date.now());
  assert.equal(s.calls.x402, 1);
});

test('a valid credential is verified, served, then settled, with a receipt', async (t) => {
  const s = await serve(); t.after(s.close);
  const c = await challengeFrom(s.base);
  const res = await fetch(`${s.base}/paid`, { headers: { authorization: await credentialFor(c) } });
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.ok, true);
  assert.deepEqual(body.locals, null); // set when settled, after the handler
  assert.equal(s.calls.x402, 1); // only for the first, unpaid request
  assert.equal(s.calls.verify, 1);
  assert.equal(s.calls.settle, 1);
  assert.equal(s.calls.requirements.network, 'eip155:8453');
  assert.equal(s.calls.requirements.amount, '10000');
  assert.equal(s.calls.payload.payload.authorization.from, agent.address);
  const receipt = JSON.parse(Buffer.from(res.headers.get('payment-receipt'), 'base64url').toString());
  assert.equal(receipt.method, 'evm');
  assert.equal(receipt.reference, '0xabc');
  assert.equal(receipt.status, 'success');
});

test('a failed answer is never settled', async (t) => {
  const s = await serve({ status: 502 }); t.after(s.close);
  const c = await challengeFrom(s.base);
  const res = await fetch(`${s.base}/paid`, { headers: { authorization: await credentialFor(c) } });
  assert.equal(res.status, 502);
  assert.equal(s.calls.settle, 0);
  assert.equal(res.headers.get('payment-receipt'), null);
});

test('refuses a tampered challenge, wrong amount, wrong nonce or wrong recipient', async (t) => {
  const s = await serve(); t.after(s.close);
  const c = await challengeFrom(s.base);
  const cases = [
    [{ ...c, id: c.id.replace(/^./, (x) => (x === 'A' ? 'B' : 'A')) }, {}, /issued here/],
    [{ ...c, expires: new Date(Date.now() + 3600e3).toISOString() }, {}, /issued here/],
    [c, { value: '1' }, /another amount/],
    [c, { nonce: `0x${'11'.repeat(32)}` }, /nonce/],
    [c, { to: agent.address }, /someone else/],
  ];
  for (const [ch, opts, re] of cases) {
    const res = await fetch(`${s.base}/paid`, { headers: { authorization: await credentialFor(ch, opts) } });
    assert.equal(res.status, 402);
    assert.match((await res.json()).detail, re);
    assert.ok(res.headers.get('www-authenticate').startsWith('Payment '));
  }
  assert.equal(s.calls.verify, 0);
});

test('refuses when the facilitator says no or settlement fails', async (t) => {
  const s = await serve({ verify: { isValid: false, invalidReason: 'insufficient_funds' } }); t.after(s.close);
  let res = await fetch(`${s.base}/paid`, { headers: { authorization: await credentialFor(await challengeFrom(s.base)) } });
  assert.equal(res.status, 402);
  assert.match((await res.json()).detail, /insufficient_funds/);
  const s2 = await serve({ settle: { success: false, errorReason: 'nonce_used' } }); t.after(s2.close);
  res = await fetch(`${s2.base}/paid`, { headers: { authorization: await credentialFor(await challengeFrom(s2.base)) } });
  assert.equal(res.status, 402);
  assert.match((await res.json()).detail, /nonce_used/);
});

// A 409 instead of a new challenge, because a client pays for each 402 it gets: [status, code, reason, retry-after].
const refused = async (res) => {
  const body = await res.json();
  assert.equal(res.headers.get('www-authenticate'), null, 'no challenge to pay');
  assert.match(res.headers.get('content-type'), /^application\/problem\+json/);
  assert.deepEqual([body.type, body.title, body.status, typeof body.detail, body.error], ['about:blank', 'Conflict', 409, 'string', undefined]);
  return [res.status, body.code, body.reason, res.headers.get('retry-after')];
};
const evmRetry = (options = {}) => createPaymentRetry({ rail: { ...createRail(), outcome: async () => ({ state: 'unknown' }) }, log: { warn() {}, error() {} }, ...options });
const send = (s, authorization) => fetch(`${s.base}/paid`, { headers: { authorization } });
const signed = async (s) => credentialFor(await challengeFrom(s.base));

test('an evm payment that may have paid already gets a 409 with the reason, and no new challenge', async (t) => {
  let go, busy;
  const wait = new Promise((r) => { go = r; }), began = new Promise((r) => { busy = r; });
  const store = sharedStore();
  let settling = async () => {};
  const settle = async () => { await settling(); return { success: true, transaction: '0xabc' }; };
  const [s, other] = await Promise.all([1, 2].map(() => serve({ retry: evmRetry({ store }), settle })));
  t.after(() => { s.close(); other.close(); });
  const paid = await signed(s);
  assert.equal((await send(s, paid)).status, 200);
  const calls = { ...s.calls };
  for (const x of [s, other]) {
    const again = await send(x, paid), body = await again.clone().json();
    assert.deepEqual(await refused(again), [409, 'payment_already_used', undefined, null]);
    assert.deepEqual(body.retention, { used_payment_seconds: 604_800, payment_id_seconds: 0, answer_seconds: 0 });
    assert.match(body.detail, /an answer of this route isn't kept/);
  }
  assert.deepEqual([s.calls.verify, s.calls.settle, other.calls.verify, other.calls.settle], [calls.verify, calls.settle, 0, 0], 'the facilitator was not asked');
  settling = async () => { busy(); await wait; };
  const slow = await signed(s), first = send(s, slow);
  await began;
  for (const x of [s, other]) assert.deepEqual(await refused(await send(x, slow)), [409, 'payment_in_use', undefined, '10']);
  go();
  assert.equal((await first).status, 200);
});

test('an evm payment that was sent, and nobody says how that ended: no new challenge, and it is not called free', async (t) => {
  for (const settle of [() => { throw new Error('timed out'); }, () => ({ success: false, errorReason: 'settlement_pending', transaction: '0x1' }), () => ({ success: false, errorReason: 'invalid_exact_evm_transaction_failed' }), () => ({ success: false }), () => null]) {
    const s = await serve({ retry: evmRetry(), settle }); t.after(s.close);
    const lost = await send(s, await signed(s)), { detail } = await lost.clone().json();
    assert.deepEqual(await refused(lost), [409, 'payment_unknown', 'settlement_unclear', null]);
    assert.match(detail, /it isn't known whether it went through/);
    assert.doesNotMatch(detail, /[Nn]othing was charged/);
  }
});

test('the same, and the credential comes again: when its challenge ran out, the money is gone or the facilitator is away, still no new challenge', async (t) => {
  let clock = Date.now(), verify = { isValid: true }, settles = { success: false, errorReason: 'settlement_pending' };
  const now = () => clock, store = sharedStore(now), retry = evmRetry({ store, now });
  const s = await serve({ now, retry, verify: () => { if (!verify) throw new Error('away'); return verify; }, settle: () => settles });
  t.after(s.close);
  const lost = await signed(s), good = await signed(s), unsent = await signed(s), unclear = [409, 'payment_unknown', 'settlement_unclear', null];
  assert.deepEqual(await refused(await send(s, lost)), unclear);
  for (verify of [{ isValid: false, invalidReason: 'insufficient_funds' }, null]) {
    assert.deepEqual(await refused(await send(s, lost)), unclear);
    const no = await send(s, unsent);
    assert.deepEqual([no.status, Boolean(no.headers.get('www-authenticate'))], [402, true], 'this one was never sent');
  }
  // One that the facilitator takes again is sent again, and pays.
  verify = { isValid: true };
  assert.deepEqual(await refused(await send(s, good)), unclear);
  settles = { success: true, transaction: '0xabc' };
  assert.equal((await send(s, good)).status, 200);
  assert.deepEqual(await refused(await send(s, good)), [409, 'payment_already_used', undefined, null]);
  clock += 600_000;
  assert.deepEqual(await refused(await send(s, lost)), unclear);
  assert.equal((await send(s, unsent)).status, 402);
  assert.equal(s.calls.settle, 3);
});

test('an answer that goes out without res.send, for a payment that was sent and of which nobody says how that ended: no new challenge', async (t) => {
  let ends = null;
  const s = await serve({ retry: evmRetry(), settle: { success: false, errorReason: 'settlement_pending' }, ends: () => ends });
  t.after(s.close);
  const lost = await signed(s), unsent = await signed(s);
  assert.deepEqual(await refused(await send(s, lost)), [409, 'payment_unknown', 'settlement_unclear', null]);
  // Also when the route answers a second time meanwhile: that would go out unpaid.
  for (ends of [(res) => res.end('{}'), (res) => { res.end('{}'); res.send({ secret: true }); }, (res) => { res.end('{}'); res.end('secret'); }]) {
    assert.deepEqual(await refused(await send(s, lost)), [409, 'payment_unknown', 'settlement_unclear', null]);
  }
  const no = await send(s, unsent);
  assert.deepEqual([no.status, Boolean(no.headers.get('www-authenticate'))], [402, true], 'this one was never sent');
});

test('a payment that is sent to another route than its challenge: used and unknown stay that, and one that paid nothing yet gets a new challenge', async (t) => {
  const store = sharedStore(), retry = evmRetry({ store }), lock = createPaymentLock({ store, log: quiet });
  const receipts = new Map(), calls = { settle: 0 };
  const facilitator = { async verify() { return { isValid: true }; }, async settle() { calls.settle++; return { success: true, transaction: '0x1' }; } };
  const mpp = createMppPay({ secret: 's', realm: 'svc.test', recipient: PAY_TO, routes: { 'GET /a': '$0.01', 'GET /b': '$0.01' }, facilitator, noteSent: retry.noteSent, refusalOf: retry.refusalOf, lock, tempo: { recipient: TEMPO_PAY_TO, getReceipt: async (hash) => receipts.get(hash) || null }, log: quiet });
  const app = express();
  app.use(mpp.middleware);
  app.use(unlessMppPaid((req, res) => res.status(402).json({})));
  app.get(['/a', '/b'], (req, res) => res.json({ ok: true }));
  const server = await new Promise((r) => { const x = http.createServer(app).listen(0, () => r(x)); });
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`, to = (path, authorization) => fetch(`${base}${path}`, { headers: { authorization } });
  const asked = async (method) => { const c = parseChallenges((await fetch(`${base}/a`)).headers.get('www-authenticate')).find((x) => x.params.method === method); return { ...c.params, request: c.request, requestRaw: c.params.request }; };
  const paid = await credentialFor(await asked('evm')), unsent = await credentialFor(await asked('evm'));
  assert.equal((await to('/a', paid)).status, 200);
  assert.deepEqual(await refused(await to('/b', paid)), [409, 'payment_already_used', undefined, null]);
  const no = await to('/b', unsent);
  assert.deepEqual([no.status, Boolean(no.headers.get('www-authenticate'))], [402, true]);
  assert.match((await no.json()).detail, /another route/);
  assert.equal(calls.settle, 1);
  const [one, two] = [await asked('tempo'), await asked('tempo')], other = `0x${'cd'.repeat(32)}`;
  for (const [hash, { id }] of [[HASH, one], [other, two]]) receipts.set(hash, { status: '0x1', from: agent.address, logs: [transferLog({ memo: memoFor('svc.test', id) })] });
  assert.equal((await to('/a', tempoCredential(one, HASH))).status, 200);
  assert.deepEqual(await refused(await to('/b', tempoCredential(one, HASH))), [409, 'payment_already_used', undefined, null]);
  assert.deepEqual(await refused(await to('/b', tempoCredential(two, other))), [409, 'payment_unknown', 'not_accepted', null]);
  assert.equal((await to('/a', tempoCredential(two, other))).status, 200, 'and it stays good for its own');
});

test('no MPP challenge on the 402 of an x402 payment that was sent and did not settle', async (t) => {
  const mpp = createMppPay({ secret: 's', realm: 'svc.test', recipient: PAY_TO, routes: { 'GET /paid': '$0.01' }, facilitator: {}, log: quiet });
  const app = express();
  app.use(mpp.middleware);
  app.get('/paid', (req, res) => { if (req.get('payment-signature')) res.set('PAYMENT-RESPONSE', 'x'); res.status(402).json({}); });
  const server = await new Promise((r) => { const x = http.createServer(app).listen(0, () => r(x)); });
  t.after(() => server.close());
  const ask = async (headers) => Boolean((await fetch(`http://127.0.0.1:${server.address().port}/paid`, { headers })).headers.get('www-authenticate'));
  assert.deepEqual([await ask({}), await ask({ 'payment-signature': 'x' })], [true, false]);
});

test('an evm payment whose end nobody heard: that is written down before the buyer hears it, also when the facilitator threw', async (t) => {
  for (const [settle, why] of [[{ success: false, errorReason: 'settlement_pending' }, 'settlement_pending'], [() => { throw Object.assign(new Error('timed out'), { errorReason: 'settle_failed' }); }, 'settle_failed'], [() => { throw new Error('reset'); }, undefined]]) {
    const told = [];
    const s = await serve({ settle, retry: { refusalOf: async () => { told.push('asked'); return null; }, noteSent: async () => ({ refused: null, done: async (...how) => { await new Promise((r) => setTimeout(r, 30)); told.push(how); } }) } }); t.after(s.close);
    await send(s, await signed(s));
    assert.deepEqual(told, ['asked', [false, why], 'asked']);
  }
});

test('one evm credential sent twice at the same moment: the second hears that it is in use, before anything is settled', async (t) => {
  let go, busy;
  const wait = new Promise((r) => { go = r; }), began = new Promise((r) => { busy = r; });
  const s = await serve({ retry: evmRetry(), verify: async () => { busy(); await wait; return { isValid: true }; } }); t.after(s.close);
  const paid = await signed(s), first = send(s, paid);
  await began;
  assert.deepEqual(await refused(await send(s, paid)), [409, 'payment_in_use', undefined, '10']);
  go();
  assert.equal((await first).status, 200);
  assert.deepEqual([s.calls.verify, s.calls.settle], [1, 1]);
});

test('an evm payment that another request took while this one was being answered: it is not sent', async (t) => {
  for (const [is, code, wait] of [['used', 'payment_already_used', null], ['in_use', 'payment_in_use', '10']]) {
    const s = await serve({ retry: { ...evmRetry(), noteSent: async () => ({ refused: is }) } }); t.after(s.close);
    assert.deepEqual(await refused(await send(s, await signed(s))), [409, code, undefined, wait]);
    assert.deepEqual([s.calls.verify, s.calls.settle], [1, 0]);
  }
});

test('an evm payment that the facilitator calls used: a 409; one that it refuses for good: its reason, and a new challenge', async (t) => {
  const used = 'invalid_exact_evm_nonce_already_used', httpError = (invalidReason, invalidMessage, status = 400) => ({ verify: async () => { throw new VerifyError(status, { isValid: false, invalidReason, invalidMessage }); } });
  for (const [options, detail] of [[{ verify: { isValid: false, invalidReason: used } }, /It was not sent again/], [httpError(used, 'authorization is used'), /It was not sent again/], [httpError(used, 'authorization is used', 500), /It was not sent again/], [{ settle: { success: false, errorReason: used } }, /^Settling this payment for this request failed/]]) {
    const s = await serve({ retry: evmRetry(), ...options }); t.after(s.close);
    const no = await send(s, await signed(s));
    assert.match((await no.clone().json()).detail, detail);
    assert.deepEqual(await refused(no), [409, 'payment_already_used', 'used_on_chain', null]);
  }
  for (const options of [{ verify: { isValid: false, invalidReason: 'insufficient_funds' } }, httpError('insufficient_funds'), { settle: { success: false, errorReason: 'insufficient_funds' } }]) {
    const s = await serve({ retry: evmRetry(), ...options }); t.after(s.close);
    const auth = await signed(s);
    for (let i = 0; i < 2; i++) {
      const no = await send(s, auth);
      assert.equal(no.status, 402);
      assert.ok(no.headers.get('www-authenticate'));
      assert.match((await no.json()).detail, /insufficient_funds/);
    }
  }
});

test('an evm payment while the facilitator is in trouble: that is what the answer and the log say', async (t) => {
  for (const [status, reason] of [[500, 'unexpected_verify_error'], [429, 'rate_limited']]) {
    const lines = [];
    const s = await serve({ retry: evmRetry(), log: { warn: (line) => lines.push(line) }, verify: async () => { throw new VerifyError(status, { isValid: false, invalidReason: reason }); } }); t.after(s.close);
    const no = await send(s, await signed(s));
    assert.deepEqual([no.status, Boolean(no.headers.get('www-authenticate')), (await no.json()).detail], [402, true, 'The payment could not be checked right now. Try again.']);
    assert.deepEqual(lines, [`MPP verify failed on GET /paid: ${reason}`]);
  }
});

test('an evm payment for a challenge that ran out: used stays used, and after the time that is remembered nobody says either way', async (t) => {
  let clock = Date.now();
  const store = sharedStore(() => clock), now = () => clock, start = () => serve({ now, retry: evmRetry({ store, now }) });
  const s = await start(), later = await start(); t.after(() => { s.close(); later.close(); });
  const paid = await signed(s), unused = await signed(s);
  assert.equal((await send(s, paid)).status, 200);
  const { params } = parseChallenges((await fetch(`${s.base}/paid`)).headers.get('www-authenticate'))[0], end = Math.floor(Date.parse(params.expires) / 1000) * 1000;
  clock = end + 7 * 86_400_000 - 1;
  for (const x of [s, later]) {
    assert.deepEqual(await refused(await send(x, paid)), [409, 'payment_already_used', undefined, null]);
    const no = await send(x, unused);
    assert.deepEqual([no.status, Boolean(no.headers.get('www-authenticate'))], [402, true], 'not used: that is known');
    assert.match((await no.json()).detail, /has expired/);
  }
  clock = end + 7 * 86_400_000;
  for (const x of [s, later]) for (const auth of [paid, unused]) assert.deepEqual(await refused(await send(x, auth)), [409, 'payment_unknown', 'retention_expired', null]);
  assert.equal(s.calls.settle + later.calls.settle, 1);
});

test('routes with parameters match, and an answer that bypasses res.send is refused, not served unpaid', async (t) => {
  const calls = { settle: 0 };
  const facilitator = { async verify() { return { isValid: true }; }, async settle() { calls.settle++; return { success: true, transaction: '0x1' }; } };
  const mpp = createMppPay({ secret: 's', realm: 'svc.test', recipient: PAY_TO, routes: { 'GET /signal/:pair': '$0.02', 'GET /raw': '$0.01' }, facilitator, log: quiet });
  const app = express();
  app.use(mpp.middleware);
  app.use(unlessMppPaid((req, res, next) => (req.path === '/free' ? next() : res.status(402).json({}))));
  app.get('/signal/:pair', (req, res) => res.type('text').send(`signal ${req.params.pair}`));
  app.get('/raw', (req, res) => { res.status(200); res.end('raw'); });
  const server = await new Promise((r) => { const s = http.createServer(app).listen(0, () => r(s)); });
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;

  const [{ params, request }] = parseChallenges((await fetch(`${base}/signal/BTC-USDT`)).headers.get('www-authenticate'));
  assert.equal(request.amount, '20000');
  const c = { ...params, request, requestRaw: params.request };
  let res = await fetch(`${base}/signal/BTC-USDT`, { headers: { authorization: await credentialFor(c) } });
  assert.equal(res.status, 200);
  assert.equal(await res.text(), 'signal BTC-USDT');
  assert.ok(res.headers.get('payment-receipt'));
  assert.equal(calls.settle, 1);

  const raw = parseChallenges((await fetch(`${base}/raw`)).headers.get('www-authenticate'))[0];
  res = await fetch(`${base}/raw`, { headers: { authorization: await credentialFor({ ...raw.params, request: raw.request, requestRaw: raw.params.request }) } });
  assert.equal(res.status, 402);
  assert.equal(calls.settle, 1);
});

test('a challenge from another service with the same secret and route is refused', async (t) => {
  const s = await serve(); t.after(s.close);
  const facilitator = { async verify() { return { isValid: true }; }, async settle() { return { success: true }; } };
  const other = createMppPay({ secret: 'test-secret', realm: 'other.test', recipient: PAY_TO, routes: { 'GET /paid': '$0.01' }, facilitator, log: quiet });
  const oc = other.challengeFor('GET /paid');
  const c = { ...oc, requestRaw: Buffer.from(canonical(oc.request)).toString('base64url') };
  const res = await fetch(`${s.base}/paid`, { headers: { authorization: await credentialFor(c) } });
  assert.equal(res.status, 402);
  assert.match((await res.json()).detail, /another service/);
  assert.equal(s.calls.verify, 0);
});

// Tempo (push mode): the agent pays on Tempo itself and sends the hash; a fake RPC holds the receipts.
const TEMPO_PAY_TO = '0x1111111111111111111111111111111111111111';
const TEMPO_USDC = getAddress('0x20c000000000000000000000b9537d11c60e8b50');
const TOPIC = keccak256(stringToHex('TransferWithMemo(address,address,uint256,bytes32)'));
const pad = (addr) => `0x${addr.slice(2).toLowerCase().padStart(64, '0')}`;
// The mppx memo: keccak("mpp")[0:4], 01, keccak(realm)[0:10], client [10], keccak(id)[0:7].
const memoFor = (realm, id) => `0x${keccak256(stringToHex('mpp')).slice(2, 10)}01${keccak256(stringToHex(realm)).slice(2, 22)}${'0'.repeat(20)}${keccak256(stringToHex(id)).slice(2, 16)}`;
const transferLog = ({ from = agent.address, to = TEMPO_PAY_TO, amount = 10000n, memo, token = TEMPO_USDC }) => ({
  address: token.toLowerCase(), topics: [TOPIC, pad(from), pad(to), memo], data: `0x${amount.toString(16).padStart(64, '0')}`,
});

function serveTempo({ status = 200, price = '$0.01', now, stream = false, rpcDown = false, sendRaw = null, lock = createPaymentLock(), receipts = new Map(), work = null } = {}) {
  const calls = { x402: 0, handler: 0 };
  const mpp = createMppPay({
    secret: 'test-secret', realm: 'svc.test', recipient: PAY_TO, routes: { 'GET /paid': price }, now,
    facilitator: { async verify() { return { isValid: true }; }, async settle() { return { success: true, transaction: '0xabc' }; } },
    tempo: { recipient: TEMPO_PAY_TO, getReceipt: async (hash) => { if (rpcDown) throw new Error('down'); return receipts.get(hash) || null; }, ...(sendRaw ? { sendRaw: (raw) => sendRaw(raw, receipts), waitMs: 0 } : {}) },
    lock, log: quiet,
  });
  const app = express();
  app.use(mpp.middleware);
  app.use(unlessMppPaid((req, res, next) => { if (req.path !== '/paid') return next(); calls.x402++; res.status(402).json({ x402Version: 2, accepts: [] }); }));
  app.get('/paid', async (req, res) => { calls.handler++; await work?.(); res.on('finish', () => { calls.locals = res.locals.mppPayment; }); if (stream) return res.end('{"ok":true}'); res.status(status).json({ ok: status === 200, locals: res.locals.mppPayment || null }); });
  return new Promise((resolve) => {
    const server = http.createServer(app).listen(0, () => resolve({ base: `http://127.0.0.1:${server.address().port}`, receipts, calls, mpp, close: () => server.close() }));
  });
}

async function tempoChallenge(base) {
  const res = await fetch(`${base}/paid`);
  assert.equal(res.status, 402);
  const all = parseChallenges(res.headers.get('www-authenticate'));
  const t = all.find((c) => c.params.method === 'tempo');
  return { ...t.params, request: t.request, requestRaw: t.params.request, all };
}
const tempoCredential = (c, hash, { source = `did:pkh:eip155:4217:${agent.address}`, type = 'hash', signature } = {}) => {
  const { request, requestRaw, all, ...rest } = c;
  const payload = type === 'transaction' ? { signature, type } : { hash, type };
  return `Payment ${Buffer.from(JSON.stringify({ challenge: { ...rest, request: requestRaw }, payload, ...(source ? { source } : {}) })).toString('base64url')}`;
};
const HASH = `0x${'ab'.repeat(32)}`;

test('the 402 offers tempo (push and pull, USDC.e on chain 4217) next to evm', async (t) => {
  const s = await serveTempo();
  t.after(s.close);
  const c = await tempoChallenge(s.base);
  assert.deepEqual(c.all.map((x) => x.params.method), ['evm', 'tempo']);
  assert.deepEqual(c.request, { amount: '10000', currency: TEMPO_USDC, methodDetails: { chainId: 4217, supportedModes: ['push', 'pull'] }, recipient: TEMPO_PAY_TO });
  assert.equal(s.mpp.tempo.network, 'Tempo');
});

test('a Tempo hash with the bound memo is served once, with a receipt', async (t) => {
  const s = await serveTempo();
  t.after(s.close);
  const c = await tempoChallenge(s.base);
  s.receipts.set(HASH, { status: '0x1', from: agent.address.toLowerCase(), logs: [transferLog({ memo: memoFor('svc.test', c.id) })] });
  const auth = tempoCredential(c, HASH);
  const res = await fetch(`${s.base}/paid`, { headers: { authorization: auth } });
  assert.equal(res.status, 200);
  await res.json();
  assert.deepEqual(s.calls.locals, { usd: 0.01, network: 'Tempo', payer: agent.address, tx: HASH, protocol: 'mpp' });
  const receipt = JSON.parse(Buffer.from(res.headers.get('payment-receipt'), 'base64url').toString());
  assert.equal(receipt.method, 'tempo');
  assert.equal(receipt.reference, HASH);
  assert.equal(s.calls.x402, 1); // only the first, unpaid request
  const again = await fetch(`${s.base}/paid`, { headers: { authorization: auth } });
  assert.deepEqual(await refused(again), [409, 'payment_already_used', undefined, null]);
});

// Redis as answer-store.js offers it, for more than one process. away: it doesn't answer.
const sharedStore = (now = Date.now) => {
  const kept = new Map(), s = { ready: true, away: false };
  const ask = (f) => async (...args) => { if (s.away === true || s.away === f.name) throw new Error('down'); return f(...args); };
  const get = (k) => (kept.get(k)?.until > now() ? kept.get(k) : null);
  return Object.assign(s, { kept, get: ask(get), put: ask(function put(k, v) { kept.set(k, v); }), claim: ask(function claim(k, v) { const was = get(k); if (!was) kept.set(k, v); return was; }), replace: ask(function replace(k, is, v) { const was = get(k); if (!was || !is(was)) return false; if (v) kept.set(k, v); else kept.delete(k); return true; }), del: ask(function del(k) { kept.delete(k); }) });
};
const tempoPaid = async (s, ...others) => {
  const c = await tempoChallenge(s.base);
  s.receipts.set(HASH, { status: '0x1', from: agent.address, logs: [transferLog({ memo: memoFor('svc.test', c.id) })] });
  const send = async (to) => { const res = await fetch(`${to.base}/paid`, { headers: { authorization: tempoCredential(c, HASH) } }); return { status: res.status, detail: (await res.json()).detail }; };
  return [s, ...others].map((x) => () => send(x));
};
const tempoProcesses = async (t, n, options = {}) => {
  const store = sharedStore(), receipts = new Map();
  const all = await Promise.all(Array.from({ length: n }, () => serveTempo({ receipts, lock: createPaymentLock({ store, log: quiet }), ...options })));
  t.after(() => all.forEach((s) => s.close()));
  return { store, all };
};

test('one Tempo transaction pays one answer, over all processes on one store and after a restart', async (t) => {
  let go;
  const wait = new Promise((resolve) => { go = resolve; });
  const { store, all } = await tempoProcesses(t, 3, { work: () => wait });
  const [a, b, c] = await tempoPaid(...all);
  const first = a();
  while (!all[0].calls.handler) await new Promise((r) => setTimeout(r, 5));
  assert.match((await b()).detail, /paying for another request right now/);
  go();
  assert.equal((await first).status, 200);
  for (const again of [a, b, c]) assert.match((await again()).detail, /already paid/);
  // A week longer than its challenge is good for: until then "not used" can be said of it too.
  const left = [...store.kept.values()].find((e) => e.body.toString().startsWith('used')).until - Date.now();
  assert.ok(left > 7 * 86_400_000 + 270_000 && left < 7 * 86_400_000 + 301_000, String(left));
  assert.equal(all.reduce((n, s) => n + s.calls.handler, 0), 1);
});

test('a Tempo hash is public: with another challenge it gets no answer, and does not keep the buyer waiting', async (t) => {
  const s = await serveTempo(), { receipts } = s;
  t.after(s.close);
  const mine = await tempoChallenge(s.base), other = await tempoChallenge(s.base);
  receipts.set(HASH, { status: '0x1', from: agent.address, logs: [transferLog({ memo: memoFor('svc.test', mine.id) })] });
  const send = (c, options) => fetch(`${s.base}/paid`, { headers: { authorization: tempoCredential(c, HASH, options) } });
  // Someone else's request is still being looked up while the buyer's comes in.
  const { get } = receipts;
  let go, asked = 0;
  const wait = new Promise((resolve) => { go = resolve; });
  receipts.get = function (hash) { return asked++ ? get.call(this, hash) : wait.then(() => get.call(this, hash)); };
  const theirs = send(other, { source: null });
  while (!asked) await new Promise((r) => setTimeout(r, 5));
  assert.equal((await send(mine)).status, 200);
  go();
  const refused = await theirs;
  assert.equal(refused.status, 409);
  assert.match((await refused.json()).detail, /with the MPP memo for this challenge/);
  assert.equal(s.calls.handler, 1);
});

test('no two 402s have the same challenge, also in the same moment', () => {
  const mpp = createMppPay({ secret: 's', realm: 'svc.test', recipient: PAY_TO, routes: { 'GET /paid': '$0.01' }, facilitator: {}, tempo: { recipient: TEMPO_PAY_TO }, lock: createPaymentLock(), now: () => 1_000_000 });
  for (const method of ['evm', 'tempo']) {
    const ids = Array.from({ length: 50 }, () => mpp.challengeFor('GET /paid', method).id);
    assert.equal(new Set(ids).size, 50, method);
  }
});

test('the store is away: tempo is not offered, and a payment that was made waits for it', async (t) => {
  const { store, all } = await tempoProcesses(t, 2);
  const [a, b] = await tempoPaid(...all);
  store.away = true;
  store.ready = false;
  assert.match((await a()).detail, /could not be checked right now/);
  assert.equal(all[0].calls.handler, 0);
  assert.deepEqual(parseChallenges((await fetch(`${all[0].base}/paid`)).headers.get('www-authenticate')).map((x) => x.params.method), ['evm']);
  store.away = false;
  store.ready = true;
  assert.equal((await a()).status, 200);
  assert.match((await b()).detail, /already paid/);
});

test('an answer only goes out once it is written down that its Tempo payment is used', async (t) => {
  const { store, all } = await tempoProcesses(t, 2);
  const [a, b] = await tempoPaid(...all);
  const { replace } = store;
  store.replace = async () => { store.replace = replace; throw new Error('down'); };
  assert.match((await a()).detail, /could not be checked right now/);
  await new Promise((r) => setTimeout(r, 20));
  assert.equal((await b()).status, 200, 'let go: the same credential pays, at any process');
  assert.match((await a()).detail, /already paid/);
});

test('tempo without a lock is a mistake in the set-up', () => {
  assert.throws(() => createMppPay({ secret: 's', realm: 'svc.test', recipient: PAY_TO, routes: { 'GET /paid': '$0.01' }, tempo: { recipient: TEMPO_PAY_TO } }), /needs a payment lock/);
});

test('a failed answer frees the hash, so the same credential can be sent again', async (t) => {
  const s = await serveTempo({ status: 500 });
  t.after(s.close);
  const c = await tempoChallenge(s.base);
  s.receipts.set(HASH, { status: '0x1', from: agent.address, logs: [transferLog({ memo: memoFor('svc.test', c.id) })] });
  const auth = tempoCredential(c, HASH);
  assert.equal((await fetch(`${s.base}/paid`, { headers: { authorization: auth } })).status, 500);
  assert.equal((await fetch(`${s.base}/paid`, { headers: { authorization: auth } })).status, 500);
  assert.equal(s.calls.handler, 2);
});

test('refuses Tempo payments that pay the wrong amount, recipient, token, payer or challenge', async (t) => {
  const s = await serveTempo();
  t.after(s.close);
  const c = await tempoChallenge(s.base);
  const memo = memoFor('svc.test', c.id);
  const cases = {
    amount: transferLog({ memo, amount: 9999n }),
    recipient: transferLog({ memo, to: PAY_TO }),
    token: transferLog({ memo, token: '0x20c0000000000000000000000000000000000000' }),
    payer: transferLog({ memo, from: TEMPO_PAY_TO }),
    otherChallenge: transferLog({ memo: memoFor('svc.test', 'another-id') }),
    otherRealm: transferLog({ memo: memoFor('other.test', c.id) }),
  };
  let i = 0;
  for (const [name, log] of Object.entries(cases)) {
    const hash = `0x${String(++i).padStart(64, '0')}`;
    s.receipts.set(hash, { status: '0x1', from: agent.address, logs: [log] });
    const res = await fetch(`${s.base}/paid`, { headers: { authorization: tempoCredential(c, hash) } });
    assert.match((await res.clone().json()).detail, /No transfer.*look it up before you pay again/, name);
    assert.deepEqual(await refused(res), [409, 'payment_unknown', 'not_accepted', null], `${name}: the money may have moved`);
  }
  const reverted = `0x${'cd'.repeat(32)}`;
  s.receipts.set(reverted, { status: '0x0', from: agent.address, logs: [transferLog({ memo })] });
  const failed = await fetch(`${s.base}/paid`, { headers: { authorization: tempoCredential(c, reverted) } });
  assert.deepEqual([failed.status, Boolean(failed.headers.get('www-authenticate'))], [402, true], 'nothing moved');
  assert.match((await failed.json()).detail, /failed on Tempo/);
  assert.match((await (await fetch(`${s.base}/paid`, { headers: { authorization: tempoCredential(c, `0x${'ee'.repeat(32)}`) } })).json()).detail, /isn't on Tempo/);
  const unread = await fetch(`${s.base}/paid`, { headers: { authorization: tempoCredential(c, HASH, { type: 'transaction' }) } });
  assert.deepEqual([unread.status, Boolean(unread.headers.get('www-authenticate'))], [402, true], 'never sent');
  assert.match((await unread.json()).detail, /signed Tempo transaction/);
  // Paid already, all of these: another chain named as the payer's, a 402 of another service, and one that was changed.
  const elsewhere = createMppPay({ secret: 'test-secret', realm: 'other.test', recipient: PAY_TO, routes: { 'GET /paid': '$0.01' }, tempo: { recipient: TEMPO_PAY_TO }, lock: createPaymentLock(), log: quiet }).challengeFor('GET /paid', 'tempo');
  for (const [credential, detail] of [
    [tempoCredential(c, HASH, { source: `did:pkh:eip155:8453:${agent.address}` }), /^source must be/],
    [tempoCredential({ ...elsewhere, requestRaw: Buffer.from(canonical(elsewhere.request)).toString('base64url') }, HASH), /^That challenge is for another service/],
    [tempoCredential({ ...c, expires: new Date(Date.now() + 9e6).toISOString() }, HASH), /^That challenge wasn't issued here/],
  ]) {
    const res = await fetch(`${s.base}/paid`, { headers: { authorization: credential } });
    assert.match((await res.clone().json()).detail, detail);
    assert.deepEqual(await refused(res), [409, 'payment_unknown', 'not_accepted', null], String(detail));
  }
  assert.equal(s.calls.handler, 0);
});

test('without a source the transaction sender is the payer; an RPC outage is retryable', async (t) => {
  const s = await serveTempo();
  t.after(s.close);
  const c = await tempoChallenge(s.base);
  s.receipts.set(HASH, { status: '0x1', from: agent.address, logs: [transferLog({ memo: memoFor('svc.test', c.id) })] });
  assert.equal((await fetch(`${s.base}/paid`, { headers: { authorization: tempoCredential(c, HASH, { source: null }) } })).status, 200);
  const down = await serveTempo({ rpcDown: true });
  t.after(down.close);
  const c2 = await tempoChallenge(down.base);
  const res = await fetch(`${down.base}/paid`, { headers: { authorization: tempoCredential(c2, HASH) } });
  assert.deepEqual(await refused(res), [409, 'payment_unknown', 'not_checked', '10']);
});

test('a Tempo payment for a challenge that is not good any more: the money may have moved, so no new challenge', async (t) => {
  let clock = Date.now();
  const now = () => clock, store = sharedStore(now), receipts = new Map();
  const start = (options) => serveTempo({ now, receipts, lock: createPaymentLock({ store, now, log: quiet }), ...options });
  const s = await start(), later = await start(), dearer = await start({ price: '$0.02' });
  t.after(() => { for (const x of [s, later, dearer]) x.close(); });
  const c = await tempoChallenge(s.base), lost = await tempoChallenge(s.base), LOST = `0x${'cd'.repeat(32)}`;
  for (const [hash, { id }] of [[HASH, c], [LOST, lost]]) receipts.set(hash, { status: '0x1', from: agent.address, logs: [transferLog({ memo: memoFor('svc.test', id) })] });
  const paid = tempoCredential(c, HASH), unused = tempoCredential(lost, LOST);
  assert.equal((await send(s, paid)).status, 200);
  assert.deepEqual(await refused(await send(dearer, paid)), [409, 'payment_already_used', undefined, null], 'the price changed since');
  assert.deepEqual(await refused(await send(dearer, unused)), [409, 'payment_unknown', 'not_accepted', null]);
  const end = Date.parse(c.expires);
  for (const time of [end + 1000, end + 7 * 86_400_000 - 1]) {
    clock = time;
    for (const x of [s, later]) {
      const again = await send(x, paid);
      assert.deepEqual((await again.clone().json()).retention, { used_payment_seconds: 604_800, payment_id_seconds: 0, answer_seconds: 0 });
      assert.deepEqual(await refused(again), [409, 'payment_already_used', undefined, null]);
      assert.deepEqual(await refused(await send(x, unused)), [409, 'payment_unknown', 'challenge_expired', null]);
    }
  }
  clock = Math.max(end, Date.parse(lost.expires)) + 7 * 86_400_000;
  for (const x of [s, later]) for (const auth of [paid, unused]) assert.deepEqual(await refused(await send(x, auth)), [409, 'payment_unknown', 'retention_expired', null]);
  assert.equal(s.calls.handler + later.calls.handler + dearer.calls.handler, 1);
});

test('an answer that goes out without res.send is not served over MPP, and the Tempo payment stays good', async (t) => {
  const receipts = new Map(), lock = createPaymentLock();
  const s = await serveTempo({ receipts, lock, stream: true }), good = await serveTempo({ receipts, lock });
  t.after(() => { s.close(); good.close(); });
  const c = await tempoChallenge(s.base), auth = tempoCredential(c, HASH);
  receipts.set(HASH, { status: '0x1', from: agent.address, logs: [transferLog({ memo: memoFor('svc.test', c.id) })] });
  assert.deepEqual(await refused(await send(s, auth)), [409, 'payment_open', 'not_served', '10']);
  assert.equal((await send(good, auth)).status, 200);
});

test('offers list tempo next to evm when it is on', () => {
  const spec = { info: {}, paths: { '/paid': { get: { summary: 'Paid', 'x-payment-info': { price: { mode: 'fixed', amount: '0.01', currency: 'USD' } } } } } };
  addMppOffers(spec, { tempo: { currency: TEMPO_USDC } });
  const info = spec.paths['/paid'].get['x-payment-info'];
  assert.deepEqual(info.offers.map((o) => [o.method, o.currency, o.amount]), [['evm', BASE_USDC, '10000'], ['tempo', TEMPO_USDC, '10000']]);
  assert.deepEqual(info.protocols.map((p) => Object.keys(p)[0]), ['x402', 'mpp', 'mpp']);
});
