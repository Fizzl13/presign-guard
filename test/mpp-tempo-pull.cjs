// MPP tempo pull mode: the agent sends a signed Tempo transfer (paying its own fee) and we broadcast it after
// checking its one call. No network: a fake Tempo node holds the receipts.
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const express = require('express');
const { keccak256, stringToHex, getAddress, encodeFunctionData, decodeFunctionData, parseSignature } = require('viem');
const { privateKeyToAccount } = require('viem/accounts');
const { Transaction, Abis } = require('viem/tempo');
const { createMppPay, unlessMppPaid, RpcRefused } = require("../src/mpp-pay.cjs");
let createPaymentLock;
test.before(async () => { ({ createPaymentLock } = await import("../src/payment-lock.js")); });

const REALM = 'svc.test';
const TEMPO_PAY_TO = '0x1111111111111111111111111111111111111111';
const TEMPO_USDC = getAddress('0x20c000000000000000000000b9537d11c60e8b50');
const agent = privateKeyToAccount('0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d');
const TOPIC = keccak256(stringToHex('TransferWithMemo(address,address,uint256,bytes32)'));
const pad = (a) => `0x${a.slice(2).toLowerCase().padStart(64, '0')}`;
const memoFor = (realm, id) => `0x${keccak256(stringToHex('mpp')).slice(2, 10)}01${keccak256(stringToHex(realm)).slice(2, 22)}${'0'.repeat(20)}${keccak256(stringToHex(id)).slice(2, 16)}`;
const b64u = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');

async function signedTx({ to = TEMPO_PAY_TO, amount = 10000n, memo, token = TEMPO_USDC, chainId = 4217, signer = agent } = {}) {
  const data = encodeFunctionData({ abi: Abis.tip20, functionName: 'transferWithMemo', args: [to, amount, memo] });
  const tx = { chainId, calls: [{ to: token, data }], gas: 100000n, maxFeePerGas: 1n, maxPriorityFeePerGas: 1n, nonce: 0n, nonceKey: 0n, type: 'tempo' };
  const unsigned = await Transaction.serialize(tx);
  return Transaction.serialize(tx, parseSignature(await signer.sign({ hash: keccak256(unsigned) })));
}

function serve(sendRaw, { now, lock = createPaymentLock(), receipts = new Map(), waitMs = 0 } = {}) {
  const calls = { handler: 0 };
  const mpp = createMppPay({
    secret: 'test-secret', realm: REALM, routes: { 'GET /paid': '$0.01' }, log: { warn() {} }, lock, now,
    tempo: { recipient: TEMPO_PAY_TO, getReceipt: async (h) => receipts.get(h) || null, sendRaw: (raw) => sendRaw(raw, receipts), waitMs },
  });
  const app = express();
  app.use(mpp.middleware);
  app.use(unlessMppPaid((req, res) => res.status(402).json({ x402Version: 2, accepts: [] })));
  app.get('/paid', (req, res) => { calls.handler++; res.json({ ok: true, paid: res.locals.mppPayment || null }); });
  return new Promise((resolve) => {
    const server = http.createServer(app).listen(0, () => resolve({ base: `http://127.0.0.1:${server.address().port}`, mpp, calls, receipts, close: () => server.close() }));
  });
}
const credential = (c, payload, source = `did:pkh:eip155:4217:${agent.address}`) => {
  const challenge = { id: c.id, realm: c.realm, method: c.method, intent: c.intent, request: Buffer.from(JSON.stringify(c.request)).toString('base64url'), expires: c.expires, opaque: c.opaque };
  return `Payment ${b64u({ challenge, payload, source })}`;
};
const fakeNode = (sent) => async (raw, receipts) => {
  sent.push(raw);
  const tx = Transaction.deserialize(raw);
  const { args } = decodeFunctionData({ abi: Abis.tip20, data: tx.calls[0].data });
  receipts.set(keccak256(raw).toLowerCase(), { status: '0x1', from: tx.from, logs: [{ address: tx.calls[0].to.toLowerCase(), topics: [TOPIC, pad(tx.from), pad(args[0]), args[2]], data: `0x${args[1].toString(16).padStart(64, '0')}` }] });
  return keccak256(raw);
};

test('tempo challenge offers push and pull', async () => {
  const s = await serve(async () => {});
  try { assert.deepEqual(s.mpp.challengeFor('GET /paid', 'tempo').request.methodDetails.supportedModes, ['push', 'pull']); } finally { s.close(); }
});

test('pull: a signed transfer is checked, broadcast once and served with a receipt', async () => {
  const sent = [];
  const s = await serve(fakeNode(sent));
  try {
    const c = s.mpp.challengeFor('GET /paid', 'tempo');
    const raw = await signedTx({ memo: memoFor(REALM, c.id) });
    const auth = credential(c, { type: 'transaction', signature: raw });
    const res = await fetch(`${s.base}/paid`, { headers: { authorization: auth } });
    assert.equal(res.status, 200);
    await res.json();
    assert.deepEqual(sent, [raw]);
    const receipt = JSON.parse(Buffer.from(res.headers.get('payment-receipt'), 'base64url').toString());
    assert.equal(receipt.method, 'tempo');
    assert.equal(receipt.reference, keccak256(raw).toLowerCase());
    assert.equal(s.calls.handler, 1);
    const again = await fetch(`${s.base}/paid`, { headers: { authorization: auth } });
    assert.deepEqual([again.status, again.headers.get('www-authenticate'), (await again.json()).code], [409, null, 'payment_already_used']);
    assert.equal(sent.length, 1);
  } finally { s.close(); }
});

test('pull: a transaction that paid already, for a challenge that ran out: known as used, by the hash of what was sent', async () => {
  let clock = Date.now();
  const now = () => clock, sent = [];
  const s = await serve(fakeNode(sent), { now, lock: createPaymentLock({ now }) });
  try {
    const c = s.mpp.challengeFor('GET /paid', 'tempo');
    const headers = { authorization: credential(c, { type: 'transaction', signature: await signedTx({ memo: memoFor(REALM, c.id) }) }) };
    assert.equal((await fetch(`${s.base}/paid`, { headers })).status, 200);
    clock = Date.parse(c.expires) + 1000;
    const late = await fetch(`${s.base}/paid`, { headers });
    assert.deepEqual([late.status, late.headers.get('www-authenticate'), (await late.json()).code], [409, null, 'payment_already_used']);
    assert.equal(sent.length, 1);
  } finally { s.close(); }
});

test('pull: wrong recipient, amount, token, challenge or chain is never broadcast', async () => {
  const sent = [];
  const s = await serve(fakeNode(sent));
  try {
    const c = s.mpp.challengeFor('GET /paid', 'tempo');
    const memo = memoFor(REALM, c.id);
    for (const raw of [
      await signedTx({ memo, to: '0x2222222222222222222222222222222222222222' }),
      await signedTx({ memo, amount: 9999n }),
      await signedTx({ memo, token: '0x20c0000000000000000000000000000000000000' }),
      await signedTx({ memo: memoFor(REALM, 'other') }),
      await signedTx({ memo, chainId: 42431 }),
      '0x76deadbeef',
    ]) {
      const res = await fetch(`${s.base}/paid`, { headers: { authorization: credential(c, { type: 'transaction', signature: raw }) } });
      assert.equal(res.status, 402);
    }
    assert.equal(sent.length, 0);
    assert.equal(s.calls.handler, 0);
  } finally { s.close(); }
});

test('pull: a refused broadcast is refused, unless the transaction is already on chain', async () => {
  let onChain = false;
  let cid;
  const s = await serve(async (raw, receipts) => {
    if (onChain) receipts.set(keccak256(raw).toLowerCase(), { status: '0x1', from: agent.address, logs: [{ address: TEMPO_USDC.toLowerCase(), topics: [TOPIC, pad(agent.address), pad(TEMPO_PAY_TO), memoFor(REALM, cid)], data: `0x${(10000).toString(16).padStart(64, '0')}` }] });
    throw new RpcRefused(onChain ? 'already known' : 'insufficient funds for fee');
  });
  try {
    const c = s.mpp.challengeFor('GET /paid', 'tempo');
    cid = c.id;
    const auth = credential(c, { type: 'transaction', signature: await signedTx({ memo: memoFor(REALM, c.id) }) });
    const res = await fetch(`${s.base}/paid`, { headers: { authorization: auth } });
    assert.equal(res.status, 402);
    assert.match((await res.json()).detail, /Tempo refused the transaction/);
    onChain = true;
    assert.equal((await fetch(`${s.base}/paid`, { headers: { authorization: auth } })).status, 200);
  } finally { s.close(); }
});

test('pull: once a node may have the transaction, what it says of it later is no reason to pay again', async () => {
  const said = [null, 'transaction expired', 'nonce too low: next nonce 1, tx nonce 0', 'insufficient funds for fee'];
  const paying = async (s) => {
    const c = s.mpp.challengeFor('GET /paid', 'tempo'), auth = credential(c, { type: 'transaction', signature: await signedTx({ memo: memoFor(REALM, c.id) }) });
    return async () => { const res = await fetch(`${s.base}/paid`, { headers: { authorization: auth } }), { code, reason } = await res.json(); return [res.status, code, reason, res.headers.get('www-authenticate')]; };
  };
  for (const first of [null, new Error('timed out')]) {
    let n = 0;
    const s = await serve(async () => { const no = said[n++]; if (n === 1 && first) throw first; if (no) throw new RpcRefused(no); }, { waitMs: 1 });
    try {
      const send = await paying(s);
      assert.deepEqual(await send(), first ? [409, 'payment_unknown', 'not_checked', null] : [409, 'payment_open', 'not_on_chain_yet', null]);
      for (let i = 1; i < said.length; i++) assert.deepEqual(await send(), [409, 'payment_unknown', 'settlement_unclear', null], said[i]);
      assert.equal(n, said.length);
    } finally { s.close(); }
  }
  // Another process sent it: only the words say so.
  const other = await serve(async () => { throw new RpcRefused(said[2]); }, { waitMs: 1 });
  try { assert.deepEqual(await (await paying(other))(), [409, 'payment_unknown', 'settlement_unclear', null]); } finally { other.close(); }
});

test('pull: a transaction that the node has already, and that is in no block yet, is waited for; the buyer never hears that it was refused', async () => {
  const said = ['already known', 'transaction already imported', 'known transaction: 0xabc'];
  let land = null, sent = 0, cid;
  const s = await serve(async (raw, receipts) => {
    land = () => receipts.set(keccak256(raw).toLowerCase(), { status: '0x1', from: agent.address, logs: [{ address: TEMPO_USDC.toLowerCase(), topics: [TOPIC, pad(agent.address), pad(TEMPO_PAY_TO), memoFor(REALM, cid)], data: `0x${(10000).toString(16).padStart(64, '0')}` }] });
    if (sent++) throw new RpcRefused(said[sent - 2]);
  }, { waitMs: 20 });
  try {
    const c = s.mpp.challengeFor('GET /paid', 'tempo');
    cid = c.id;
    const auth = credential(c, { type: 'transaction', signature: await signedTx({ memo: memoFor(REALM, c.id) }) });
    const send = () => fetch(`${s.base}/paid`, { headers: { authorization: auth } });
    for (let i = 0; i < 3; i++) {
      const res = await send();
      assert.deepEqual([res.status, res.headers.get('www-authenticate'), res.headers.get('retry-after')], [409, null, '10']);
      const { code, reason, detail } = await res.json();
      assert.deepEqual([code, reason], ['payment_open', 'not_on_chain_yet']);
      assert.match(detail, /isn't on .* \(yet\)\. Send the same credential again/);
    }
    const last = send(); // lands while the last one waits for it
    setTimeout(() => land(), 5);
    assert.equal((await last).status, 200);
    assert.deepEqual([sent, s.calls.handler], [4, 1]);
  } finally { s.close(); }
});

// Redis as answer-store.js offers it, for more than one process. away: it doesn't answer.
const sharedStore = () => {
  const kept = new Map(), s = { ready: true, away: false }, get = (k) => kept.get(k) ?? null;
  const ask = (f) => async (...args) => { if (s.away) throw new Error('down'); return f(...args); };
  return Object.assign(s, { get: ask(get), put: ask((k, v) => { kept.set(k, v); }), claim: ask((k, v) => { const was = get(k); if (!was) kept.set(k, v); return was; }), replace: ask((k, is, v) => { const was = get(k); if (!was || !is(was)) return false; if (v) kept.set(k, v); else kept.delete(k); return true; }), del: ask((k) => { kept.delete(k); }) });
};

test('one Tempo payment pays one answer over all processes, and none while their store is away', async () => {
  const store = sharedStore(), sent = [], receipts = new Map();
  const [a, b] = await Promise.all([1, 2].map(() => serve(fakeNode(sent), { receipts, lock: createPaymentLock({ store, log: { warn() {} } }) })));
  const offered = async (s) => /method="tempo"/.test((await fetch(`${s.base}/paid`)).headers.get('www-authenticate') ?? '');
  try {
    const c = a.mpp.challengeFor('GET /paid', 'tempo');
    const headers = { authorization: credential(c, { type: 'transaction', signature: await signedTx({ memo: memoFor(REALM, c.id) }) }) };
    const pay = async (s) => { const res = await fetch(`${s.base}/paid`, { headers }); return [res.status, (await res.json()).detail]; };
    assert.equal(await offered(b), true);
    Object.assign(store, { away: true, ready: false });
    assert.match((await pay(a))[1], /could not be checked right now/);
    assert.equal(await offered(b), false, 'not offered either');
    assert.equal(sent.length, 0, 'not sent');
    Object.assign(store, { away: false, ready: true });
    assert.deepEqual(await pay(a), [200, undefined]);
    for (const s of [a, b]) assert.match((await pay(s))[1], /already paid/);
    assert.equal(a.calls.handler + b.calls.handler, 1);
  } finally { a.close(); b.close(); }
});
