// pay-again.js: what stands between the pay button in the browser and the network, against a service that uses payment-retry.js.
import test from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import express from "express";
import { paymentMiddleware, x402ResourceServer } from "@x402/express";
import { ExactEvmScheme } from "@x402/evm/exact/server";
import { ExactEvmScheme as ExactEvmClient } from "@x402/evm/exact/client";
import { x402Client } from "@x402/core/client";
import { wrapFetchWithPayment } from "@x402/fetch";
import { privateKeyToAccount, generatePrivateKey } from "viem/accounts";
import { createPaymentRetry, paymentIdentifierExtension } from "../src/payment-retry.js";
import { createRail } from "../src/payment-rail.js";
import { payAgain, servePayAgain, PAY_AGAIN_SCRIPT } from "../src/pay-again.js";

const BASE = "eip155:8453";
// The time that waiting pages let pass, for the services too.
let ahead = 0;
const account = privateKeyToAccount(generatePrivateKey());

// A service with one paid route (GET and POST). says: what the facilitator answers to a settlement; chain: what the chain shows.
async function shop({ says = () => "settled", chain = { state: "open", until: 0 }, extensions = paymentIdentifierExtension, onServe = () => null } = {}) {
  const sent = [], s = { sent, chain, served: 0 };
  const facilitator = {
    getSupported: async () => ({ kinds: [{ x402Version: 2, scheme: "exact", network: BASE }], extensions: [], signers: {} }),
    verify: async (p) => ({ isValid: true, payer: p.payload.authorization.from }),
    settle: async (p) => {
      const nonce = p.payload.authorization.nonce;
      sent.push(nonce);
      const now = says(sent.length);
      if (now === "lost") throw new Error("the facilitator didn't answer");
      return now === "settled" ? { success: true, transaction: `0x${"1".repeat(64)}`, network: BASE, payer: p.payload.authorization.from } : { success: false, errorReason: "insufficient_funds", transaction: "", network: BASE };
    },
  };
  const server = new x402ResourceServer(facilitator).register(BASE, new ExactEvmScheme());
  const rail = { describe: createRail().describe, outcome: async () => s.chain };
  const retry = createPaymentRetry({ rail, now: () => Date.now() + ahead, lookMs: 500, settleMs: 2000, log: { warn() {}, log() {} } });
  retry.attach(server);
  const app = express();
  app.use(express.json(), retry.middleware);
  const route = { accepts: [{ scheme: "exact", price: "$0.01", network: BASE, payTo: "0x6B0F4651eD42893ab58139938175E4a69f175F25" }], description: "test", mimeType: "application/json", extensions };
  app.use(paymentMiddleware({ "GET /a": route, "POST /a": route }, server));
  app.all("/a", (req, res) => { const no = onServe(); if (no) return res.status(no).json({ error: "no" }); s.served++; res.json({ answer: s.served, q: req.query.q ?? null, n: req.body?.n ?? null }); });
  const http = await new Promise((resolve) => { const h = app.listen(0, "127.0.0.1", () => resolve(h)); });
  return Object.assign(s, { base: `http://127.0.0.1:${http.address().port}`, close: () => http.close() });
}

// The page: its own clock (a wait passes at once), its storage, and a network that can lose an answer. tab: the storage of the tab.
function page(base, { lose = () => false, tab = new Map(), storage = true, answers = null, sure = null, hang = false } = {}) {
  const w = { asked: 0, waits: [], lines: [], asks: [], tab, Request, Response, AbortController, crypto, atob, btoa, location: { href: `${base}/a`, origin: base } };
  w.Date = { now: () => 1_800_000_000_000 + ahead };
  w.confirm = (text) => { w.asks.push(text); if (sure === null) assert.fail("nothing to ask the person"); return sure; };
  w.setTimeout = (f, ms) => { if (ms > 60_000) { if (hang) setImmediate(f); return 0; } w.waits.push(ms); ahead += ms; return setImmediate(f); };
  w.clearTimeout = () => {};
  const item = { getItem: (k) => tab.get(k) ?? null, setItem: (k, v) => { tab.set(k, v); }, removeItem: (k) => { tab.delete(k); } };
  Object.defineProperty(w, "sessionStorage", { get() { if (!storage) throw new Error("storage is off"); return item; } });
  const element = () => ({ style: {}, setAttribute() {}, set textContent(t) { w.lines.push(t); } });
  w.document = { createElement: element, body: { appendChild(e) { e.parentNode = this; w.shown = true; }, removeChild() { w.shown = false; } } };
  w.fetch = async (url, init) => {
    w.asked++;
    if (answers) return answers(w.asked, url, init);
    const res = await fetch(url, init);
    if (lose(w.asked)) throw new TypeError("Failed to fetch");
    return res;
  };
  payAgain(w);
  return w;
}
// What the pay button does: sign for this page, and ask again with the payment.
async function sign(url, init) {
  const challenge = JSON.parse(Buffer.from((await fetch(url, init)).headers.get("payment-required"), "base64").toString());
  return Buffer.from(JSON.stringify(await new x402Client().register(BASE, new ExactEvmClient(account)).createPaymentPayload(challenge))).toString("base64");
}
const click = async (w, url, init = {}) => w.fetch(url, { ...init, headers: { ...init.headers, "PAYMENT-SIGNATURE": await sign(url, init) } });
// Later: the person comes back after the ten minutes in which that payment could still go through.
const later = () => { ahead += 600_000; };
const different = (s) => new Set(s.sent).size;

test("pay again: a payment that settles goes once, and nothing of it stays", async () => {
  const s = await shop();
  try {
    const w = page(s.base), res = await click(w, `${s.base}/a?q=1`);
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { answer: 1, q: "1", n: null });
    assert.deepEqual([w.asked, s.sent.length, w.tab.size, w.lines.length], [1, 1, 0, 0]);
  } finally { s.close(); }
});

test("pay again: the answer that broke off after the payment settled comes back, and nothing is paid twice", async () => {
  const s = await shop();
  try {
    const w = page(s.base, { lose: (n) => n === 1 }), res = await click(w, `${s.base}/a`);
    assert.equal(res.status, 200);
    assert.equal((await res.json()).answer, 1);
    assert.deepEqual([w.asked, s.sent.length, s.served, w.tab.size, w.shown], [2, 1, 1, 0, false]);
    assert.match(w.lines[0], /Please don't pay again/);
  } finally { s.close(); }
});

test("pay again: nobody knows how it ended: the same payment again, until the chain shows that it landed", async () => {
  const s = await shop({ says: () => "lost" });
  try {
    const w = page(s.base), wait = w.setTimeout;
    w.setTimeout = (f, ms) => { if (w.waits.length === 2) s.chain = { state: "landed", tx: `0x${"2".repeat(64)}` }; return wait(f, ms); };
    const res = await click(w, `${s.base}/a`);
    assert.equal(res.status, 200);
    assert.equal((await res.json()).answer, 1);
    assert.equal(different(s), 1);
    assert.equal(w.tab.size, 0);
  } finally { s.close(); }
});

test("pay again: still unknown after three minutes: the next click, also after a reload, first looks at the payment already sent", async () => {
  const s = await shop({ says: () => "lost" });
  try {
    const w = page(s.base);
    await assert.rejects(click(w, `${s.base}/a`), /still not known whether your payment went through/);
    assert.ok(w.waits.reduce((a, b) => a + b, 0) <= 180_000 && w.waits.every((ms) => ms >= 2000 && ms <= 30_000), String(w.waits));
    assert.equal(w.tab.size, 1);
    assert.equal(w.shown, false);
    s.chain = { state: "landed", tx: `0x${"2".repeat(64)}` };
    const again = page(s.base, { tab: w.tab }), res = await click(again, `${s.base}/a`);
    assert.equal(res.status, 200);
    assert.equal((await res.json()).answer, 1);
    assert.equal(different(s), 1, "the payment signed at the second click was never sent");
    assert.equal(again.tab.size, 0);
  } finally { s.close(); }
});

test("pay again: the payment already sent did not go through: then the new one goes, and not on any other refusal", async () => {
  const s = await shop();
  try {
    const down = async () => { throw new TypeError("Failed to fetch"); };
    for (const [status, headers, sends] of [[402, {}, true], [404, { "x-payment-retention": "id=0" }, false], [503, { "x-payment-retention": "id=0" }, false]]) {
      const w = page(s.base, { answers: down });
      await assert.rejects(click(w, `${s.base}/a`), /still not known/);
      const kept = JSON.parse([...w.tab.values()][0]).payment, asked = [];
      const again = page(s.base, { tab: w.tab, answers: async (n, url, init) => { asked.push(init.headers["PAYMENT-SIGNATURE"]); return n === 1 ? new Response("{}", { status, headers }) : fetch(url, init); } });
      const res = await click(again, `${s.base}/a`);
      assert.equal(res.status, sends ? 200 : status);
      assert.equal(asked[0], kept, "the earlier one goes first");
      assert.equal(asked.length, sends ? 2 : 1);
      assert.equal(again.tab.size, sends ? 0 : 1, "kept while its end isn't known");
    }
  } finally { s.close(); }
});

test("pay again: the chain shows that the payment already sent never landed: the new one is charged, once", async () => {
  const s = await shop({ says: (n) => (n === 1 ? "lost" : "settled") });
  try {
    const w = page(s.base);
    await assert.rejects(click(w, `${s.base}/a`), /still not known/);
    s.chain = { state: "never" };
    const res = await click(page(s.base, { tab: w.tab }), `${s.base}/a`);
    assert.equal(res.status, 200);
    assert.ok(different(s) <= 2 && w.tab.size === 0);
  } finally { s.close(); }
});

test("pay again: an answer that breaks off halfway is no answer: it is fetched again, and paid once", async () => {
  const s = await shop();
  try {
    const cut = () => new Response(new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode('{"ans')); c.error(new TypeError("network error")); } }), { status: 200 });
    const w = page(s.base, { answers: async (n, url, init) => { const res = await fetch(url, init); await res.arrayBuffer(); return n === 1 ? cut() : fetch(url, init); } });
    assert.equal((await (await click(w, `${s.base}/a`)).json()).answer, 1);
    assert.deepEqual([s.sent.length, w.tab.size], [1, 0]);
  } finally { s.close(); }
});

test("pay again: an answer that never comes is stopped after a while and asked again", async () => {
  const s = await shop();
  try {
    const w = page(s.base, { hang: true, answers: (n, url, init) => (n === 1 ? new Promise((_, no) => init.signal.addEventListener("abort", () => no(new Error("aborted")))) : new Response("{}")) });
    assert.equal((await click(w, `${s.base}/a`)).status, 200);
    assert.equal(w.asked, 2);
  } finally { s.close(); }
});

test("pay again: a chain nobody here can read (Solana): the person is told to look, and a new payment only goes on their word", async () => {
  const s = await shop({ says: () => "lost", chain: { state: "unknown" } });
  try {
    const w = page(s.base);
    await assert.rejects(click(w, `${s.base}/a`), /known|went through/);
    const [first] = s.sent;
    assert.equal(w.tab.size, 1);
    // Too soon: that payment can still go through.
    await assert.rejects(click(w, `${s.base}/a`), /known|went through/);
    assert.equal(w.asks.length, 0);
    later();
    const no = page(s.base, { tab: w.tab, sure: false });
    await assert.rejects(click(no, `${s.base}/a`), /^Error: The new payment was not sent\./);
    assert.match(no.asks[0], /Look in your wallet before you go on/);
    assert.equal(no.tab.size, 1);
    assert.deepEqual([...new Set(s.sent)], [first], "still only the first");
    const yes = page(s.base, { tab: w.tab, sure: true, answers: async (n, url, init) => (n === 1 ? new Response(JSON.stringify({ error: "Not known.", code: "payment_unknown" }), { status: 409 }) : new Response("{}")) });
    assert.equal((await click(yes, `${s.base}/a`)).status, 200);
    assert.deepEqual([yes.asked, yes.asks.length, yes.tab.size], [2, 1, 0]);
  } finally { s.close(); }
});

test("pay again: another question is another purchase; the network a page pays on is not", async () => {
  const s = await shop();
  try {
    const answers = async () => { throw new TypeError("Failed to fetch"); };
    const w = page(s.base, { answers });
    await assert.rejects(click(w, `${s.base}/a?q=1&pay=base`), /still not known/);
    const next = page(s.base, { tab: w.tab });
    assert.equal((await (await click(next, `${s.base}/a?q=2`)).json()).q, "2");
    assert.equal(w.tab.size, 1, "the first purchase is still open");
    const kept = JSON.parse([...w.tab.values()][0]).url;
    const seen = [], same = page(s.base, { tab: w.tab, answers: async (n, url) => { seen.push(url); return new Response("{}", { status: 200 }); } });
    await click(same, `${s.base}/a?q=1`);
    assert.deepEqual(seen, [kept]);
  } finally { s.close(); }
});

test("pay again: a POST goes again with its body and headers, and another body is another purchase", async () => {
  const s = await shop();
  try {
    const post = (n) => ({ method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ n }) });
    const w = page(s.base, { lose: (n) => n === 1 }), res = await click(w, `${s.base}/a`, post(1));
    assert.equal((await res.json()).n, 1);
    assert.equal((await (await click(w, `${s.base}/a`, post(2))).json()).n, 2);
    assert.equal(s.sent.length, 2);
    const down = page(s.base, { answers: async () => { throw new TypeError("Failed to fetch"); } });
    await assert.rejects(click(down, `${s.base}/a`, post(3)), /still not known/);
    const next = page(s.base, { tab: down.tab });
    assert.equal((await (await click(next, `${s.base}/a`, post(4))).json()).n, 4);
    assert.equal((await (await click(next, `${s.base}/a`)).json()).n, null);
    assert.equal(next.tab.size, 1, "the lost one is still kept, under its own body");
  } finally { s.close(); }
});

test("pay again: a refusal is the end of it: 402 goes to the page, and a payment that was used is said in words", async () => {
  const s = await shop({ says: () => "refused" });
  try {
    const w = page(s.base), res = await click(w, `${s.base}/a`);
    assert.equal(res.status, 402);
    assert.deepEqual([w.asked, w.tab.size], [1, 0]);
    const used = page(s.base, { answers: async () => new Response(JSON.stringify({ error: "This payment was already used." }), { status: 409 }) });
    await assert.rejects(click(used, `${s.base}/a`), /^Error: This payment was already used\.$/);
    assert.deepEqual([used.asked, used.tab.size], [1, 1]);
    const next = page(s.base, { tab: used.tab, sure: false, answers: async () => new Response(JSON.stringify({ error: "This payment was already used." }), { status: 409 }) });
    await assert.rejects(click(next, `${s.base}/a`), /new payment was not sent/);
    assert.deepEqual([next.asked, next.asks.length], [1, 1], "the next click asks before it pays again");
  } finally { s.close(); }
});

test("pay again: what stands in front of the service says nothing about the payment; the service's own no does", async () => {
  const s = await shop({ onServe: () => 502 });
  try {
    for (const status of [429, 403, 404, 500, 503]) {
      const w = page(s.base, { answers: async (n) => { if (n === 1) throw new TypeError("Failed to fetch"); return new Response("{}", { status: n === 2 ? status : 200 }); } });
      assert.equal((await click(w, `${s.base}/a`)).status, 200, String(status));
      assert.equal(w.asked, 3);
    }
    for (const [status, asked] of [[500, 1], [429, 1], [502, 2]]) { // before any doubt: only a gateway's words leave it open
      const w = page(s.base, { answers: async (n) => new Response("{}", { status: n === 1 ? status : 200 }) });
      assert.equal((await click(w, `${s.base}/a`)).status, asked === 1 ? status : 200);
      assert.deepEqual([w.asked, w.tab.size], [asked, 0]);
    }
    const w = page(s.base), res = await click(w, `${s.base}/a`);
    assert.equal(res.status, 502, "the service failed and charged nothing: the page shows that at once");
    assert.deepEqual([w.asked, w.lines.length, w.tab.size, s.sent.length], [1, 0, 0, 0]);
  } finally { s.close(); }
});

test("pay again: two clicks at once are one purchase, and both get its answer", async () => {
  const s = await shop();
  try {
    const w = page(s.base), [a, b] = await Promise.all([sign(`${s.base}/a`), sign(`${s.base}/a`)]);
    const both = await Promise.all([a, b].map((h) => w.fetch(`${s.base}/a`, { headers: { "PAYMENT-SIGNATURE": h } }).then((r) => r.json())));
    assert.deepEqual(both.map((x) => x.answer), [1, 1]);
    assert.equal(s.sent.length, 1);
    assert.equal((await (await click(w, `${s.base}/a`)).json()).answer, 2, "after it, a click buys again");
  } finally { s.close(); }
});

test("pay again: the payment is written down before it is sent, and a wait is never shorter than 2 or longer than 30 seconds", async () => {
  const s = await shop();
  try {
    const w = page(s.base, { answers: async (n) => { assert.equal(w.tab.size, 1); return n < 4 ? new Response("{}", { status: 409, headers: { "retry-after": ["0.1", "9999", "soon"][n - 1] } }) : new Response("{}"); } });
    await click(w, `${s.base}/a`);
    assert.deepEqual(w.waits, [2000, 30_000, 10_000]);
  } finally { s.close(); }
});

test("pay again: a payment to another site is left alone, and an id the page chose itself stays", async () => {
  const s = await shop();
  try {
    const header = await sign(`${s.base}/a`), seen = [];
    const w = page("https://elsewhere.example", { answers: async (n, url, init) => { seen.push(init.headers["PAYMENT-SIGNATURE"]); return new Response("{}", { status: 502 }); } });
    assert.equal((await w.fetch(`${s.base}/a`, { headers: { "PAYMENT-SIGNATURE": header } })).status, 502);
    assert.deepEqual([w.asked, w.tab.size, seen], [1, 0, [header]]);
    const payment = JSON.parse(Buffer.from(header, "base64")), id = "pay_chosen_by_the_page_1";
    payment.extensions["payment-identifier"].info.id = id;
    const own = Buffer.from(JSON.stringify(payment)).toString("base64");
    const here = page(s.base, { answers: async (n, url, init) => { seen.push(init.headers["PAYMENT-SIGNATURE"]); return new Response("{}"); } });
    await here.fetch(`${s.base}/a`, { headers: { "PAYMENT-SIGNATURE": own } });
    assert.equal(seen[1], own);
  } finally { s.close(); }
});

test("pay again: a payment nobody spoke of stays kept, whatever else is said of the request", async () => {
  const s = await shop();
  try {
    const lost = () => { throw new TypeError("Failed to fetch"); }, own = { "x-payment-retention": "id=0" };
    const w = page(s.base, { answers: async (n) => (n === 1 ? lost() : new Response("{}", { status: 404, headers: own })) });
    assert.equal((await click(w, `${s.base}/a`)).status, 404);
    assert.equal(w.tab.size, 1);
    // The next click: a gateway's 404 says nothing about the earlier one, so it is asked again before a new one goes.
    const kept = JSON.parse([...w.tab.values()][0]).payment, asked = [];
    const next = page(s.base, { tab: w.tab, answers: async (n, url, init) => { asked.push(init.headers["PAYMENT-SIGNATURE"]); return new Response('{"answer":1}', { status: n === 1 ? 404 : 200 }); } });
    assert.equal((await click(next, `${s.base}/a`)).status, 200);
    assert.deepEqual(asked, [kept, kept]);
  } finally { s.close(); }
});

test("pay again: nobody knows and asking won't help: no new payment, and no question either, while the first can still go through", async () => {
  const s = await shop();
  try {
    const unknown = async () => new Response(JSON.stringify({ error: "Not known.", code: "payment_unknown" }), { status: 409 });
    const w = page(s.base, { answers: unknown });
    await assert.rejects(click(w, `${s.base}/a`), /^Error: Not known\. Press the pay button again in ten minutes/);
    await assert.rejects(click(w, `${s.base}/a`), /^Error: Not known\. Press the pay button again in ten minutes/);
    assert.deepEqual([w.asked, w.asks.length, w.tab.size], [2, 0, 1]);
  } finally { s.close(); }
});

test("pay again: still being paid is a wait, also when a relay in between dropped Retry-After; and the answer keeps its headers", async () => {
  const s = await shop();
  try {
    for (const code of ["payment_in_use", "payment_id_in_use", "payment_open"]) {
      const w = page(s.base, { answers: async (n) => (n === 1 ? new Response(JSON.stringify({ error: "Busy.", code }), { status: 409 }) : new Response("ok", { status: 200, headers: { "content-type": "text/plain", "payment-response": "abc" } })) });
      const res = await click(w, `${s.base}/a`);
      assert.deepEqual([res.status, res.headers.get("content-type"), res.headers.get("payment-response"), await res.text()], [200, "text/plain", "abc", "ok"]);
      assert.deepEqual([w.asked, w.tab.size, w.asks.length], [2, 0, 0], code);
    }
  } finally { s.close(); }
});

test("pay again: two clicks at once while an earlier payment is open: one new payment", async () => {
  const s = await shop();
  try {
    const w = page(s.base, { answers: async () => { throw new TypeError("Failed to fetch"); } });
    await assert.rejects(click(w, `${s.base}/a`), /still not known/);
    const old = JSON.parse([...w.tab.values()][0]).payment, gone = new Set();
    const next = page(s.base, { tab: w.tab, answers: async (n, url, init) => { const p = init.headers["PAYMENT-SIGNATURE"]; if (p === old) return new Response("{}", { status: 402 }); gone.add(p); return new Response("{}"); } });
    const two = [await sign(`${s.base}/a`), await sign(`${s.base}/a`)];
    await Promise.all(two.map((h) => next.fetch(`${s.base}/a`, { headers: { "PAYMENT-SIGNATURE": h } })));
    assert.equal(gone.size, 1);
  } finally { s.close(); }
});

test("pay again: storage that is off doesn't stop it: the payment is kept while the page is open", async () => {
  const s = await shop();
  try {
    let down = true;
    const seen = [], w = page(s.base, { storage: false, answers: async (n, url, init) => { seen.push(init.headers["PAYMENT-SIGNATURE"]); if (down) throw new TypeError("Failed to fetch"); return new Response("{}", { status: 200 }); } });
    await assert.rejects(click(w, `${s.base}/a`), /still not known/);
    down = false;
    assert.equal((await click(w, `${s.base}/a`)).status, 200);
    assert.equal(new Set(seen).size, 1);
  } finally { s.close(); }
});

test("pay again: the id is added only where the service takes one, and what the wallet signed stays as it was", async () => {
  for (const extensions of [paymentIdentifierExtension, {}]) {
    const s = await shop({ extensions });
    try {
      const seen = [], w = page(s.base, { answers: async (n, url, init) => { seen.push(init.headers["PAYMENT-SIGNATURE"]); return new Response("{}", { status: 200 }); } });
      const signed = JSON.parse(Buffer.from(await sign(`${s.base}/a`), "base64"));
      const header = Buffer.from(JSON.stringify({ ...signed, resource: { ...signed.resource, description: "Prijs: €1 · ₮0" } })).toString("base64");
      await w.fetch(`${s.base}/a`, { headers: { "PAYMENT-SIGNATURE": header } });
      const [before, after] = [header, seen[0]].map((h) => JSON.parse(Buffer.from(h, "base64")));
      const id = after.extensions?.["payment-identifier"]?.info.id;
      if (extensions === paymentIdentifierExtension) { assert.match(id, /^pay_[0-9a-f]{32}$/); delete after.extensions["payment-identifier"].info.id; } else assert.equal(header, seen[0]);
      assert.deepEqual(after, before);
    } finally { s.close(); }
  }
});

test("pay again: every other request of the page passes untouched", async () => {
  const seen = [], w = page("http://127.0.0.1:1", { answers: async (n, input, init) => { seen.push([input, init]); return new Response("ok"); } });
  const init = { method: "POST", body: "{}" };
  await w.fetch("https://node.test/", init);
  await w.fetch("https://other.test/", { headers: { "PAYMENT-SIGNATURE": "x" } });
  await w.fetch("http://127.0.0.1:1/free");
  await w.fetch(new Request("http://127.0.0.1:1/paid", { method: "POST", body: "{\"a\":1}" }));
  assert.equal(await seen.pop()[0].text(), "{\"a\":1}", "the body is still there to send");
  assert.equal(seen[0][1], init);
  assert.deepEqual(seen.map(([url]) => url), ["https://node.test/", "https://other.test/", "http://127.0.0.1:1/free"]);
  assert.equal(w.tab.size, 0);
});

test("pay again: the script stands on its own in a page, and nothing in it can end the script", () => {
  const inside = PAY_AGAIN_SCRIPT.slice("<script>".length, -"</script>".length);
  assert.doesNotMatch(inside, /<\/?script|<!--/i);
  const window = { fetch() {} }, plain = window.fetch;
  vm.runInNewContext(inside, { window });
  assert.notEqual(window.fetch, plain);
  const sent = {}, res = { set: (name, value) => { sent[name] = value; return res; }, type: (t) => { sent.type = t; return res; }, send: (body) => { sent.body = body; } };
  servePayAgain({}, res);
  assert.equal(sent.body, inside, "the file says the same");
  assert.match(sent.type, /^text\/javascript/);
});

test("pay again: over @x402/fetch, which hands on a Request: a POST that lost its answer is paid once", async () => {
  const s = await shop();
  try {
    let lost = false;
    const w = page(s.base, { lose: () => lost && !(lost = false) }), plain = w.fetch;
    const counted = async (input, init) => { if (new Request(input.clone(), init).headers.get("payment-signature")) lost = true; return plain(input, init); };
    const res = await wrapFetchWithPayment(counted, new x402Client().register(BASE, new ExactEvmClient(account)))(`${s.base}/a`, { method: "POST", headers: { "content-type": "application/json" }, body: "{\"n\":7}" });
    assert.deepEqual(await res.json(), { answer: 1, q: null, n: 7 });
    assert.deepEqual([s.sent.length, s.served], [1, 1]);
  } finally { s.close(); }
});
