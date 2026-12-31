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
function page(base, { lose = () => false, tab = new Map(), storage = true, answers = null } = {}) {
  const w = { asked: 0, waits: [], lines: [], tab, clock: 1_800_000_000_000, Request, AbortController, crypto, atob, btoa, location: { href: `${base}/a`, origin: base } };
  w.Date = { now: () => w.clock };
  w.setTimeout = (f, ms) => { if (ms > 60_000) return 0; w.waits.push(ms); w.clock += ms; ahead += ms; return setImmediate(f); };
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
    await assert.rejects(click(w, `${s.base}/a`), /still not known whether it went through/);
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

test("pay again: the payment already sent did not go through: then the new one goes", async () => {
  const s = await shop({ says: (n) => (n === 1 ? "lost" : "settled") });
  try {
    const w = page(s.base);
    await assert.rejects(click(w, `${s.base}/a`), /still not known/);
    const [first] = s.sent;
    // It ran out unused: the service frees the id, and the facilitator refuses that payment.
    s.chain = { state: "never" };
    const kept = JSON.parse([...w.tab.values()][0]);
    const asked = [], again = page(s.base, { tab: w.tab, answers: async (n, url, init) => { asked.push(init.headers["PAYMENT-SIGNATURE"]); return n === 1 ? new Response("{}", { status: 402 }) : fetch(url, init); } });
    const res = await click(again, `${s.base}/a`);
    assert.equal(res.status, 200);
    assert.equal(asked[0], kept.payment, "the earlier one goes first");
    assert.notEqual(s.sent.at(-1), first);
    assert.equal(again.tab.size, 0);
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
    assert.deepEqual([used.asked, used.tab.size], [1, 0]);
  } finally { s.close(); }
});

test("pay again: an answer that says nothing about the payment is no end once there is doubt", async () => {
  const s = await shop();
  try {
    for (const status of [429, 403, 500, 503]) {
      const w = page(s.base, { answers: async (n) => { if (n === 1) throw new TypeError("Failed to fetch"); return new Response("{}", { status: n === 2 ? status : 200 }); } });
      assert.equal((await click(w, `${s.base}/a`)).status, 200, String(status));
      assert.equal(w.asked, 3);
    }
    const plain = page(s.base, { answers: async () => new Response("{}", { status: 500 }) });
    assert.equal((await click(plain, `${s.base}/a`)).status, 500, "without doubt the page shows it");
    assert.equal(plain.asked, 1);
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
      const header = await sign(`${s.base}/a`);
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
