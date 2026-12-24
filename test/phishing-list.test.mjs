import { test, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { loadPhishingList, resetPhishingList, hostnameReputation, phishingListStatus, STALE_MS, startPhishingListSync } from "../src/phishing-list.js";
import { originHost } from "../src/pg1.js";
import { siteOf } from "../src/message.js";
import { siteLookalike } from "../src/lookalike.js";

const CONFIG = { whitelist: ["opensea.io", "openseas.gr"], blacklist: ["drainer.xyz", "Bad.vercel.app", "uniswap-claim.io", "sites.google.com/view/fake-wallet", "evil.opensea.io", 7] };
const realFetch = globalThis.fetch, realWarn = console.warn, realLog = console.log;
let warnings;
beforeEach(() => { resetPhishingList(); warnings = []; console.warn = (...a) => warnings.push(a.join(" ")); console.log = () => {}; });
afterEach(() => { globalThis.fetch = realFetch; console.warn = realWarn; console.log = realLog; delete process.env.PHISHING_LIST; });
const load = (config = CONFIG, opts = {}) => loadPhishingList({ fetchImpl: async () => Response.json(config, { headers: { etag: '"v1"' } }), minHosts: 1, ...opts });
const rep = async (host) => { const r = await hostnameReputation(host); return [r.verdict, r.matchType]; };

test("a listed host and everything below it is listed; its neighbours and parents are not", async () => {
  await load();
  assert.deepEqual(await rep("drainer.xyz"), ["listed", "exact"]);
  assert.deepEqual(await rep("app.claim.drainer.xyz"), ["listed", "subdomain"]);
  assert.deepEqual(await rep("bad.vercel.app"), ["listed", "exact"]);
  for (const h of ["vercel.app", "good.vercel.app", "notdrainer.xyz", "xyz.drainer.com"]) assert.deepEqual(await rep(h), ["not_listed", null], h);
});

test("a dot after the name changes nothing", async () => {
  await load();
  assert.deepEqual(await rep("app.drainer.xyz."), ["listed", "subdomain"]);
  assert.equal(originHost("https://drainer.xyz./claim"), "drainer.xyz");
  assert.equal(originHost("drainer.xyz."), "drainer.xyz");
  assert.equal(siteOf("https://opensea.io./login"), siteOf("opensea.io"), "the sign-in domain is compared the same way");
});

test("an entry for one page doesn't list the whole site", async () => {
  await load();
  assert.deepEqual(await rep("sites.google.com"), ["not_listed", null]);
});

test("the allowlist goes first: no look-alike, no listing", async () => {
  await load();
  for (const h of ["opensea.io", "evil.opensea.io", "openseas.gr"]) assert.equal((await rep(h))[0], "allowlisted", h);
});

test("a listed look-alike is listed, and names the real site", async () => {
  await load();
  const r = await hostnameReputation("uniswap-claim.io");
  assert.deepEqual([r.verdict, r.lookalikeOf], ["listed", "uniswap.org"]);
});

test("an unchanged list costs a 304; a broken or short file never replaces the last good one", async () => {
  await load();
  let sent;
  await loadPhishingList({ fetchImpl: async (_u, o) => { sent = o.headers; return new Response(null, { status: 304 }); }, minHosts: 1 });
  assert.equal(sent["if-none-match"], '"v1"');
  for (const fetchImpl of [async () => new Response("x", { status: 500 }), async () => new Response("<html>"), async () => Response.json({ blacklist: ["a.com"] }), async () => Response.json(null), async () => { throw new TypeError("fetch failed"); }]) {
    await loadPhishingList({ fetchImpl, minHosts: 3 });
    assert.equal((await rep("drainer.xyz"))[0], "listed");
    assert.ok(phishingListStatus().lastError);
  }
  assert.equal(warnings.length, 5);
});

test("a much shorter list doesn't replace the one we have, until it has been that short for a day", async () => {
  const hosts = (n) => async () => Response.json({ blacklist: Array.from({ length: n }, (_, i) => `drainer${i}.xyz`) }, { headers: { etag: '"v1"' } });
  let t = 1_000_000_000;
  const read = (n) => loadPhishingList({ fetchImpl: hosts(n), minHosts: 3, now: () => t });
  await read(10);
  await read(8);
  assert.equal(phishingListStatus().hosts, 8);
  await read(10);
  await read(7);
  assert.deepEqual([phishingListStatus().hosts, phishingListStatus().lastError], [10, "only 7 hosts in the file, 10 in our list"]);
  t += 23 * 3600_000;
  await read(10); // whole again: counting starts over
  t += 2 * 3600_000;
  await read(7);
  t += 23 * 3600_000;
  await loadPhishingList({ fetchImpl: async () => new Response(null, { status: 304 }), now: () => t }); // and so it does when nothing changed
  t += 2 * 3600_000;
  await read(7);
  t += 23 * 3600_000;
  await read(7);
  assert.equal(phishingListStatus().hosts, 10);
  t += 3600_000;
  await read(7);
  assert.deepEqual([phishingListStatus().hosts, phishingListStatus().lastError], [7, undefined]);
});

test("the list is asked for again every hour", async (c) => {
  c.mock.timers.enable({ apis: ["setInterval"] });
  let asked = 0;
  startPhishingListSync({ minHosts: 1, fetchImpl: async () => { asked++; return Response.json(CONFIG); } });
  await loadPhishingList();
  c.mock.timers.tick(3599_999);
  assert.equal(asked, 1);
  c.mock.timers.tick(1);
  assert.equal(asked, 2);
  await loadPhishingList();
});

test("no list: says so, still judges the name, and asks again at most once a minute", async () => {
  let calls = 0;
  globalThis.fetch = async () => { calls++; return new Response("down", { status: 503 }); };
  const r = await hostnameReputation("drainer.xyz");
  assert.deepEqual([r.list, r.verdict], [false, "not_listed"]);
  assert.equal((await hostnameReputation("metamask-login.com")).verdict, "lookalike");
  assert.equal(calls, 1);
  resetPhishingList();
  process.env.PHISHING_LIST = "off";
  assert.equal((await hostnameReputation("drainer.xyz")).list, false);
  assert.equal(calls, 1);
});

test("a first list that hangs holds a check for 3 seconds at most", async () => {
  globalThis.fetch = () => new Promise(() => {});
  const t0 = Date.now();
  const all = await Promise.all(Array.from({ length: 20 }, () => hostnameReputation("drainer.xyz")));
  assert.ok(all.every((r) => r.list === false));
  assert.ok(Date.now() - t0 < 4000);
});

test("a list not read for days still flags, but no longer counts as checked", async () => {
  await load(CONFIG, { now: () => Date.now() - STALE_MS - 1000 });
  const r = await hostnameReputation("drainer.xyz");
  assert.deepEqual([r.verdict, r.list], ["listed", false]);
  assert.equal(phishingListStatus().stale, true, "/health says it too");
  await load(CONFIG, { now: () => Date.now() + STALE_MS + 60_000 }); // our clock ran ahead
  assert.equal((await hostnameReputation("drainer.xyz")).list, false);
  await load();
  assert.equal(phishingListStatus().stale, undefined);
});

test("only an answer to 'changed since?' can say that nothing changed", async () => {
  const t = Date.now() - 3600_000;
  await loadPhishingList({ fetchImpl: async () => Response.json(CONFIG), minHosts: 1, now: () => t }); // no etag with it, so the next request can't ask
  await loadPhishingList({ fetchImpl: async () => new Response(null, { status: 304 }), minHosts: 1 });
  assert.deepEqual([phishingListStatus().checkedAt, phishingListStatus().lastError], [new Date(t).toISOString(), "HTTP 304"]);
});

test("names that copy a known crypto site", () => {
  const copies = {
    "metamask-login.com": "metamask.io", "app.uniswap-claim.co.uk": "uniswap.org", "uniswap.vercel.app": "uniswap.org", "uniswap.xyz": "uniswap.org", "open-sea.space": "opensea.io",
    "0pensea.so": "opensea.io", "xn--hyperlquid-p8a.xyz": "hyperliquid.xyz", "trustwailet.xyz": "trustwallet.com", "uniswapairdrop.net": "uniswap.org",
    "opnsea.top": "opensea.io", "unisawp.org": "uniswap.org", "bybit-aws.com": "bybit.com", "my-trezor-suite.app": "trezor.io", "trezor-login.com": "trezor.io", "trezorsuite.net": "trezor.io", "kraken.com.login-app.com": "kraken.com", "app.pump.fun.claim-rewards.com": "pump.fun", "safe.global-login.com": "safe.global", "ether.fi-rewards.xyz": "ether.fi", "metamask-login.eth.limo": "metamask.io", "app.uniswap.eth.link": "uniswap.org",
    "metamask.login-app.com": "metamask.io", "www.coinbase.claim-rewards.com": "coinbase.com", "app.0pensea.claim.xyz": "opensea.io", "metamask-login.com.": "metamask.io", "coinbase.com.paypol.live": "coinbase.com", "metamask.io-login.app": "metamask.io", "pump-fun.io": "pump.fun", "revoke-cash.app": "revoke.cash",
  };
  for (const [host, site] of Object.entries(copies)) assert.equal(siteLookalike(host)?.lookalikeOf, site, host);
});

test("real sites are no look-alikes", () => {
  for (const h of ["app.uniswap.org", "metamask.io", "portfolio.metamask.io", "opensea.pro", "app.hyperliquid-testnet.xyz", "binance.us", "data.binance.vision", "bybit.eu", "polymarketexchange.com",
    "finance.ua", "builtbybit.com", "opensea.io.", "app.uniswap.org.", "api.bybit.ae", "www.kucoin.th", "pancakeswap.info", "metamask.github.io", "hyperliquid.gitbook.io", "www.trezor.gov.rs", "trezorstavby.cz",
    "radium.com", "www.uniswapfoundation.org", "bybit-exchange.github.io", "metamask.app.link", "app.safe.global", "stake.lido.fi", "sushi.com.au", "debanking.org", "vitalik.eth.limo", "eth.limo", "bitbybit.studio", "yahoo.finance", "opensearch.org", "openseamap.org", "btcscan.org", "coinmarketcal.com", "phantom.com", "curve.com", "kraken.nl", "jupiter.org", "compound.nl", "fizzl.eu", "presign-guard.fizzl.eu",
    "vercel.app", "github.io", "example.com", "xn--caf-dma.fr", "a.constructor"]) assert.equal(siteLookalike(h), null, h);
});
