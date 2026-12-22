import { test, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { domainAge, resetDomainAge } from "../src/domain-age.js";

const realFetch = globalThis.fetch;
const realWarn = console.warn;
const daysAgo = (n) => new Date(Date.now() - n * 86400e3).toISOString();
let answers, asked, iana, warnings;
beforeEach(() => {
  resetDomainAge();
  asked = [];
  answers = {};
  warnings = [];
  iana = () => Response.json({ services: [
    [["com", "app"], ["https://rdap.gtld.test/v1/"]], [["uk"], ["http://plain.test/", "https://rdap.uk.test"]], [["br"], ["https://rdap.br.test/"]],
    [["de"], ["https://rdap.de.test/"]], [["ai"], ["https://rdap.ai.test/"]], [["old"], ["http://only-http.test/"]],
  ] });
  console.warn = (...a) => warnings.push(a.join(" "));
  globalThis.fetch = async (url) => {
    const u = String(url);
    if (u === "https://data.iana.org/rdap/dns.json") { asked.push("iana"); return iana(); }
    asked.push(u);
    const domain = u.split("/domain/")[1];
    const a = answers[domain];
    if (a === undefined) return new Response("{}", { status: 404 });
    if (typeof a === "number") return new Response("no", { status: a });
    if (a instanceof Error) throw a;
    return Response.json({ ldhName: domain, events: [], ...a });
  };
});
afterEach(() => { globalThis.fetch = realFetch; console.warn = realWarn; });
const reg = (date, more = []) => ({ events: [{ eventAction: "expiration", eventDate: "2030-01-01T00:00:00Z" }, { eventAction: "registration", eventDate: date }, ...more] });

test("a subdomain gets the age of its registered domain; asked once, then cached", async () => {
  answers["example.com"] = reg(daysAgo(5.2));
  const a = await domainAge("Claim.App.example.com.");
  assert.deepEqual([a.domain, a.found, a.ageDays], ["example.com", true, 5]);
  assert.deepEqual(asked, ["iana", "https://rdap.gtld.test/v1/domain/example.com"]);
  await domainAge("claim.app.example.com");
  assert.equal(asked.length, 2);
});

test("a domain registered again after it was dropped is as old as the last registration", async () => {
  answers["example.com"] = reg("2009-01-01T00:00:00Z", [{ eventAction: "reregistration", eventDate: daysAgo(2.1) }]);
  assert.equal((await domainAge("example.com")).ageDays, 2);
});

test("a registry 404 is not registered; a 400, 403, 5xx or network error never is", async () => {
  assert.deepEqual(await domainAge("gone.com"), { domain: "gone.com", found: false, unregistered: true, reason: "HTTP 404" });
  for (const bad of [403, 500, 503, new Error("reset")]) {
    answers["x.com"] = bad;
    assert.equal(await domainAge("x.com"), null);
  }
  answers["y.com"] = 400;
  assert.equal((await domainAge("y.com")).unregistered, false);
  answers["x.com"] = reg(daysAgo(100));
  assert.equal((await domainAge("x.com")).ageDays, 100, "a failed lookup is not cached");
});

test("country registries: example.co.uk is judged by its own date, never by its suffix", async () => {
  answers["co.uk"] = {};
  answers["fresh.co.uk"] = reg(daysAgo(1.5));
  assert.deepEqual([(await domainAge("www.fresh.co.uk")).domain, (await domainAge("www.fresh.co.uk")).ageDays], ["fresh.co.uk", 1]);
  const gone = await domainAge("gone.co.uk");
  assert.deepEqual([gone.domain, gone.unregistered], ["gone.co.uk", true]);
  // A suffix with a date of its own must not make a new site look old.
  answers["com.ai"] = reg("1995-02-16T00:00:00Z");
  answers["fresh.com.ai"] = reg(daysAgo(3.5));
  assert.equal((await domainAge("fresh.com.ai")).ageDays, 3);
  const unsure = await domainAge("other.com.ai");
  assert.deepEqual([unsure.found, unsure.unregistered], [false, false]);
});

test("a suffix the list doesn't have still leads to the site's own date", async () => {
  answers["art.br"] = {};
  answers["loja.art.br"] = reg(daysAgo(9.5));
  assert.deepEqual([(await domainAge("loja.art.br")).domain, (await domainAge("loja.art.br")).ageDays], ["loja.art.br", 9]);
});

test("a registry without dates (.de) is unknown, also for a subdomain it answers 404 for", async () => {
  answers["heise.de"] = {};
  for (const host of ["heise.de", "www.heise.de"]) {
    const a = await domainAge(host);
    assert.deepEqual([a.domain, a.found, a.unregistered], ["heise.de", false, false], host);
  }
});

test("an answer about another name is no answer about this one", async () => {
  answers["sub.com"] = { ...reg("2001-01-01T00:00:00Z"), ldhName: "parent.com" };
  assert.equal((await domainAge("sub.com")).found, false);
});

test("a TLD without an RDAP server, or only over http, is unknown and nobody is asked", async () => {
  assert.match((await domainAge("fizzl.eu")).reason, /no RDAP server for \.eu/);
  assert.match((await domainAge("a.old")).reason, /no RDAP server/);
  assert.deepEqual(asked, ["iana"]);
});

test("registries IANA doesn't list are asked, also while IANA is down; the rest is no answer then", async () => {
  iana = () => new Response("down", { status: 503 });
  answers["pump.io"] = reg(daysAgo(50));
  assert.equal((await domainAge("pump.io")).ageDays, 50);
  assert.equal(await domainAge("example.com"), null);
  assert.ok(asked.includes("https://rdap.identitydigital.services/rdap/domain/pump.io"));
});

test("a rate-limited registry is left alone for a while", async () => {
  answers["a.com"] = 429;
  assert.equal(await domainAge("a.com"), null);
  const n = asked.length;
  assert.equal(await domainAge("b.com"), null);
  assert.equal(asked.length, n);
  assert.ok(warnings.every((w) => !/a\.com|b\.com/.test(w)), "the log names the TLD, not the site");
});

test("odd hosts never reach a registry's address", async () => {
  for (const h of ["a..com", "x/../y.com", "a b.com", "com"]) assert.equal((await domainAge(h)).found, false);
  assert.deepEqual(asked, []);
});
