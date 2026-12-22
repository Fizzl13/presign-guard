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
    [["com", "app"], ["https://rdap.gtld.test/v1/"]], [["uk"], ["http://plain.test/", "https://rdap.uk.test"]], [["br", "id", "in", "fr", "ua", "name"], ["https://rdap.cc.test/"]],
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

test("country suffixes: a new site is judged by its own date, never by the old date of its suffix", async () => {
  for (const suffix of ["co.uk", "com.ai", "my.id", "io.in", "asso.fr", "kiev.ua", "art.br"]) {
    answers[suffix] = reg("1999-01-01T00:00:00Z");
    answers[`fresh.${suffix}`] = reg(daysAgo(2.5));
    const a = await domainAge(`www.fresh.${suffix}`);
    assert.deepEqual([a.domain, a.ageDays], [`fresh.${suffix}`, 2]);
  }
});

test("a 404 below a longer suffix is unknown, not unregistered: the .uk registry doesn't hold ox.ac.uk", async () => {
  for (const host of ["www.ox.ac.uk", "gone.co.uk"]) {
    const a = await domainAge(host);
    assert.deepEqual([a.found, a.unregistered], [false, false], host);
  }
});

test("a new domain named like a suffix keeps its date on a subdomain", async () => {
  answers["plc.so"] = reg(daysAgo(2.5));
  for (const host of ["plc.so", "claim.plc.so"]) assert.equal((await domainAge(host)).ageDays, 2, host);
});

test("a site on shared hosting doesn't get the age of the host; the host itself does", async () => {
  answers["vercel.app"] = answers["uk.com"] = reg("2010-01-01T00:00:00Z");
  for (const host of ["drainer.vercel.app", "a.drainer.vercel.app", "fresh.uk.com"]) {
    const a = await domainAge(host);
    assert.deepEqual([a.domain, a.found, a.unregistered], [host, false, false]);
    assert.match(a.reason, /anyone can get a name/);
  }
  assert.equal((await domainAge("vercel.app")).found, true);
});

test("shared hosting on a days-old domain is new, and so is every site on it", async () => {
  answers["vercel.app"] = reg(daysAgo(2.5));
  const a = await domainAge("claim.vercel.app");
  assert.deepEqual([a.domain, a.ageDays], ["vercel.app", 2]);
});

test("first.last.name: the registry's date for that name, when it has none for last.name", async () => {
  answers["smith.name"] = {};
  answers["david.smith.name"] = reg(daysAgo(2.5));
  const a = await domainAge("www.david.smith.name");
  assert.deepEqual([a.domain, a.ageDays], ["david.smith.name", 2]);
  assert.equal((await domainAge("www.other.smith.name")).found, false);
});

test("it.com has a registry of its own", async () => {
  answers["it.com"] = reg("1998-01-01T00:00:00Z");
  answers["claim.it.com"] = reg(daysAgo(2.5));
  const a = await domainAge("www.claim.it.com");
  assert.deepEqual([a.domain, a.ageDays], ["claim.it.com", 2]);
  assert.ok(asked.includes("https://rdap.it.com/domain/claim.it.com"));
  assert.equal((await domainAge("gone.it.com")).unregistered, true);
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
  assert.equal(await domainAge("example.com"), null);
  assert.ok(asked.includes("https://rdap.identitydigital.services/rdap/domain/pump.io"));
  assert.equal(asked.filter((u) => u === "iana").length, 1, "IANA is left alone for a while");
});

test("IANA hanging: our own entries don't wait for it, and an old list stays in use", async (t) => {
  const hang = () => new Promise((_, reject) => { setTimeout(() => reject(new DOMException("t", "TimeoutError")), 2000); });
  iana = hang;
  answers["drainer.io"] = answers["drainer.com"] = answers["drainer2.com"] = reg(daysAgo(2.5));
  const t0 = Date.now();
  assert.equal((await domainAge("drainer.io")).ageDays, 2);
  assert.ok(Date.now() - t0 < 1000, "didn't wait for IANA");

  resetDomainAge();
  iana = () => Response.json({ services: [[["com"], ["https://rdap.gtld.test/v1/"]]] });
  assert.equal((await domainAge("drainer.com")).ageDays, 2);
  iana = hang;
  const later = Date.now() + 25 * 3600e3;
  t.mock.method(Date, "now", () => later);
  assert.equal((await domainAge("drainer2.com")).ageDays, 3);
  assert.equal(asked.filter((u) => u === "iana").length, 3, "a new list was asked for in the background");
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
