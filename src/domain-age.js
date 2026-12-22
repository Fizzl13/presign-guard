// How old the domain of a requesting site is, from the domain registries themselves (RDAP, RFC 9083): the registry of
// each top-level domain as IANA lists it, asked directly. Free, no key. Credited as "rdap" in `sources`.
// Which part of a host is the registered domain comes from the Public Suffix List (tldts): example.co.uk, fresh.my.id.
// Until 22 Dec 2026 this came from PG1 (src/pg1.js), whose server had been switched off.

import { parse } from "tldts";

export const NEW_DOMAIN_DAYS = 30;
const BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json";
const BOOTSTRAP_TTL_MS = 24 * 60 * 60 * 1000;
const FOUND_TTL_MS = 24 * 60 * 60 * 1000;
const OTHER_TTL_MS = 60 * 60 * 1000;         // not registered, or no date: may change when the domain is registered
const REGISTRY_TIMEOUT_MS = 3000;
const BOOTSTRAP_TIMEOUT_MS = 2000;           // on top of it, and only while there is no list at all
const BOOTSTRAP_RETRY_MS = 60 * 1000;        // IANA not answering: left alone for a while
const RATE_LIMIT_PAUSE_MS = 60 * 1000;
const DAY_MS = 86400e3;

// Registries that answer RDAP but are missing from IANA's list (checked 22 Dec 2026 with a known domain each).
// Without a server: .eu, .de (answers, but gives no date), .gg and some other country codes.
const IDENTITY_DIGITAL = "https://rdap.identitydigital.services/rdap/";
const EXTRA_SERVERS = {
  ...Object.fromEntries(["io", "me", "sh", "ac", "ag", "bz", "lc", "mn", "vc"].map((tld) => [tld, IDENTITY_DIGITAL])),
  co: "https://rdap.registry.co/co/",
  us: "https://rdap.nic.us/",
  so: "https://rdap.nic.so/",
};
// Private suffixes whose operator runs a registry of its own, with a date for each name.
const PRIVATE_REGISTRIES = { "it.com": "https://rdap.it.com/" };

const cache = new Map();
let servers = null;       // { byTld, expires }
let loading = null;
let retryAt = 0;
const paused = new Map(); // registry → until when it is left alone (HTTP 429)
export function resetDomainAge() { cache.clear(); paused.clear(); servers = null; loading = null; retryAt = 0; }

async function loadServers() {
  const res = await fetch(BOOTSTRAP_URL, { headers: { accept: "application/json" }, signal: AbortSignal.timeout(BOOTSTRAP_TIMEOUT_MS) });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const byTld = new Map();
  for (const [tlds, urls] of (await res.json()).services) {
    const url = urls.find((u) => u.startsWith("https://"));
    if (url) for (const tld of tlds) byTld.set(tld.toLowerCase(), url.endsWith("/") ? url : `${url}/`);
  }
  if (!byTld.size) throw new Error("empty list");
  servers = { byTld, expires: Date.now() + BOOTSTRAP_TTL_MS };
}

// The registry's RDAP address for a top-level domain, or null when it has none. Only the very first list is waited for:
// a list a day old stays in use while a new one is fetched, and our own entries need none. Throws when there is no list.
async function serverFor(tld) {
  if ((!servers || servers.expires < Date.now()) && !loading && Date.now() >= retryAt) {
    loading = loadServers()
      .catch((e) => { retryAt = Date.now() + BOOTSTRAP_RETRY_MS; console.warn(`[rdap] IANA list: ${why(e)}`); })
      .finally(() => { loading = null; });
  }
  if (!servers && EXTRA_SERVERS[tld]) return EXTRA_SERVERS[tld];
  if (!servers) await loading;
  if (!servers) throw new Error("no IANA list");
  return servers.byTld.get(tld) ?? EXTRA_SERVERS[tld] ?? null;
}
const why = (e) => (e?.name === "TimeoutError" ? "timeout" : e?.cause?.code ?? e?.message);

// One question to a registry: { registered: Date } | { noDate: true } | { missing: true } (404).
// 400 (not a name this registry sells) is no date. Anything else throws: no answer is never "not registered".
async function ask(server, domain, signal) {
  if ((paused.get(server) ?? 0) > Date.now()) throw new Error("rate limited, paused");
  const res = await fetch(`${server}domain/${domain}`, { headers: { accept: "application/rdap+json, application/json" }, signal });
  if (res.status === 404) return { missing: true };
  if (res.status === 400) return { noDate: true };
  if (res.status === 429) paused.set(server, Date.now() + RATE_LIMIT_PAUSE_MS);
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const body = await res.json();
  // An answer about another name (a parent, say) is no answer about this one.
  if (typeof body?.ldhName === "string" && body.ldhName.toLowerCase().replace(/\.$/, "") !== domain) return { noDate: true };
  // A dropped domain that someone registered again is as old as its last registration.
  const dates = (Array.isArray(body?.events) ? body.events : [])
    .filter((e) => /^(re)?registration$/i.test(e?.eventAction ?? "")).map((e) => Date.parse(e.eventDate)).filter(Number.isFinite);
  return dates.length ? { registered: new Date(Math.max(...dates)) } : { noDate: true };
}

async function lookup(domain, suffix) {
  const tld = domain.split(".").at(-1);
  const server = PRIVATE_REGISTRIES[suffix] ?? await serverFor(tld);
  if (!server) return { domain, reason: `no RDAP server for .${tld}` };
  const answer = await ask(server, domain, AbortSignal.timeout(REGISTRY_TIMEOUT_MS));
  if (answer.registered) return { domain, registered: answer.registered };
  // Below a longer suffix the names may be somebody else's: the .uk registry answers 404 for ox.ac.uk.
  if (answer.missing && (suffix === tld || PRIVATE_REGISTRIES[suffix])) return { domain, unregistered: true, reason: "HTTP 404" };
  return { domain, reason: answer.missing ? `the .${tld} registry doesn't know it` : "the registry gives no registration date" };
}

// lookup(), remembered. Throws when the registry didn't answer (never cached, so the next check asks again).
async function remembered(domain, suffix) {
  let hit = cache.get(domain);
  if (!hit || hit.expires < Date.now()) {
    const value = await lookup(domain, suffix);
    hit = { value, expires: Date.now() + (value.registered ? FOUND_TTL_MS : OTHER_TTL_MS) };
    cache.delete(domain);
    cache.set(domain, hit);
    if (cache.size > 5000) cache.delete(cache.keys().next().value);
  }
  const { registered, unregistered = false, reason } = hit.value;
  if (!registered) return { domain, found: false, unregistered, reason };
  // The age now, not the age when it was looked up.
  return { domain, found: true, ageDays: Math.max(0, Math.floor((Date.now() - registered) / DAY_MS)), registered: registered.toISOString() };
}

// host: from originHost(). { domain, found: true, ageDays, registered } | { domain, found: false, unregistered, reason }
// | null when the registry didn't answer.
export async function domainAge(host) {
  const name = String(host).toLowerCase().replace(/\.$/, "");
  const unknown = (reason) => ({ domain: name, found: false, unregistered: false, reason });
  if (!name.includes(".") || !name.split(".").every((l) => /^[a-z0-9_-]{1,63}$/.test(l))) return unknown("not a domain name");
  const { domain, publicSuffix } = parse(name, { validateHostname: false });
  if (!domain) return unknown("a public suffix");
  const site = parse(name, { validateHostname: false, allowPrivateDomains: true });
  try {
    if (site.domain && PRIVATE_REGISTRIES[site.publicSuffix]) return await remembered(site.domain, site.publicSuffix);
    const age = await remembered(domain, publicSuffix);
    // foo.vercel.app, foo.github.io, foo.uk.com: anyone gets a name there, so an old vercel.app says nothing about it.
    // A new one does: a site is never older than its domain.
    if (domain !== name && site.isPrivate && !age.unregistered && !(age.ageDays < NEW_DOMAIN_DAYS)) return unknown(`a site on ${domain}, where anyone can get a name`);
    // .name is sold as first.last.name too; the registry then gives no date for last.name.
    if (publicSuffix === "name" && !age.found && domain !== name) {
      const personal = await remembered(name.split(".").slice(-3).join("."), publicSuffix);
      if (personal.found) return personal;
    }
    return age;
  } catch (e) {
    console.warn(`[rdap] .${publicSuffix.split(".").at(-1)}: ${why(e)}`);
    return null;
  }
}
