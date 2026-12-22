// How old the domain of a requesting site is, from the domain registries themselves (RDAP, RFC 9083): the registry of
// each top-level domain as IANA lists it, asked directly. Free, no key. Credited as "rdap" in `sources`.
// Until 22 Dec 2026 this came from PG1 (src/pg1.js), whose server had been switched off.

export const NEW_DOMAIN_DAYS = 30;
const BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json";
const BOOTSTRAP_TTL_MS = 24 * 60 * 60 * 1000;
const FOUND_TTL_MS = 24 * 60 * 60 * 1000;
const OTHER_TTL_MS = 60 * 60 * 1000;         // not registered, or no date: may change when the domain is registered
const LOOKUP_TIMEOUT_MS = 4000;              // one lookup, the IANA list and both questions together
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
// Second labels under which country registries sell names (example.co.uk, example.com.br).
const SECOND_LEVEL = new Set(["ac", "biz", "co", "com", "edu", "gen", "go", "gob", "gov", "info", "ltd", "me", "ne", "net", "nom", "or", "org", "plc", "web"]);

const cache = new Map();
let servers = null;       // { byTld, expires }
let loading = null;
const paused = new Map(); // registry → until when it is left alone (HTTP 429)
export function resetDomainAge() { cache.clear(); paused.clear(); servers = null; loading = null; }

async function loadServers() {
  const res = await fetch(BOOTSTRAP_URL, { headers: { accept: "application/json" }, signal: AbortSignal.timeout(LOOKUP_TIMEOUT_MS) });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const byTld = new Map();
  for (const [tlds, urls] of (await res.json()).services) {
    const url = urls.find((u) => u.startsWith("https://"));
    if (url) for (const tld of tlds) byTld.set(tld.toLowerCase(), url.endsWith("/") ? url : `${url}/`);
  }
  if (!byTld.size) throw new Error("empty list");
  servers = { byTld, expires: Date.now() + BOOTSTRAP_TTL_MS };
}

// The registry's RDAP address for a top-level domain, or null when it has none. Throws when IANA's list was never read
// and the TLD isn't in ours; an old list stays in use while IANA is unreachable.
async function serverFor(tld) {
  if (!servers || servers.expires < Date.now()) {
    loading ??= loadServers().finally(() => { loading = null; });
    try { await loading; } catch (e) {
      if (!servers && !EXTRA_SERVERS[tld]) throw new Error(`IANA list: ${e.message}`);
    }
  }
  return servers?.byTld.get(tld) ?? EXTRA_SERVERS[tld] ?? null;
}

// One question to a registry: { registered: Date } | { noDate: true } | { missing: true } (404) | { refused: true }
// (400: not a name this registry sells, e.g. a subdomain). Anything else throws: no answer is never "not registered".
async function ask(server, domain, signal) {
  if ((paused.get(server) ?? 0) > Date.now()) throw new Error("rate limited, paused");
  const res = await fetch(`${server}domain/${domain}`, { headers: { accept: "application/rdap+json, application/json" }, signal });
  if (res.status === 404) return { missing: true };
  if (res.status === 400) return { refused: true };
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

// The registered domain of a host and when it was registered. No public suffix list: the registry tells which names it
// sells. example.co.uk is asked before co.uk; every other host starts at its last two labels.
async function lookup(labels) {
  const signal = AbortSignal.timeout(LOOKUP_TIMEOUT_MS);
  const tld = labels.at(-1);
  const two = labels.slice(-2).join(".");
  const three = labels.length > 2 ? labels.slice(-3).join(".") : null;
  const server = await serverFor(tld);
  if (!server) return { domain: two, reason: `no RDAP server for .${tld}` };
  const noDate = (domain) => ({ domain, reason: "the registry gives no registration date" });

  if (three && tld.length === 2 && SECOND_LEVEL.has(labels.at(-2))) {
    const site = await ask(server, three, signal);
    if (site.registered) return { domain: three, registered: site.registered };
    const parent = await ask(server, two, signal);
    // Registered itself, so this may be somebody's own name (app.me.io) or a suffix with a date (com.ai): not a warning.
    if (parent.registered) return site.refused ? { domain: two, registered: parent.registered } : { domain: three, reason: `not known at the registry; ${two} is registered` };
    return site.missing ? { domain: three, unregistered: true, reason: "HTTP 404" } : noDate(three);
  }

  const site = await ask(server, two, signal);
  if (site.registered) return { domain: two, registered: site.registered };
  if (site.missing) return { domain: two, unregistered: true, reason: "HTTP 404" };
  if (three) { // a suffix we don't know (example.<state>.us), or a registry without dates
    const deeper = await ask(server, three, signal);
    if (deeper.registered) return { domain: three, registered: deeper.registered };
  }
  return noDate(two);
}

// host: from originHost(). { domain, found: true, ageDays, registered } | { domain, found: false, unregistered, reason }
// | null when the registry didn't answer (never cached, so the next check asks again).
export async function domainAge(host) {
  const name = String(host).toLowerCase().replace(/\.$/, "");
  const labels = name.split(".");
  if (labels.length < 2 || !labels.every((l) => /^[a-z0-9_-]{1,63}$/.test(l))) return { domain: name, found: false, unregistered: false, reason: "not a domain name" };
  const key = labels.slice(-3).join(".");
  let hit = cache.get(key);
  if (!hit || hit.expires < Date.now()) {
    try {
      const value = await lookup(labels);
      hit = { value, expires: Date.now() + (value.registered ? FOUND_TTL_MS : OTHER_TTL_MS) };
      cache.delete(key);
      cache.set(key, hit);
      if (cache.size > 5000) cache.delete(cache.keys().next().value);
    } catch (e) {
      console.warn(`[rdap] .${labels.at(-1)}: ${e?.name === "TimeoutError" ? "timeout" : e?.cause?.code ?? e?.message}`);
      return null;
    }
  }
  const { domain, registered, unregistered = false, reason } = hit.value;
  if (!registered) return { domain, found: false, unregistered, reason };
  // The age now, not the age when it was looked up.
  return { domain, found: true, ageDays: Math.max(0, Math.floor((Date.now() - registered) / DAY_MS)), registered: registered.toISOString() };
}
