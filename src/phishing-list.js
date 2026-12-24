// MetaMask's public phishing list (eth-phishing-detect), our own copy: about 120,000 hosts reported for wallet phishing
// and a short allowlist, read from GitHub and checked again every hour (an unchanged list costs a 304). The last good
// list stays in use when a refresh fails, or gives a much shorter list. Credited as "eth-phishing-detect" in `sources`.
// Until 22 Dec 2026 this came through PG1, whose server had been switched off.

import { siteLookalike } from "./lookalike.js";

const LIST_URL = () => process.env.PHISHING_LIST_URL || "https://raw.githubusercontent.com/MetaMask/eth-phishing-detect/main/src/config.json";
const REFRESH_MS = 60 * 60 * 1000;
const FETCH_TIMEOUT_MS = 30 * 1000;   // a ~4 MB file
const WAIT_MS = 3000;                 // a check waits at most this long for the first list
const RETRY_MS = 60 * 1000;
export const STALE_MS = 3 * 24 * 60 * 60 * 1000; // no successful read for this long: the answer says so
const MIN_HOSTS = 50_000;             // fewer means a broken file, not a shorter list
const MIN_SHARE = 0.8;                // a list with less than this part of the hosts we have is not believed
const SHRUNK_MS = 24 * 60 * 60 * 1000; // until this long after the first time

let state = null;    // { blocked: Set, allowed: Set, hosts, checkedAt, etag }
let loading = null;
let lastError = null;
let lastAttempt = 0;
let shrunkSince = null;
export function resetPhishingList() { state = null; loading = null; lastError = null; lastAttempt = 0; shrunkSince = null; }

// Entries with a path (sites.google.com/view/…) name one page: an origin has no path, so they say nothing about the host.
export function parseList(config) {
  const hosts = (list) => new Set((Array.isArray(list) ? list : []).filter((h) => typeof h === "string" && h.includes(".") && !h.includes("/")).map((h) => h.toLowerCase()));
  return { blocked: hosts(config?.blacklist), allowed: hosts(config?.whitelist) };
}

export function loadPhishingList({ fetchImpl = fetch, now = () => Date.now(), minHosts = MIN_HOSTS } = {}) {
  if (loading) return loading;
  lastAttempt = now();
  loading = (async () => {
    try {
      const headers = state?.etag ? { "if-none-match": state.etag } : {};
      const res = await fetchImpl(LIST_URL(), { headers, signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
      if (res.status === 304 && headers["if-none-match"]) {
        state = { ...state, checkedAt: now() };
        shrunkSince = null; // it is still the list we have
      } else {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const parsed = parseList(await res.json());
        if (parsed.blocked.size < minHosts) throw new Error(`only ${parsed.blocked.size} hosts in the file`);
        if (state && parsed.blocked.size < state.blocked.size * MIN_SHARE) {
          shrunkSince ??= now();
          if (now() - shrunkSince < SHRUNK_MS) throw new Error(`only ${parsed.blocked.size} hosts in the file, ${state.blocked.size} in our list`);
        }
        shrunkSince = null;
        const first = !state;
        state = { ...parsed, checkedAt: now(), etag: res.headers.get("etag") };
        if (first) console.log(`[phishing] MetaMask list loaded: ${parsed.blocked.size} hosts`);
      }
      lastError = null;
    } catch (err) {
      lastError = err?.name === "TimeoutError" ? "timeout" : String(err?.cause?.code ?? err?.message ?? err).slice(0, 120);
      console.warn(`[phishing] MetaMask list refresh failed: ${lastError}${state ? " (keeping the last good list)" : ""}`);
    }
    return state;
  })().finally(() => { loading = null; });
  return loading;
}

export function startPhishingListSync(opts) {
  loadPhishingList(opts);
  setInterval(() => loadPhishingList(opts), REFRESH_MS).unref();
}

// For /health: never waits.
export function phishingListStatus() {
  if (state) return { hosts: state.blocked.size, checkedAt: new Date(state.checkedAt).toISOString(), ...(isStale(state) && { stale: true }), ...(lastError && { lastError }) };
  return loading ? "loading" : lastError ? `unavailable (${lastError})` : "off";
}

// Longer ago than STALE_MS. Also when it is that far ahead: then our clock was wrong at the time.
const isStale = (s) => Math.abs(Date.now() - s.checkedAt) > STALE_MS;

// The entry that names this host or a domain above it, or null.
function entryFor(set, host) {
  for (let name = host; name.includes("."); name = name.slice(name.indexOf(".") + 1)) if (set.has(name)) return name;
  return null;
}

// { list: whether MetaMask's list could be read, verdict: "listed" | "allowlisted" | "lookalike" | "not_listed", matchType,
// lookalikeOf, match, listSynced }. not_listed means "not on the list", never "safe". Like MetaMask: the allowlist goes first.
export async function hostnameReputation(host) {
  host = host.toLowerCase().replace(/\.+$/, "");
  if (!state && process.env.PHISHING_LIST !== "off") {
    if (!loading && Date.now() - lastAttempt > RETRY_MS) loadPhishingList();
    if (loading) {
      let timer;
      await Promise.race([loading, new Promise((r) => { timer = setTimeout(r, WAIT_MS); })]);
      clearTimeout(timer);
    }
  }
  const s = process.env.PHISHING_LIST === "off" ? null : state;
  const base = { list: Boolean(s) && !isStale(s), matchType: null, lookalikeOf: null, match: null, listSynced: s ? new Date(s.checkedAt).toISOString() : null };
  const as = (entry) => (entry === host ? "exact" : "subdomain");
  const allowed = s && entryFor(s.allowed, host);
  if (allowed) return { ...base, verdict: "allowlisted", matchType: as(allowed) };
  const like = siteLookalike(host);
  const blocked = s && entryFor(s.blocked, host);
  if (blocked) return { ...base, ...like, verdict: "listed", matchType: as(blocked) };
  return { ...base, ...like, verdict: like ? "lookalike" : "not_listed" };
}
