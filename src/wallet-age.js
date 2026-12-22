// How long a plain wallet has existed: the date of the oldest transfer to it or transaction from it, from Alchemy's
// alchemy_getAssetTransfers (needs ALCHEMY_API_KEY; WALLET_AGE=off switches it off). A wallet that asks for an
// allowance and is hours old is almost always a thief's. Until 22 Dec 2026 this came from PG1, whose server had been
// switched off. An attacker can't make a wallet look older than it is: only someone who knew the address earlier can
// have sent something to it.
import { ALCHEMY } from "./simulate.js";

const NETS = { ...ALCHEMY, 43114: "avax-mainnet" };
const NAMES = { 1: "ethereum", 10: "optimism", 56: "bsc", 137: "polygon", 4663: "robinhood", 8453: "base", 42161: "arbitrum", 43114: "avalanche" };
// Where Alchemy has internal transfers (coins sent by a contract). Elsewhere a wallet first funded that way looks
// younger than it is, so its age is a minimum.
const INTERNAL = new Set([1, 56, 137, 4663, 8453, 43114]);
const TIMEOUT_MS = 2500;
const FOUND_TTL_MS = 24 * 60 * 60 * 1000;    // a first date doesn't change
const NONE_TTL_MS = 10 * 60 * 1000;          // a brand-new wallet can get history any moment
const REFUSED_PAUSE_MS = 60 * 60 * 1000;     // the key isn't enabled for this network
const DAY_MS = 86_400_000;

// Age is per chain: a wallet used on Ethereum for years looks brand new on an L2 it never touched. So when the wallet
// looks new on another chain, Ethereum is asked too and the older date wins.
export const CROSS_CHECK_DAYS = 7;

const cache = new Map();
const refused = new Map(); // chain id -> until when it isn't asked
export function resetWalletAge() { cache.clear(); refused.clear(); }

const enabled = (env) => Boolean(env.ALCHEMY_API_KEY) && env.WALLET_AGE !== "off";
class CategoryError extends Error {}

async function rpc(chainId, method, params, { env, fetchImpl, timeoutMs = TIMEOUT_MS }) {
  const res = await (fetchImpl ?? globalThis.fetch)(`https://${NETS[chainId]}.g.alchemy.com/v2/${env.ALCHEMY_API_KEY}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    signal: AbortSignal.timeout(timeoutMs),
  });
  const answer = await res.json().catch(() => null);
  if (res.status === 401 || res.status === 403) refused.set(chainId, Date.now() + REFUSED_PAUSE_MS);
  if (!res.ok || answer?.error) {
    const message = answer?.error?.message ?? `HTTP ${res.status}`;
    throw answer?.error?.code === -32602 || /categor/i.test(message) ? new CategoryError(message) : new Error(message);
  }
  return answer?.result;
}

// The time (ms) of the oldest transfer for this filter, or null when there is none. Throws when it can't be known.
async function oldest(chainId, filter, opts) {
  const result = await rpc(chainId, "alchemy_getAssetTransfers", [{ ...filter, fromBlock: "0x0", toBlock: "latest", order: "asc", maxCount: "0x1", withMetadata: true }], opts);
  if (!Array.isArray(result?.transfers)) throw new Error("no transfers in the answer");
  const first = result.transfers[0];
  if (!first) return null;
  const stamped = Date.parse(first.metadata?.blockTimestamp ?? "");
  if (Number.isFinite(stamped)) return stamped;
  const block = await rpc(chainId, "eth_getBlockByNumber", [first.blockNum, false], opts); // no dates on this network
  const seconds = Number(block?.timestamp);
  if (!(seconds > 0)) throw new Error("no block time");
  return seconds * 1000;
}

// { found: true, firstSeen (ms), minimum } | { found: false } | { found: false, holdsCoins: true } (never sent anything,
// and its coins came without a listed transfer) | null (the lookup did not finish: never "no history").
async function lookUp(chainId, address, opts) {
  const warn = (what, e) => (opts.log ?? console).warn?.(`[wallet-age] chain ${chainId} ${what}: ${String(e?.message ?? e).split(opts.env.ALCHEMY_API_KEY).join("…").slice(0, 160)}`);
  let minimum = !INTERNAL.has(chainId), narrowed = false;
  const all = ["external", ...(minimum ? [] : ["internal"]), "erc20", "erc721", "erc1155"];
  const received = (category) => oldest(chainId, { toAddress: address, category, excludeZeroValue: true }, opts);
  const [to, from] = await Promise.allSettled([
    // A network that refuses a category still answers for coins and tokens.
    received(all).catch((e) => { if (!(e instanceof CategoryError)) throw e; warn("all categories", e); minimum = narrowed = true; return received(["external", "erc20"]); }),
    // Only its own transactions: anyone can make a token log a transfer "from" somebody else.
    oldest(chainId, { fromAddress: address, category: ["external"], excludeZeroValue: false }, opts),
  ]);
  for (const [what, r] of [["received", to], ["sent", from]]) if (r.status === "rejected") warn(what, r.reason);
  const dates = [to, from].filter((r) => r.status === "fulfilled" && r.value !== null).map((r) => r.value);
  const complete = to.status === "fulfilled" && from.status === "fulfilled";
  // It sent something before the first transfer it received that is listed: its first coins came earlier, unlisted.
  if (complete && from.value !== null && (to.value === null || to.value > from.value)) minimum = true;
  if (dates.length) return { found: true, firstSeen: Math.min(...dates), minimum: minimum || !complete, complete };
  if (!complete || narrowed) return null; // narrowed: it may have NFTs or coins from a contract
  // No transfers, yet it holds coins: they came another way (a contract, a bridge, staking), at a date nobody can tell.
  try { return BigInt(await rpc(chainId, "eth_getBalance", [address, "latest"], opts)) > 0n ? { found: false, holdsCoins: true } : { found: false }; } catch (e) { warn("balance", e); return null; }
}

async function chainAge(chainId, address, opts) {
  if (!NETS[chainId] || (refused.get(chainId) ?? 0) > Date.now()) return null;
  const key = `${chainId}:${address.toLowerCase()}`;
  let hit = cache.get(key);
  if (!hit || hit.expires <= Date.now()) {
    const value = lookUp(chainId, address, opts);
    hit = { value, expires: Date.now() + NONE_TTL_MS }; // checks at the same time share one lookup
    cache.set(key, hit);
    if (cache.size > 5000) cache.delete(cache.keys().next().value);
    const seen = await value;
    if (!seen || (seen.found && !seen.complete)) cache.delete(key); // unfinished: asked again next time
    else if (seen.found) hit.expires = Date.now() + FOUND_TTL_MS;
  }
  const seen = await hit.value;
  if (!seen?.found) return seen;
  const ageDays = Math.floor(Math.max(0, Date.now() - seen.firstSeen) / DAY_MS * 10) / 10;
  return { found: true, ageDays, firstSeen: new Date(seen.firstSeen).toISOString(), chain: NAMES[chainId], minimum: seen.minimum };
}

// { found: true, ageDays, firstSeen, chain, minimum } (minimum: the wallet can be older, never younger),
// { found: false } for a wallet without any history (holdsCoins: true when it does hold coins, of unknown age), or null
// when it couldn't be looked up.
export async function walletAge(address, chainId, { env = process.env, fetch: fetchImpl, log } = {}) {
  if (!enabled(env)) return null;
  const opts = { env, fetchImpl, log };
  const home = await chainAge(chainId, address, opts);
  if (chainId === 1 || (home?.found && home.ageDays >= CROSS_CHECK_DAYS)) return home;
  const mainnet = await chainAge(1, address, opts);
  // Old on Ethereum settles it, also when this chain couldn't be asked. New or absent there says nothing about this chain.
  if (!home) return mainnet?.found && mainnet.ageDays >= CROSS_CHECK_DAYS ? mainnet : null;
  if (!mainnet) return home.found ? { ...home, minimum: true } : null; // it may be older on Ethereum
  const holdsCoins = home.holdsCoins || mainnet.holdsCoins; // of unknown age
  if (!home.found && !mainnet.found) return { found: false, ...(holdsCoins && { holdsCoins }) };
  const older = !home.found || (mainnet.found && mainnet.ageDays > home.ageDays) ? mainnet : home;
  return { ...older, minimum: Boolean(home.minimum || mainnet.minimum || holdsCoins) }; // what one chain leaves open, the other can't settle
}

// GET /health: on which chains the lookup works (one old wallet per chain at startup); the key is never shown.
const status = { selfTest: "not run", at: null };
export const walletAgeStatus = (env = process.env) => ({ on: enabled(env), ...status });
export async function walletAgeSelfTest({ env = process.env, fetch: fetchImpl } = {}) {
  status.at = new Date().toISOString();
  if (!enabled(env)) { status.selfTest = "off"; return status; }
  const ok = [], failed = [];
  await Promise.all(Object.keys(NETS).map(Number).map(async (chainId) => {
    let why = "no answer";
    const seen = await lookUp(chainId, "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045", { env, fetchImpl, timeoutMs: 8000, log: { warn: (m) => { why = m.split(": ").slice(1).join(": ").slice(0, 80); } } }).catch(() => null);
    if (seen?.found) ok.push(chainId); else failed.push(`${chainId} (${why})`);
  }));
  status.selfTest = `${ok.length ? `ok: ${ok.sort((a, b) => a - b).join(", ")}` : "failed"}${failed.length ? `; not: ${failed.sort().join(", ")}` : ""}`;
  console.log(`[wallet-age] self-test ${status.selfTest}`);
  return status;
}
