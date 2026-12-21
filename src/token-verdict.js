// Token verdict: is this token safe to buy, hold or accept as payment?
// GET /v1/token?chain=solana|base|ethereum|...&address=...
//
// Sources, all free and public:
// - GoPlus token security (EVM and Solana): authorities, honeypot, tax, holders.
// - RugCheck (Solana only, optional): LP lock, rugged flag, its own risk list.
// - DexScreener: price, liquidity, market cap, volume and the age of the first pair.
// - Toll (t0ll.xyz, Robinhood Chain, Solana and BSC): who launched the coin, the dev's record, the first buyers and
//   Toll's findings, shown as "source: Toll" with a link (src/toll.js). Information only, never the verdict.
//
// Verdict rules, the same spirit as /v1/check:
// - red: the token itself is a trap (honeypot, rugged, impersonation, can't be transferred).
// - orange: someone can still mint, freeze or change balances, or the market is thin,
//   new or held by a few wallets.
// - info: context that doesn't change the verdict.
// Missing data never makes a token red. If GoPlus or DexScreener is down, there is no
// verdict (503, nothing charged); RugCheck being down is reported and skipped.

import express from "express";
import { isAddress } from "viem";
import {
  ValidationError, UpstreamError, cached, goplus, flag, getTokenSecurity, tokenReasons,
  issuerControls, controlReasons, needsControlCheck, getCode,
} from "./presign-guard.js";
import { permissionedToken } from "./token-acl.js";
import { tokenControllers, controllerReasons } from "./controllers.js";
import { launchEscrows } from "./launch-escrow.js";
import { secondOpinion, isOfficialToken } from "./jev.js";
import { isXrplAddress, ledger, isRlusdCode, currencyName, RLUSD, LSF, BLACKHOLES, XRPL_NETWORKS } from "./xrpl.js";
import { ALGORAND_NETWORKS, ALGORAND_ZERO, nodeHeaders, nodeHttpError } from "./algorand-tx.js";
import { tollCheck, TOLL_CHAINS } from "./toll.js";

const DEXSCREENER_BASE = "https://api.dexscreener.com";
const RUGCHECK_BASE = "https://api.rugcheck.xyz/v1";
const FETCH_TIMEOUT_MS = 4000;
const MARKET_TTL_MS = 2 * 60 * 1000;   // prices move; security data keeps the default 10 minutes

// chain name → GoPlus chain id (EVM) and DexScreener chain id.
export const TOKEN_CHAINS = {
  solana: { dexscreener: "solana" },
  base: { chainId: 8453, dexscreener: "base" },
  ethereum: { chainId: 1, dexscreener: "ethereum" },
  arbitrum: { chainId: 42161, dexscreener: "arbitrum" },
  optimism: { chainId: 10, dexscreener: "optimism" },
  polygon: { chainId: 137, dexscreener: "polygon" },
  bsc: { chainId: 56, dexscreener: "bsc" },
  // Robinhood Chain: GoPlus has its token data but no wallet approvals (token_approval_security), so no /v1/approvals.
  robinhood: { chainId: 4663, dexscreener: "robinhood", approvals: false },
  // Avalanche C-Chain: GoPlus has its token data but no wallet approvals either.
  avalanche: { chainId: 43114, dexscreener: "avalanche", approvals: false },
  // X Layer (OKX): GoPlus has its token data but no wallet approvals, and DexScreener lists no X Layer pairs (27 Oct
  // 2026), so its tokens are judged without market data (NO_MARKET_DATA, info) rather than as having no market.
  xlayer: { chainId: 196, dexscreener: null, approvals: false },
  // Monad: GoPlus has its token data but no wallet approvals; DexScreener lists Monad pairs.
  monad: { chainId: 143, dexscreener: "monad", approvals: false },
  // XRP Ledger: address is "CURRENCY.rIssuer" (a 3-letter code or its 40-hex form, e.g. RLUSD.rMxCK…).
  xrpl: { dexscreener: "xrpl" },
  // Algorand: address is the asset id (ASA), e.g. 31566704 for USDC.
  algorand: { dexscreener: "algorand" },
};

export const LOW_LIQUIDITY_USD = 50_000;
export const NEW_TOKEN_SECONDS = 24 * 3600;
export const YOUNG_TOKEN_SECONDS = 30 * 86400; // unlocked LP matters most in the first month
// DexScreener leaves out pairCreatedAt for some pools (EURC and cbETH on Base: one Aerodrome pool each). Then a
// token with this many holders (GoPlus) doesn't count as young; a token launched this month rarely has them.
export const ESTABLISHED_HOLDERS = 10_000;
export const LP_LOCKED_MIN_PCT = 50;
export const TOP_HOLDER_MAX_PCT = 20;
export const TOP10_MAX_PCT = 50;
export const HIGH_TRANSFER_FEE_PCT = 10;

// Addresses that hold burnt supply, not a person.
const BURN = new Set([
  "0x0000000000000000000000000000000000000000",
  "0x000000000000000000000000000000000000dead",
  "1nc1nerator11111111111111111111111111111111",
]);

const SOLANA_ADDRESS = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

// ---------- input ----------

export function parseTokenRequest(query) {
  const chain = String(query?.chain ?? "").trim().toLowerCase();
  if (!TOKEN_CHAINS[chain]) {
    throw new ValidationError(`chain must be one of: ${Object.keys(TOKEN_CHAINS).join(", ")}`);
  }
  const raw = String(query?.address ?? "").trim();
  if (chain === "xrpl") return parseXrplToken(raw);
  if (chain === "algorand") {
    if (/^(0|algo)$/i.test(raw)) throw new ValidationError("ALGO is the native coin and has no asset to check");
    if (!/^\d{1,20}$/.test(raw) || BigInt(raw) >= 2n ** 64n) throw new ValidationError("address must be an Algorand asset id (ASA), e.g. 31566704");
    return { chain, address: String(BigInt(raw)) };
  }
  if (chain === "solana") {
    if (!SOLANA_ADDRESS.test(raw)) throw new ValidationError("address must be a Solana mint address (base58)");
    return { chain, address: raw };
  }
  if (!isAddress(raw, { strict: false })) throw new ValidationError("address must be a 0x-prefixed token contract address");
  return { chain, address: raw.toLowerCase() };
}

// "RLUSD.rMxCK…", "524C55….rMxCK…" or "SOLO.r…": the currency code (3 characters, or 40 hex for longer names,
// which is how the ledger and DexScreener write them) and the issuer.
function parseXrplToken(raw) {
  const m = /^([^.\s]{3,40})\.(r[1-9A-HJ-NP-Za-km-z]{24,34})$/.exec(raw);
  if (!m || !isXrplAddress(m[2])) throw new ValidationError('address must be an XRPL token as "CURRENCY.rIssuer", e.g. RLUSD.rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De');
  let currency = m[1];
  if (/^[A-Fa-f0-9]{40}$/.test(currency)) currency = currency.toUpperCase();
  else if (currency.length === 3) { if (currency.toUpperCase() === "XRP") throw new ValidationError("XRP is the native asset and has no issuer to check"); }
  else if (/^[\x20-\x7e]{4,20}$/.test(currency)) currency = Buffer.from(currency, "latin1").toString("hex").toUpperCase().padEnd(40, "0");
  else throw new ValidationError("currency must be a 3-character code, a name of up to 20 characters, or 40 hex");
  return { chain: "xrpl", address: `${currency}.${m[2]}`, currency, issuer: m[2] };
}

// ---------- sources ----------

async function getJson(url, source, { notFoundOk = false } = {}) {
  let res;
  try {
    res = await fetch(url, { headers: { accept: "application/json" }, signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
  } catch (err) {
    throw new UpstreamError(`${source} unreachable (${err.name})`);
  }
  if (notFoundOk && res.status === 404) return null;
  if (!res.ok) throw new UpstreamError(`${source} HTTP ${res.status}`);
  const body = await res.json().catch(() => undefined);
  if (body === undefined) throw new UpstreamError(`${source} returned no JSON`);
  return body;
}

// Exported for POST /v1/token/verdict's sell check (src/sell-check.js): the same cached answer, no second request.
export function getMarket(chain, address) {
  return cached(`dex:${chain}:${address}`, async () => {
    const body = await getJson(`${DEXSCREENER_BASE}/tokens/v1/${TOKEN_CHAINS[chain].dexscreener}/${address}`, "DexScreener");
    return Array.isArray(body) ? body : Array.isArray(body?.pairs) ? body.pairs : [];
  }, MARKET_TTL_MS);
}

export function getSolanaSecurity(mint) {
  return cached(`sol-token:${mint}`, async () => {
    const { result, partial } = await goplus(`/solana/token_security?contract_addresses=${mint}`);
    const data = result?.[mint];
    return { data: data && typeof data === "object" && Object.keys(data).length ? data : null, partial };
  });
}

// Optional: null when RugCheck doesn't know the mint, { error } when it is down.
async function getRugcheck(mint) {
  try {
    return await cached(`rugcheck:${mint}`, () => getJson(`${RUGCHECK_BASE}/tokens/${mint}/report`, "RugCheck", { notFoundOk: true }));
  } catch (err) {
    return { error: err.message };
  }
}

// ---------- market data ----------

const num = (v) => (v === null || v === undefined || v === "" || !Number.isFinite(Number(v)) ? null : Number(v));
const sameAddress = (a, b, chain) => (chain === "solana" ? a === b : String(a).toLowerCase() === b);

export function summarizeMarket(pairs, chain, address, now = Date.now()) {
  if (!pairs.length) return null;
  const liquidity = (p) => num(p?.liquidity?.usd) ?? 0;
  const sorted = [...pairs].sort((a, b) => liquidity(b) - liquidity(a));
  // Price and market cap from the deepest pair where this token is the base token.
  const main = sorted.find((p) => sameAddress(p?.baseToken?.address, address, chain)) ?? sorted[0];
  const created = pairs.map((p) => num(p?.pairCreatedAt)).filter((t) => t && t > 0);
  const firstPairAt = created.length ? Math.min(...created) : null;
  const info = pairs.find((p) => p?.info)?.info ?? {};
  const isBase = sameAddress(main?.baseToken?.address, address, chain);
  const token = isBase ? main.baseToken : main?.quoteToken;
  return {
    name: token?.name ?? null,
    symbol: token?.symbol ?? null,
    priceUsd: isBase ? num(main.priceUsd) : null,
    liquidityUsd: Math.round(pairs.reduce((s, p) => s + liquidity(p), 0)),
    marketCapUsd: isBase ? num(main.marketCap) ?? num(main.fdv) : null,
    volume24hUsd: Math.round(pairs.reduce((s, p) => s + (num(p?.volume?.h24) ?? 0), 0)),
    pairs: pairs.length,
    firstPairAt: firstPairAt ? new Date(firstPairAt).toISOString() : null,
    ageSeconds: firstPairAt ? Math.max(0, Math.floor((now - firstPairAt) / 1000)) : null,
    dex: main?.dexId ?? null,
    url: main?.url ?? null,
    socials: (info.socials?.length ?? 0) + (info.websites?.length ?? 0),
  };
}

// ---------- holders ----------

const pct1 = (x) => Math.round(x * 10) / 10;

// holders: [{ address, pct, excluded }] where pct is a percent of supply.
function concentration(holders) {
  const counted = holders.filter((h) => !h.excluded && !BURN.has(h.address) && Number.isFinite(h.pct));
  if (!counted.length) return null;
  const sorted = counted.map((h) => h.pct).sort((a, b) => b - a);
  return { top1Pct: pct1(sorted[0]), top10Pct: pct1(sorted.slice(0, 10).reduce((s, p) => s + p, 0)) };
}

// ---------- rules ----------

function reasonCollector() {
  const reasons = [];
  const add = (code, severity, details) => {
    if (reasons.some((r) => r.code === code)) return;
    reasons.push({ code, severity, ...(details ? { details } : {}) });
  };
  return { reasons, add };
}

// trusted: on the GoPlus trust list. DexScreener mostly returns the pairs where a token
// is the base token, so the liquidity of a quote asset (USDC, WETH) looks far too low.
function marketReasons(market, add, { lpLockedPct, trusted = false, established = false } = {}) {
  if (!market) { add("NO_DEX_MARKET", trusted ? "info" : "orange"); return; }
  if (market.liquidityUsd < LOW_LIQUIDITY_USD) add("LOW_LIQUIDITY", trusted ? "info" : "orange", { liquidityUsd: market.liquidityUsd });
  if (market.ageSeconds !== null && market.ageSeconds < NEW_TOKEN_SECONDS) add("NEW_TOKEN", "orange", { ageSeconds: market.ageSeconds });
  if (lpLockedPct !== null && lpLockedPct !== undefined && lpLockedPct < LP_LOCKED_MIN_PCT) {
    // Concentrated-liquidity pools have no LP token to lock, so only a young token is flagged.
    const young = market.ageSeconds === null ? !established : market.ageSeconds < YOUNG_TOKEN_SECONDS;
    add("LP_NOT_LOCKED", young && !trusted ? "orange" : "info", { lpLockedPct: pct1(lpLockedPct) });
  }
  if (!market.socials) add("NO_SOCIALS", "info");
}

function holderReasons(c, add) {
  if (!c) return;
  if (c.top1Pct > TOP_HOLDER_MAX_PCT || c.top10Pct > TOP10_MAX_PCT) add("TOP_HOLDERS_CONCENTRATED", "orange", c);
}

const statusOn = (v) => v && typeof v === "object" && flag(v.status);

function solanaReasons({ sec, rug, market, permissioned, holders, escrowPct }, add) {
  const trusted = flag(sec?.trusted_token);
  if (!sec) add("NO_SECURITY_DATA", "info");

  if (rug?.rugged === true) add("RUGGED", "red");
  if (sec) {
    if (statusOn(sec.non_transferable)) add("NON_TRANSFERABLE", "red");
    const authorities = [
      ...(sec.metadata_mutable?.metadata_upgrade_authority ?? []),
      ...(sec.balance_mutable_authority?.authority ?? []),
      ...(sec.creators ?? []),
    ];
    if (authorities.some((a) => flag(a?.malicious_address))) add("MALICIOUS_AUTHORITY", "red");

    // A trusted issuer (USDC, USDT) keeps these powers on purpose: context, not a warning.
    const power = trusted ? "info" : "orange";
    if (statusOn(sec.mintable)) add("MINT_AUTHORITY_ACTIVE", power);
    // A permissioned token (Token ACL) freezes by design: one reason that says what it
    // means for a buyer, instead of "holders can be frozen".
    if (permissioned?.standard) {
      add("PERMISSIONED_TOKEN", power, {
        standard: permissioned.standard,
        defaultFrozen: permissioned.defaultFrozen,
        gateProgram: permissioned.gateProgram,
        configAuthority: permissioned.configAuthority,
        permissionlessThaw: permissioned.permissionlessThaw,
        pausable: permissioned.pausable,
      });
      if (permissioned.permanentDelegate) add("BALANCE_MUTABLE", power, { permanentDelegate: permissioned.permanentDelegate });
    } else if (statusOn(sec.freezable)) add("FREEZE_AUTHORITY_ACTIVE", power);
    if (statusOn(sec.balance_mutable_authority)) add("BALANCE_MUTABLE", power);
    if (statusOn(sec.closable)) add("CLOSABLE", power);
    if (statusOn(sec.transfer_hook_upgradable) || (Array.isArray(sec.transfer_hook) && sec.transfer_hook.length)) add("TRANSFER_HOOK", power);
    if (statusOn(sec.default_account_state_upgradable)) add("DEFAULT_STATE_UPGRADABLE", "info");

    const feePct = transferFeePct(sec, rug);
    if (feePct >= HIGH_TRANSFER_FEE_PCT) add("HIGH_TRANSFER_FEE", "orange", { feePct });
    else if (feePct > 0) add("TRANSFER_FEE", "orange", { feePct });
    if (statusOn(sec.transfer_fee_upgradable)) add("TRANSFER_FEE_UPGRADABLE", power);
    if (statusOn(sec.metadata_mutable)) add("MUTABLE_METADATA", "info");
    if (trusted) add("TOKEN_ON_TRUST_LIST", "info");
  }

  const lpLockedPct = rug && !rug.error ? lpLocked(rug) : null;
  marketReasons(market, add, { lpLockedPct, trusted });
  holderReasons(holders ? concentration(holders) : null, add);
  if (escrowPct) add("GENESIS_LAUNCH_ESCROW", "info", { pct: pct1(escrowPct) });

  if (rug?.error) add("RUGCHECK_UNAVAILABLE", "info", { message: rug.error });
  const danger = (rug?.risks ?? []).filter((r) => r?.level === "danger").map((r) => r.name).filter(Boolean);
  if (danger.length) add("RUGCHECK_DANGER", "info", { risks: danger.slice(0, 5) });
}

function transferFeePct(sec, rug) {
  const rate = num(sec?.transfer_fee?.current_fee_rate?.fee_rate); // a fraction: "0.01" = 1%
  if (rate !== null) return pct1(rate * 100);
  const rugPct = num(rug?.transferFee?.pct);
  return rugPct ?? 0;
}

function lpLocked(rug) {
  if (num(rug.lpLockedPct) !== null) return num(rug.lpLockedPct);
  const values = (rug.markets ?? []).map((m) => num(m?.lp?.lpLockedPct)).filter((v) => v !== null);
  return values.length ? Math.max(...values) : null;
}

// GoPlus first (it tags pool and locked accounts); RugCheck's list otherwise.
// owner: the wallet or program account that owns the token account.
function solanaHolders(sec, rug) {
  if (Array.isArray(sec?.holders) && sec.holders.length) {
    return sec.holders.map((h) => ({
      address: h.account, owner: h.account, pct: num(h.percent) * 100, excluded: flag(h.is_locked) || Boolean(h.tag),
    }));
  }
  if (Array.isArray(rug?.topHolders) && rug.topHolders.length) {
    const pools = new Set((rug.markets ?? []).flatMap((m) => [m?.liquidityA, m?.liquidityB, m?.pubkey]).filter(Boolean));
    return rug.topHolders.map((h) => ({
      address: h.address ?? h.owner, owner: h.owner ?? h.address, pct: num(h.pct), excluded: pools.has(h.address) || pools.has(h.owner),
    }));
  }
  return null;
}

// Too concentrated? Then leave out Genesis launch buckets (one chain read) first.
async function withoutLaunchEscrows(holders) {
  const c = holders && concentration(holders);
  if (!c || (c.top1Pct <= TOP_HOLDER_MAX_PCT && c.top10Pct <= TOP10_MAX_PCT)) return { holders, escrowPct: 0 };
  const top = holders.filter((h) => !h.excluded && Number.isFinite(h.pct)).sort((a, b) => b.pct - a.pct).slice(0, 10);
  const escrows = await launchEscrows(top.map((h) => h.owner));
  if (!escrows.size) return { holders, escrowPct: 0 };
  const escrowPct = top.filter((h) => escrows.has(h.owner)).reduce((sum, h) => sum + h.pct, 0);
  return { holders: holders.map((h) => (escrows.has(h.owner) ? { ...h, excluded: true } : h)), escrowPct };
}

function evmReasons({ sec, market, controls, controllers, official = false, marketData = true }, add) {
  // The same GoPlus rules as the token part of /v1/check, without a subject. On a
  // trust-list token (USDT, USDC) the issuer's powers are context, as on Solana. The known official contracts
  // (src/jev.js) count too: Circle's EURC, and the stablecoin of a chain GoPlus has no trust list for (USDG on
  // Robinhood Chain), are set up like USDC.
  const trusted = flag(sec?.trust_list) || official;
  tokenReasons(null, sec, (code, severity, _subject, details) => add(code, trusted && severity === "orange" ? "info" : severity, details));
  controlReasons(controls, add);
  controllerReasons(controllers, add, { trusted });
  if (flag(sec?.cannot_buy)) add("TOKEN_CANNOT_BUY", "orange");
  const lp = Array.isArray(sec?.lp_holders) ? sec.lp_holders : [];
  const lpLockedPct = lp.length
    ? lp.filter((h) => flag(h.is_locked) || BURN.has(String(h.address).toLowerCase())).reduce((s, h) => s + (num(h.percent) ?? 0) * 100, 0)
    : null;
  if (marketData) marketReasons(market, add, { lpLockedPct, trusted, established: num(sec?.holder_count) >= ESTABLISHED_HOLDERS });
  else add("NO_MARKET_DATA", "info");
  // Wallets only: the big contract holders of an EVM token are pools, lockers,
  // staking, vesting and bridges (veAERO holds half of AERO).
  if (Array.isArray(sec?.holders)) {
    const lpAddresses = new Set(lp.map((h) => String(h.address).toLowerCase()));
    const pairs = new Set((sec.dex ?? []).map((d) => String(d.pair).toLowerCase()));
    holderReasons(concentration(sec.holders.map((h) => {
      const address = String(h.address).toLowerCase();
      return { address, pct: num(h.percent) * 100, excluded: flag(h.is_locked) || flag(h.is_contract) || pairs.has(address) || lpAddresses.has(address) };
    })), add);
  }
}

// Who can upgrade, mint, pause or blacklist (controllers.js): asked for a proxy, for a token whose owner GoPlus
// says has such a power, and for a mintable token GoPlus names no owner for (AERO: a Minter contract mints it). A
// plain token with no owner, or with a renounced one, costs no extra RPC calls.
const OWNER_POWERS = ["is_mintable", "transfer_pausable", "is_blacklisted", "owner_change_balance", "slippage_modifiable"];
const ownerOf = (sec) => {
  const a = String(sec?.owner_address ?? "").toLowerCase();
  return isAddress(a, { strict: false }) && !/^0x0{40}$/.test(a) && a !== "0x000000000000000000000000000000000000dead" ? a : null;
};
const needsControllerCheck = (sec, owner) => Boolean(sec && (flag(sec.is_proxy) || (owner && OWNER_POWERS.some((f) => flag(sec[f])))
  || (flag(sec.is_mintable) && !sec.owner_address)));

// ---------- verdict ----------

export function gradeOf(reasons) {
  if (reasons.some((r) => r.severity === "red")) return { verdict: "red", grade: "AVOID" };
  const orange = reasons.filter((r) => r.severity === "orange").length;
  if (orange >= 2) return { verdict: "orange", grade: "RISKY" };
  if (orange === 1) return { verdict: "orange", grade: "CAUTION" };
  return { verdict: "green", grade: "SAFE" };
}

const usd = (v) => (v >= 1e9 ? `$${(v / 1e9).toFixed(1)}B` : v >= 1e6 ? `$${(v / 1e6).toFixed(1)}M` : v >= 1e3 ? `$${Math.round(v / 1e3)}k` : `$${Math.round(v)}`);
const age = (s) => (s < 3600 ? `${Math.max(1, Math.round(s / 60))} min` : s < 86400 ? `${Math.round(s / 3600)} h` : s < 365 * 86400 ? `${Math.round(s / 86400)} days` : `${(s / (365 * 86400)).toFixed(1)} years`);

// Short factual phrases, most serious first.
const PHRASES = {
  RUGGED: () => "marked rugged by RugCheck",
  TOKEN_HONEYPOT: () => "honeypot: can't be sold",
  TOKEN_AIRDROP_SCAM: () => "airdrop scam",
  TOKEN_IMPERSONATION: () => "imitates another token",
  AI_TOKEN_IMPERSONATION: () => "name looks like another token's (AI check)",
  NON_TRANSFERABLE: () => "can't be transferred",
  MALICIOUS_AUTHORITY: () => "authority address flagged malicious",
  MINT_AUTHORITY_ACTIVE: () => "supply can still be minted",
  FREEZE_AUTHORITY_ACTIVE: () => "holders can be frozen",
  PERMISSIONED_TOKEN: () => "permissioned: only approved wallets can hold or send it",
  BALANCE_MUTABLE: () => "balances can be changed",
  TOKEN_OWNER_CAN_CHANGE_BALANCES: () => "owner can change balances",
  TOKEN_PAUSED: () => "transfers are paused",
  TOKEN_UPGRADE_ONE_KEY: () => "one key can upgrade the contract",
  TOKEN_FROZEN: () => "issuer froze all transfers",
  TOKEN_ISSUER_NOT_FOUND: () => "issuer account doesn't exist",
  CLAWBACK_ENABLED: () => "issuer can claw tokens back",
  TOKEN_NOT_FOUND: () => "asset doesn't exist",
  HIGH_TRANSFER_FEE: (d) => `${d.feePct}% transfer fee`,
  TRANSFER_FEE: (d) => `${d.feePct}% transfer fee`,
  TOKEN_HIGH_TAX: (d) => `${pct1(Math.max(d.buyTax, d.sellTax) * 100)}% tax`,
  LP_NOT_LOCKED: (d) => `only ${d.lpLockedPct}% of LP locked`,
  LOW_LIQUIDITY: (d) => `${usd(d.liquidityUsd)} liquidity`,
  NO_DEX_MARKET: () => "no DEX market found",
  NOT_A_TOKEN: () => "no token contract at this address",
  NEW_TOKEN: (d) => `${age(d.ageSeconds)} old`,
  TOP_HOLDERS_CONCENTRATED: (d) => `top holder ${d.top1Pct}%, top 10 ${d.top10Pct}%`,
};

// One reason as a short phrase (also used by the take of POST /v1/token/verdict, src/token-verdict-card.js).
export const reasonPhrase = (r) => PHRASES[r.code]?.(r.details ?? {}) ?? r.code.toLowerCase().replace(/_/g, " ");
export { usd as formatUsd, age as formatAge };

export function oneLiner({ grade, reasons, market }) {
  const serious = reasons.filter((r) => r.severity !== "info");
  const phrases = serious.map(reasonPhrase);
  const stable = reasons.find((r) => r.code === "KNOWN_STABLECOIN");
  if (!phrases.length && reasons.some((r) => r.code === "ISSUER_IS_RIPPLE")) {
    phrases.push("no red flags, Ripple's RLUSD");
  } else if (!phrases.length && stable) {
    phrases.push(`no red flags, ${stable.details.issuer}'s ${stable.details.symbol}`);
  } else if (!phrases.length && reasons.some((r) => r.code === "TOKEN_ON_TRUST_LIST")) {
    // DexScreener's liquidity and age undercount quote assets (USDT showed $863): leave them out.
    phrases.push("no red flags, on the GoPlus trust list");
  } else if (!phrases.length) {
    const facts = market ? [`${usd(market.liquidityUsd)} liquidity`, market.ageSeconds !== null && `${age(market.ageSeconds)} old`].filter(Boolean) : [];
    phrases.push(["no red flags", ...facts].join(", "));
  }
  // Context, not a warning: a stablecoin issuer that can freeze you is worth knowing
  // before you accept it as payment.
  const powers = [
    reasons.some((r) => r.code === "TOKEN_PAUSABLE") && "pause transfers",
    reasons.some((r) => r.code === "TOKEN_BLACKLIST") && "blacklist holders",
  ].filter(Boolean);
  if (powers.length && !serious.length) phrases.push(`issuer can ${powers.join(" and ")}`);
  let line = `${grade}: ${phrases.slice(0, 3).join("; ")}`;
  if (phrases.length > 3) line += ` (+${phrases.length - 3} more)`;
  return line.length > 140 ? `${line.slice(0, 139)}…` : line;
}

// An XRPL token: what its issuer account allows (claw back, freeze, require authorisation, charge a transfer fee,
// issue more) and its DEX market. An issuer that disabled its master key and has no usable regular key
// ("blackholed") can't change any of that or issue more. Ripple's RLUSD keeps clawback and freeze on purpose
// (a regulated stablecoin): context, not warnings. A token called RLUSD from another issuer is an impersonation.
async function xrplTokenVerdict({ address, currency, issuer }, now, { fetchImpl = globalThis.fetch } = {}) {
  const { reasons, add } = reasonCollector();
  const sources = ["xrpl-ledger", "dexscreener"];
  const net = XRPL_NETWORKS["xrpl:0"];
  const trusted = currency === RLUSD && issuer === net.rlusdIssuer;
  if (isRlusdCode(currency) && !trusted) add("TOKEN_IMPERSONATION", "red", { realToken: `RLUSD.${net.rlusdIssuer}`, issuer });
  const ask = ledger("xrpl:0", fetchImpl);
  const [info, pairs] = await Promise.all([
    ask("account_info", { account: issuer, signer_lists: true }).catch((err) => ({ error: "unavailable", error_message: err.message })),
    getMarket("xrpl", address).catch(() => []),
  ]);
  const market = summarizeMarket(pairs, "xrpl", address.toLowerCase(), now);
  if (info.error === "actNotFound") add("TOKEN_ISSUER_NOT_FOUND", "red", { issuer });
  else if (info.error || !info.account_data) add("LEDGER_UNAVAILABLE", "info", { message: String(info.error_message || info.error).slice(0, 120) });
  else {
    const a = info.account_data;
    const flags = Number(a.Flags) || 0;
    const power = trusted ? "info" : "orange";
    if (flags & LSF.globalFreeze) add("TOKEN_FROZEN", "red");
    if (flags & LSF.allowClawback) add("CLAWBACK_ENABLED", power);
    if (flags & LSF.requireAuth) add("PERMISSIONED_TOKEN", power, { standard: "xrpl-require-auth" });
    if (!(flags & LSF.noFreeze)) add("FREEZE_AUTHORITY_ACTIVE", "info");
    // Blackholed: no master key, no usable regular key, and no signer list (multisig can still sign for it).
    const signerLists = info.signer_lists ?? a.signer_lists ?? [];
    const blackholed = Boolean(flags & LSF.disableMaster) && (!a.RegularKey || BLACKHOLES.has(a.RegularKey)) && signerLists.length === 0;
    if (blackholed) add("ISSUER_BLACKHOLED", "info");
    else add("MINT_AUTHORITY_ACTIVE", power);
    const feePct = Number(a.TransferRate) > 1_000_000_000 ? pct1(Number(a.TransferRate) / 1e7 - 100) : 0;
    if (feePct >= HIGH_TRANSFER_FEE_PCT) add("HIGH_TRANSFER_FEE", "orange", { feePct });
    else if (feePct > 0) add("TRANSFER_FEE", trusted ? "info" : "orange", { feePct });
    if (trusted) add("ISSUER_IS_RIPPLE", "info");
  }
  marketReasons(market, add, { trusted });
  // Jev's second opinion on the name (src/jev.js), as for EVM and Solana: "RLUSD2" or "USDC" from some issuer.
  if (!trusted && !reasons.some((r) => r.code === "TOKEN_IMPERSONATION")) {
    const name = currencyName(currency);
    const ai = await secondOpinion({ chainId: "xrpl", tokens: [{ address: `${name}.${issuer}`, symbol: name, name: market?.name ?? undefined }] }).catch(() => ({ reasons: [], sources: [] }));
    for (const r of ai.reasons) add(r.code, r.severity, r.details);
    sources.push(...ai.sources);
  }
  const order = { red: 0, orange: 1, info: 2 };
  reasons.sort((x, y) => order[x.severity] - order[y.severity]);
  const { verdict, grade } = gradeOf(reasons);
  return {
    version: "1",
    verdict,
    grade,
    one_liner: oneLiner({ grade, reasons, market }),
    reasons,
    token: { chain: "xrpl", address, currency: currencyName(currency), issuer, name: market?.name ?? null, symbol: market?.symbol ?? currencyName(currency) },
    market,
    sources,
    checkedAt: new Date(now).toISOString(),
    disclaimer: "Automated on-chain and market checks, not financial advice. Green means no known red flags, not that the token will hold its value.",
  };
}

// Known stablecoins on Algorand mainnet: their issuers keep clawback and freeze on purpose (context, not warnings).
const ALGORAND_STABLECOINS = { 31566704: { symbol: "USDC", issuer: "Circle" }, 312769: { symbol: "USDt", issuer: "Tether" } };
const ALGORAND_INDEXER = process.env.ALGORAND_INDEXER_URL || "https://mainnet-idx.algonode.cloud";
const INDEXER_TIMEOUT_MS = 6000; // the public indexer answers in ~0.5 s, sometimes in 4–5
const letters = (s) => String(s ?? "").replace(/[^a-z]/gi, "").toUpperCase();

// An Algorand asset (ASA): what its control addresses allow (clawback takes tokens out of any account, freeze stops
// them, default-frozen holdings need the freeze address to release them), whether it pretends to be USDC, USDt or
// ALGO, who holds it and its DEX market. Supply is fixed at creation: there is no minting; the reserve holds what
// isn't in circulation, so it is left out of the holder concentration, as are the DEX pool accounts.
async function algorandTokenVerdict({ address }, now, { fetchImpl = globalThis.fetch } = {}) {
  const { reasons, add } = reasonCollector();
  const sources = ["algod", "dexscreener"];
  const net = ALGORAND_NETWORKS["wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8="];
  const id = Number(address);
  const get = async (url, source, timeoutMs = FETCH_TIMEOUT_MS) => {
    let res;
    try { res = await fetchImpl(url, { headers: nodeHeaders({ accept: "application/json" }), signal: AbortSignal.timeout(timeoutMs) }); } catch (err) { throw new UpstreamError(`${source} unreachable (${err.name})`); }
    if (res.status === 404) return null;
    if (!res.ok) throw new UpstreamError(nodeHttpError(source, res.status));
    return res.json();
  };
  const [asset, pairs] = await Promise.all([
    cached(`algo-asset:${address}`, () => get(`${net.api}/v2/assets/${address}`, "Algorand node")),
    getMarket("algorand", address).catch(() => []),
  ]);
  const market = summarizeMarket(pairs, "algorand", address, now);
  const stable = ALGORAND_STABLECOINS[id];
  const token = { chain: "algorand", address, name: null, symbol: null };
  if (!asset?.params) {
    add("TOKEN_NOT_FOUND", "red", { assetId: id });
  } else {
    const p = asset.params;
    Object.assign(token, { name: p.name ?? null, symbol: p["unit-name"] ?? null, decimals: p.decimals, creator: p.creator, ...(p.url && { url: p.url }) });
    const power = stable ? "info" : "orange";
    const names = [letters(p["unit-name"]), letters(p.name)];
    if (!stable && names.some((n) => ["USDC", "USDT", "USD"].includes(n))) add("TOKEN_IMPERSONATION", "red", { realToken: "USDC 31566704 or USDt 312769", unitName: p["unit-name"], name: p.name });
    else if (names.some((n) => n === "ALGO")) add("TOKEN_IMPERSONATION", "orange", { imitates: "ALGO, the native coin (not an asset)", unitName: p["unit-name"], name: p.name });
    const set = (a) => (a && a !== ALGORAND_ZERO ? a : null); // algod leaves a cleared address out, the indexer writes the zero address
    if (set(p.clawback)) add("CLAWBACK_ENABLED", power, { clawback: p.clawback });
    if (p["default-frozen"]) add("PERMISSIONED_TOKEN", power, { standard: "algorand-default-frozen", freeze: set(p.freeze) });
    else if (set(p.freeze)) add("FREEZE_AUTHORITY_ACTIVE", "info", { freeze: p.freeze });
    if (!set(p.manager) && !set(p.clawback) && !set(p.freeze)) add("ISSUER_RENOUNCED", "info");
    if (stable) add("KNOWN_STABLECOIN", "info", stable);

    // Age and holders from the indexer, in parallel; missing indexer data is reported and skipped.
    const indexer = (path) => get(`${ALGORAND_INDEXER}${path}`, "Algorand indexer", INDEXER_TIMEOUT_MS);
    const down = (err) => add("INDEXER_UNAVAILABLE", "info", { message: String(err.message).slice(0, 120) });
    const age = (async () => {
      const info = await cached(`algo-asset-idx:${address}`, () => indexer(`/v2/assets/${address}?include-all=true`));
      const round = info?.asset?.["created-at-round"];
      const block = round ? await cached(`algo-block:${round}`, () => indexer(`/v2/blocks/${round}?header-only=true`)) : null;
      if (!block?.timestamp) return;
      token.createdAt = new Date(block.timestamp * 1000).toISOString();
      const ageSeconds = Math.max(0, Math.floor(now / 1000 - block.timestamp));
      if (ageSeconds < NEW_TOKEN_SECONDS) add("NEW_TOKEN", "orange", { ageSeconds, since: "asset created" }); // one NEW_TOKEN, also when the market is new
    })().catch(down);
    const holders = (async () => {
      if (stable) return;
      const reserveHolding = set(p.reserve) ? await get(`${net.api}/v2/accounts/${p.reserve}/assets/${address}`, "Algorand node").catch(() => null) : null;
      const circulating = Number(p.total) - Number(reserveHolding?.["asset-holding"]?.amount ?? 0);
      if (!(circulating > 0)) return;
      const pools = new Set(pairs.map((x) => x?.pairAddress).filter(Boolean));
      const list = await indexer(`/v2/assets/${address}/balances?currency-greater-than=${Math.floor(circulating * 0.01)}&limit=100`);
      const rows = (list?.balances ?? []).filter((x) => !x.deleted).map((x) => ({ address: x.address, pct: (Number(x.amount) / circulating) * 100, excluded: x.address === p.reserve || pools.has(x.address) }));
      holderReasons(concentration(rows), add);
    })().catch(down);
    await Promise.all([age, holders]);
    if (!reasons.some((r) => r.code === "INDEXER_UNAVAILABLE")) sources.push("algorand-indexer");
  }
  marketReasons(market, add, { trusted: Boolean(stable) });
  if (!stable && asset?.params && !reasons.some((r) => r.code === "TOKEN_IMPERSONATION")) {
    const ai = await secondOpinion({ chainId: "algorand", tokens: [{ address, symbol: token.symbol ?? undefined, name: token.name ?? undefined }] }).catch(() => ({ reasons: [], sources: [] }));
    for (const r of ai.reasons) add(r.code, r.severity, r.details);
    sources.push(...ai.sources);
  }
  const order = { red: 0, orange: 1, info: 2 };
  reasons.sort((x, y) => order[x.severity] - order[y.severity]);
  const { verdict, grade } = gradeOf(reasons);
  return {
    version: "1",
    verdict,
    grade,
    one_liner: oneLiner({ grade, reasons, market }),
    reasons,
    token,
    market,
    sources,
    checkedAt: new Date(now).toISOString(),
    disclaimer: "Automated on-chain and market checks, not financial advice. Green means no known red flags, not that the token will hold its value.",
  };
}

export async function tokenVerdict(request, now = Date.now(), opts = {}) {
  if (request.chain === "xrpl") return xrplTokenVerdict(request, now, opts);
  if (request.chain === "algorand") return algorandTokenVerdict(request, now, opts);
  const { chain, address } = request;
  const { reasons, add } = reasonCollector();
  const sources = ["goplus", "dexscreener"];
  let partial = false;
  let market;
  let permissionedInfo = null;
  let controllersInfo = null;
  // Asked at the start, alongside the other sources; awaited at the end. The free verdict-only checks pass
  // toll: false: they show none of it, so they don't spend Toll's daily count or wait for it.
  const tollAsk = TOLL_CHAINS[chain] && opts.toll !== false ? tollCheck(chain, address, opts.toll || {}) : null;

  if (chain === "solana") {
    const [sec, rug, pairs] = await Promise.all([getSolanaSecurity(address), getRugcheck(address), getMarket(chain, address)]);
    market = summarizeMarket(pairs, chain, address, now);
    partial = sec.partial;
    if (rug && !rug.error) sources.push("rugcheck");
    // Frozen by default and a program as freeze authority: a permissioned token.
    // Only asked when GoPlus reports a freeze authority (or knows nothing), and not
    // for trust-list tokens such as USDC.
    const ask = !sec.data || (statusOn(sec.data.freezable) && !flag(sec.data.trusted_token));
    const permissioned = ask ? await permissionedToken(address) : null;
    if (permissioned?.standard) { sources.push("chain"); permissionedInfo = permissioned; }
    if (permissioned?.error) add("PERMISSION_CHECK_UNAVAILABLE", "info", { message: permissioned.error });
    const { holders, escrowPct } = await withoutLaunchEscrows(solanaHolders(sec.data, rug));
    if (escrowPct && !sources.includes("chain")) sources.push("chain");
    solanaReasons({ sec: sec.data, rug, market, permissioned, holders, escrowPct }, add);
  } else {
    const { chainId } = TOKEN_CHAINS[chain];
    const marketData = Boolean(TOKEN_CHAINS[chain].dexscreener);
    if (!marketData) sources.splice(sources.indexOf("dexscreener"), 1);
    const [sec, pairs] = await Promise.all([getTokenSecurity(chainId, address), marketData ? getMarket(chain, address) : []]);
    market = summarizeMarket(pairs, chain, address, now);
    partial = sec.partial;
    const owner = ownerOf(sec.data);
    const [controls, controllers] = await Promise.all([
      needsControlCheck(sec.data) ? issuerControls(chainId, address) : null,
      needsControllerCheck(sec.data, owner) ? tokenControllers(chainId, address, { ownerHint: owner }) : null,
    ]);
    if (controls || controllers) sources.push("chain");
    if (controllers?.holders.length) controllersInfo = controllers;
    // No contract at the address (the zero address, a plain wallet, a typo) is not a token at all: DexScreener
    // still lists "pairs" for the zero address (native-coin pools), so the market data alone would look fine.
    const noContract = /^0x0{40}$/.test(address) || (!sec.data && await getCode(chainId, address).then((c) => c === "0x", () => false));
    if (noContract) { add("NOT_A_TOKEN", "red"); sources.push("chain"); }
    else evmReasons({ sec: sec.data, market, controls, controllers, official: isOfficialToken(chainId, address), marketData }, add);
  }

  // Jev's second opinion on the name (src/jev.js): only when the token isn't already flagged as a copy.
  // Adds orange at most, never makes a token green.
  if (!reasons.some((r) => r.code === "TOKEN_IMPERSONATION") && (market?.symbol || market?.name)) {
    const ai = await secondOpinion({
      chainId: chain === "solana" ? "solana" : TOKEN_CHAINS[chain].chainId,
      tokens: [{ address, symbol: market?.symbol ?? undefined, name: market?.name ?? undefined }],
    }).catch(() => ({ reasons: [], sources: [] }));
    for (const r of ai.reasons) add(r.code, r.severity, r.details);
    sources.push(...ai.sources);
  }

  // Toll's launch facts: one info reason when Toll found something against the coin, the facts under `toll`.
  const toll = tollAsk ? await tollAsk : null;
  if (toll?.data) {
    sources.push("toll");
    const against = toll.data.findings.filter((f) => f.kind === "against").length;
    if (against) add("TOLL_FINDINGS", "info", { against, link: toll.data.link, source: "Toll" });
  }

  const order = { red: 0, orange: 1, info: 2 };
  reasons.sort((a, b) => order[a.severity] - order[b.severity]);
  const { verdict, grade } = gradeOf(reasons);
  return {
    version: "1",
    verdict,
    grade,
    one_liner: oneLiner({ grade, reasons, market }),
    reasons,
    token: { chain, address, name: market?.name ?? null, symbol: market?.symbol ?? null },
    market,
    ...(permissionedInfo && { permissioned: permissionedInfo }),
    ...(controllersInfo && { controllers: controllersInfo }),
    ...(toll?.data && { toll: toll.data }),
    ...(toll?.error && toll.error !== "off" && { toll: { source: "Toll", error: toll.error, ...(toll.link && { link: toll.link }) } }),
    ...(partial && { partial: true }),
    sources,
    checkedAt: new Date(now).toISOString(),
    disclaimer: "Automated on-chain and market checks, not financial advice. Green means no known red flags, not that the token will hold its value.",
  };
}

// ---------- routes ----------

// Mounted before the paywall: an invalid query gets a 400 instead of a price.
// A bare /v1/token (no chain, no address) is how catalogues and health monitors
// probe an x402 endpoint: it goes on to the paywall and gets the 402 challenge.
// Paying without a query still ends in a 400, and a 400 is never settled.
export function validateTokenQuery(req, res, next) {
  if (req.method !== "GET" || req.path !== "/v1/token") return next();
  if (req.query?.chain === undefined && req.query?.address === undefined) return next();
  try {
    req.tokenRequest = parseTokenRequest(req.query);
    next();
  } catch (err) {
    res.status(400).json({ error: "invalid_request", message: err.message, verdict: null });
  }
}

export function createTokenRouter() {
  const router = express.Router();
  router.get("/v1/token", async (req, res) => {
    try {
      const result = await tokenVerdict(req.tokenRequest ?? parseTokenRequest(req.query));
      res.set("Cache-Control", "no-store").json(result);
    } catch (err) {
      const status = err.status ?? 500;
      if (status >= 500) console.error("[token-verdict]", err);
      res.status(status).json({
        error: status === 400 ? "invalid_request" : status === 503 ? "upstream_unavailable" : "internal_error",
        message: status === 500 ? "Internal error" : err.message,
        verdict: null,
      });
    }
  });
  return router;
}
