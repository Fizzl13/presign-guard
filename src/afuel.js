// $AFUEL (AgentFuel, https://www.agentfuel.eu) as an extra way to pay, next to USDC on Solana.
//
// Every paid route that takes USDC on Solana gets a second Solana option: the same price in AFUEL, converted at the
// live AFUEL price with a discount (AFUEL_DISCOUNT_PCT, default 25). Same flow as api.agentfuel.eu, where AFUEL
// payments through PayAI settle (tested 7 Nov 2026).
//
// Off unless AFUEL_PAYMENTS=on: the Solana payout wallet needs an AFUEL token account first, or settlement fails.
// Price: Jupiter's price API, else the pump.fun bonding curve on-chain (in SOL, times the SOL price of Jupiter, else of Coinbase).
// Without a fresh price (older than 5 minutes) the AFUEL option is left out of the 402, and USDC stays as it was.
//
// Only the HTTP paywall offers AFUEL (withAfuel on its routes, attach on its resource server); the MCP tools keep
// their fixed accepts[].

import { address, getAddressEncoder, getProgramDerivedAddress } from "@solana/kit";

export const AFUEL_MINT = "8Qj1i5Q8DJ1HJW2rEpdzED47jNi2f5XvaqwykqQQpump";
export const AFUEL_DECIMALS = 6;
const SOL_MINT = "So11111111111111111111111111111111111111112";
const PUMP_PROGRAM = "6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P";
const REFRESH_MS = 60_000;
const MAX_AGE_MS = 5 * 60_000;
const QUOTE_MS = 10 * 60_000; // the 402 gives a buyer 5 minutes; twice that leaves room for asking again
const BACKOFF_MAX_MS = 10 * 60_000;
const PRICE_TIMEOUT_MS = 3_000; // a buyer can be waiting for the 402
/** Marks the AFUEL options, so attach() can leave them out while there is no price. */
const AFUEL_OPTION = Symbol.for("fizzl.afuel-option");

/** SOL per whole token from a pump.fun bonding curve account, or null once the curve is complete. */
export function curvePriceSol(data, tokenDecimals = AFUEL_DECIMALS) {
  if (data.length < 49) return null;
  const vTok = data.readBigUInt64LE(8);
  const vSol = data.readBigUInt64LE(16);
  if (data.readUInt8(48) === 1 || vTok === 0n) return null;
  return Number(vSol) / 1e9 / (Number(vTok) / 10 ** tokenDecimals);
}

/** "$0.01" -> 0.01; null for anything that is not a plain dollar price. */
export function usdOf(price) {
  const m = /^\$(\d+(?:\.\d+)?)$/.exec(String(price ?? "").trim());
  return m ? Number(m[1]) : null;
}

/** True when the request asks to pay in AFUEL: header X-Pay-With: AFUEL or query ?payWith=afuel. */
/** The longest resource.description Coinbase's facilitator (CDP) accepts in a payment. */
const DESCRIPTION_MAX = 500;

function asksForAfuel(context) {
  const adapter = context?.adapter;
  const values = [adapter?.getHeader?.("x-pay-with"), adapter?.getQueryParam?.("payWith")];
  return values.some((v) => String(Array.isArray(v) ? v[0] : (v ?? "")).trim().toLowerCase() === "afuel");
}

/** The amount of AFUEL that the payment in this request names (x402 v2), or null. */
function paidAmount(context, mint) {
  const header = context?.adapter?.getHeader?.("payment-signature");
  if (!header) return null;
  try {
    const { asset, amount } = JSON.parse(Buffer.from(String(Array.isArray(header) ? header[0] : header), "base64").toString("utf8")).accepted;
    return asset === mint && typeof amount === "string" ? amount : null;
  } catch { return null; }
}

/** AFUEL base units for a dollar price at a given AFUEL price in USD, after the discount; at least 1. */
export function afuelAmount(usd, afuelUsd, discountPct) {
  const discounted = (usd * (100 - discountPct)) / 100;
  return BigInt(Math.max(1, Math.ceil((discounted / afuelUsd) * 10 ** AFUEL_DECIMALS))).toString();
}

export function createAfuel({ env = process.env, fetchImpl = globalThis.fetch, now = () => Date.now(), priceTimeoutMs = PRICE_TIMEOUT_MS } = {}) {
  const enabled = env.AFUEL_PAYMENTS === "on";
  const mint = env.AFUEL_MINT?.trim() || AFUEL_MINT;
  const discountPct = Math.min(90, Math.max(0, Number(env.AFUEL_DISCOUNT_PCT ?? 25) || 0));
  const rpcUrl = env.SOLANA_RPC_URL || "https://api.mainnet-beta.solana.com";
  // A fixed price for tests or emergencies: AFUEL_USD_PRICE=0.00002 overrides the live price.
  const fixedUsd = Number(env.AFUEL_USD_PRICE) > 0 ? Number(env.AFUEL_USD_PRICE) : 0;
  let cache = null; // { at, usd, source }
  let inflight = null;
  // After a failed refresh (e.g. the public RPC or Jupiter answering 429), wait before trying again: 1 minute, then
  // doubling up to 10 minutes. Without this every paid request started a new refresh while the cache was stale, a
  // retry storm (three RPC calls each at the time, now one) that kept the shared public RPC rate-limited (20 Dec 2026:
  // 100+ 429s an hour on x402 Doctor, which has the same code).
  const refreshing = backoff();
  // Jupiter waits on its own: while it refuses, Coinbase's SOL price keeps AFUEL on offer. (31 Dec 2026: Jupiter's keyless API
  // answered 429 again and again, and AFUEL dropped out of the 402 for a quarter of an hour at a time.)
  const jupiter = backoff();

  function backoff() {
    let failures = 0;
    let failedAt = 0;
    return {
      waiting: () => failures > 0 && now() - failedAt < Math.min(BACKOFF_MAX_MS, REFRESH_MS * 2 ** (failures - 1)),
      failed: () => { failedAt = now(); return ++failures; },
      worked: () => { failures = 0; },
    };
  }

  async function rpc(method, params) {
    const res = await fetchImpl(rpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      signal: AbortSignal.timeout(5_000),
    });
    if (!res.ok) throw new Error(`Solana RPC HTTP ${res.status}`);
    const body = await res.json();
    if (body.error) throw new Error(`Solana RPC ${body.error.message ?? "error"}`);
    return body.result;
  }

  async function jupiterPrices(ids) {
    const headers = env.JUPITER_API_KEY ? { "x-api-key": env.JUPITER_API_KEY } : {};
    const res = await fetchImpl(`https://api.jup.ag/price/v3?ids=${ids.join(",")}`, { headers, signal: AbortSignal.timeout(priceTimeoutMs) });
    if (!res.ok) throw new Error(`Jupiter price API HTTP ${res.status}`);
    const body = await res.json();
    const out = {};
    for (const id of ids) {
      const p = body?.[id]?.usdPrice;
      if (typeof p === "number" && p > 0) out[id] = p;
    }
    return out;
  }

  /** What one SOL costs in USD at Coinbase: a public price, no key. */
  async function coinbaseSolUsd() {
    const res = await fetchImpl("https://api.coinbase.com/v2/prices/SOL-USD/spot", { signal: AbortSignal.timeout(priceTimeoutMs) });
    if (!res.ok) throw new Error(`Coinbase price API HTTP ${res.status}`);
    const { base, currency, amount } = (await res.json())?.data ?? {};
    const usd = typeof amount === "string" ? Number(amount) : NaN;
    if (base !== "SOL" || currency !== "USD" || !(usd >= 1 && usd <= 100_000)) throw new Error("Coinbase price API: no SOL price");
    return usd;
  }

  // The curve's address follows from the mint, so one plain account read is enough. (Until 31 Dec 2026 it was looked up
  // through getTokenLargestAccounts, a call the public RPC refuses with 429 every time: AFUEL was not offered for days.)
  async function curvePrice() {
    const [curve] = await getProgramDerivedAddress({ programAddress: address(PUMP_PROGRAM), seeds: ["bonding-curve", getAddressEncoder().encode(address(mint))] });
    const acct = (await rpc("getAccountInfo", [curve, { encoding: "base64" }]))?.value;
    return acct?.owner === PUMP_PROGRAM ? curvePriceSol(Buffer.from(acct.data[0], "base64")) : null;
  }

  async function refresh() {
    const reasons = [];
    const noted = (err) => { reasons.push(err.message); return null; };
    let curve; // read once, whoever gives the SOL price
    const inSol = () => (curve ??= curvePrice().then((sol) => sol || noted(new Error("no price from the bonding curve")), noted));
    const times = (sol, solUsd, solPriceFrom) => (sol && solUsd ? { usd: sol * solUsd, source: "bonding-curve", solPriceFrom } : null);

    async function throughJupiter() {
      let prices;
      try {
        prices = await jupiterPrices([mint, SOL_MINT]);
        jupiter.worked();
      } catch (err) {
        jupiter.failed();
        return noted(err);
      }
      if (prices[mint]) return { usd: prices[mint], source: "jupiter" };
      return prices[SOL_MINT] ? times(await inSol(), prices[SOL_MINT], "jupiter") : noted(new Error("no price from Jupiter"));
    }
    async function throughCoinbase() {
      if (curve && !(await curve)) return null;
      const [sol, solUsd] = await Promise.all([inSol(), coinbaseSolUsd().catch(noted)]);
      return times(sol, solUsd, "coinbase");
    }

    // Jupiter is left alone while it waits, unless there is no price without it.
    const later = jupiter.waiting();
    const price = (later ? null : await throughJupiter()) ?? (await throughCoinbase()) ?? (later ? await throughJupiter() : null);
    if (price) return fresh(price);
    // Logged on the first failure and then every 10th, not on each retry.
    const failures = refreshing.failed();
    if (failures === 1 || failures % 10 === 0) console.error(`AFUEL price refresh failed (${failures} in a row):`, reasons.join("; "));
  }

  function fresh(price) {
    cache = { at: now(), ...price };
    refreshing.worked();
  }

  /** Refreshes the cached price when it is older than a minute. Never throws. */
  async function ensurePrice() {
    if (!enabled || fixedUsd) return;
    if (cache && now() - cache.at < REFRESH_MS) return;
    if (refreshing.waiting()) return;
    inflight ??= refresh().finally(() => { inflight = null; });
    await inflight;
  }

  /** AFUEL in USD, or null without a fresh price. */
  function usdPrice() {
    if (fixedUsd) return fixedUsd;
    return cache && now() - cache.at <= MAX_AGE_MS ? cache.usd : null;
  }

  /** The x402 price of a dollar amount in AFUEL ({ asset, amount }), or null without a fresh price. */
  async function priceFor(usd) {
    await ensurePrice();
    const p = usdPrice();
    return p ? { asset: mint, amount: afuelAmount(usd, p, discountPct) } : null;
  }

  // The price moves every minute, and a payment has to name the amount of one of the options exactly. So what a 402 asked stays
  // good for QUOTE_MS: for a buyer who signs slowly, and for one who paid, heard nothing and comes back with the same payment.
  // Kept in memory: after a restart that buyer gets a new 402.
  const quotes = new Map(); // "usd amount" -> until when
  function quote(usd, { amount }) {
    const at = now();
    for (const [key, until] of quotes) if (until <= at) quotes.delete(key);
    quotes.set(`${usd} ${amount}`, at + QUOTE_MS);
  }
  /** What this request has to pay: the amount its payment names, when a 402 asked that lately for the same dollar price. */
  async function offerFor(usd, named) {
    if (named && quotes.get(`${usd} ${named}`) > now()) return { asset: mint, amount: named };
    const price = await priceFor(usd);
    if (price) quote(usd, price);
    return price;
  }

  /** The AFUEL option next to a USDC-on-Solana option, or null when that option has no plain dollar price. */
  function optionFor(solanaOption) {
    const usd = usdOf(solanaOption.price);
    if (usd === null) return null;
    return {
      scheme: "exact",
      network: solanaOption.network,
      payTo: solanaOption.payTo,
      price: async () => {
        const price = await priceFor(usd);
        if (!price) throw new Error("no fresh AFUEL price");
        return price;
      },
      [AFUEL_OPTION]: (named) => offerFor(usd, named),
    };
  }

  /** Routes config with an AFUEL option after every USDC-on-Solana option. Unchanged when AFUEL payments are off. */
  function withAfuel(routes) {
    if (!enabled) return routes;
    return Object.fromEntries(Object.entries(routes).map(([key, route]) => {
      if (!Array.isArray(route?.accepts)) return [key, route];
      const accepts = route.accepts.flatMap((a) => {
        const extra = String(a?.network).startsWith("solana:") && a.scheme === "exact" ? optionFor(a) : null;
        return extra ? [a, extra] : [a];
      });
      return [key, { ...route, accepts }];
    }));
  }

  // x402 builds accepts[] from every option and fails the whole 402 when one price can't be resolved; this
  // leaves the AFUEL options out (USDC stays) while there is no fresh AFUEL price.
  //
  // Most x402 clients pay with the first option they support without checking which asset they hold, so AFUEL is
  // never first by default: a USDC-only agent would try AFUEL and fail. A caller that asks for it (X-Pay-With: AFUEL
  // or ?payWith=afuel) gets the AFUEL options first. Every 402 that offers AFUEL says how, and where to buy it.
  function attach(resourceServer) {
    if (!enabled) return resourceServer;
    const build = resourceServer.buildPaymentRequirementsFromOptions.bind(resourceServer);
    resourceServer.buildPaymentRequirementsFromOptions = async (options, context) => {
      const kept = [];
      const afuelFirst = [];
      const wantsAfuel = asksForAfuel(context);
      const named = paidAmount(context, mint);
      for (const option of options) {
        if (!option?.[AFUEL_OPTION]) { kept.push(option); continue; }
        const price = await option[AFUEL_OPTION](named).catch(() => null); // whatever is wrong with AFUEL, USDC stays
        if (price) (wantsAfuel ? afuelFirst : kept).push({ scheme: option.scheme, network: option.network, payTo: option.payTo, price });
      }
      return build([...afuelFirst, ...kept], context);
    };
    const respond = resourceServer.createPaymentRequiredResponse?.bind(resourceServer);
    if (respond) {
      resourceServer.createPaymentRequiredResponse = async (...args) => {
        const response = await respond(...args);
        if (response?.resource && (response.accepts ?? []).some((a) => a?.asset === mint)) {
          response.resource = { ...response.resource, description: withHint(response.resource.description) };
        }
        return response;
      };
    }
    return resourceServer;
  }

  /** Where to buy AFUEL. */
  const buyUrl = `https://pump.fun/coin/${mint}`;

  /** The resource description plus how to pay in AFUEL and where to buy it. */
  // Within the 500 characters Coinbase's facilitator (CDP) takes in a payment's resource.description: over it, CDP refuses
  // the payment at verify ("must match one of [x402V2PaymentPayload ...]", HTTP 400) and the buyer gets a second 402.
  // On 2-3 Dec 2026 the full hint did that to every Base payment to x402 Doctor (x402-doctor#703); /v1/check here was
  // 635 characters. The full hint where it fits, else the short one without the buy link, else none.
  function withHint(description) {
    const base = String(description ?? "").trim();
    const hints = [
      `Pay in AFUEL for ${discountPct}% off: send X-Pay-With: AFUEL to get it as the first option. Buy AFUEL at ${buyUrl}`,
      `Pay in AFUEL for ${discountPct}% off: send X-Pay-With: AFUEL.`,
    ];
    for (const hint of hints) {
      const text = base ? `${base.replace(/[.\s]+$/, "")}. ${hint}` : hint;
      if ([...text].length <= DESCRIPTION_MAX) return text;
    }
    return base || hints[1];
  }

  return {
    enabled,
    mint,
    discountPct,
    withAfuel,
    attach,
    withHint,
    buyUrl,
    ensurePrice,
    usdPrice,
    priceFor,
    // fresh: there is a price of at most five minutes old, so a 402 can offer AFUEL. Asking also starts a refresh when it is due:
    // else a service without paid requests for a while would look as if it had no price.
    status: () => {
      if (!enabled) return { on: false };
      ensurePrice().catch(() => {});
      const out = { on: true, mint, discountPct, fresh: Boolean(usdPrice()) };
      if (fixedUsd) return { ...out, usd: fixedUsd, source: "fixed" };
      if (!cache) return { ...out, usd: null };
      return { ...out, usd: cache.usd, source: cache.source, ...(cache.solPriceFrom ? { solPriceFrom: cache.solPriceFrom } : {}), ageMs: now() - cache.at };
    },
    setPriceForTest: (usd) => { cache = usd === null ? null : { at: now(), usd, source: "test" }; },
  };
}
