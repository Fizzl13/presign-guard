// USDC on Polygon, Arbitrum and Avalanche C-Chain as more ways to pay (the same as x402 Doctor and Fizzl Buy since
// 5 Nov 2026). Circle's USDC is @x402/evm's default asset on all three, so prices stay in dollars. Coinbase's
// facilitator settles a network where it lists it; PayAI settles the rest (it lists all three). When no facilitator
// lists one, it stays out of the 402 (src/facilitator-start.cjs).
// The payout is PAY_TO, the same plain wallet as on Base; <NAME>_PAY_TO (POLYGON_PAY_TO, ARBITRUM_PAY_TO,
// AVALANCHE_PAY_TO) overrides it, and <NAME>_PAY_TO=off turns that network off.

export const EXTRA_EVM = { POLYGON: "eip155:137", ARBITRUM: "eip155:42161", AVALANCHE: "eip155:43114" };
export const EXTRA_EVM_NAMES = { "eip155:137": "Polygon", "eip155:42161": "Arbitrum", "eip155:43114": "Avalanche", "eip155:42220": "Celo" };
export const EXTRA_EVM_FACILITATOR = "https://facilitator.payai.network";

// [{ network, payTo }] for the networks that are on (mainnet only: server.js passes [] elsewhere).
export function extraEvmConfig(env = process.env, payTo = env.PAY_TO) {
  return Object.entries(EXTRA_EVM).flatMap(([name, network]) => {
    const own = (env[`${name}_PAY_TO`] || "").trim();
    if (own === "off") return [];
    const to = own || (payTo || "").trim();
    return /^0x[0-9a-fA-F]{40}$/.test(to) ? [{ network, payTo: to }] : [];
  });
}

// The accept entries for one price: the same dollar price, in USDC.
export const extraEvmAccept = (extraEvm, price) =>
  (extraEvm ?? []).map(({ network, payTo }) => ({ scheme: "exact", price, network, payTo }));

// USDC on Celo (eip155:42220, Circle's USDC 0xcebA…118C, x402's default asset there, so prices stay in dollars),
// settled by Celo's own facilitator (api.x402.celo.org): /verify is open, /settle needs our account's API key
// (CELO_X402_API_KEY, sent as X-API-Key to that facilitator only; 100 free settles, then gas at cost + 0.3%). Offered
// only with that key, mainnet only; USDC alone here (USD₮ would add a second entry to every route's 402, and this
// service's 402 headers are already large). The payout is PAY_TO; CELO_PAY_TO overrides it, CELO_PAY_TO=off turns
// Celo off. It rides with the extra EVM networks in the routes, but has its own facilitator.
import { HTTPFacilitatorClient as CeloFacilitatorClient } from "@x402/core/server";

export const CELO_NETWORK = "eip155:42220";
export const CELO_FACILITATOR = "https://api.x402.celo.org";

// { network, payTo }, or null when off or without the key.
export function celoConfig(env = process.env, payTo = env.PAY_TO) {
  const own = (env.CELO_PAY_TO || "").trim();
  if (own === "off" || !(env.CELO_X402_API_KEY || "").trim()) return null;
  const to = own || (payTo || "").trim();
  return /^0x[0-9a-fA-F]{40}$/.test(to) ? { network: CELO_NETWORK, payTo: to } : null;
}

// Celo's facilitator with our key, or null without the key or for a URL the key must not go to (https, or local).
export function celoFacilitator(env = process.env) {
  const key = (env.CELO_X402_API_KEY || "").trim();
  const url = (env.CELO_FACILITATOR_URL || "").trim() || CELO_FACILITATOR;
  if (!key) return null;
  if (!/^https:\/\/\S+$/.test(url) && !/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?(\/\S*)?$/.test(url)) return null;
  return new CeloFacilitatorClient({ url, createAuthHeaders: async () => { const h = { "X-API-Key": key }; return { verify: h, settle: h, supported: h }; } });
}
