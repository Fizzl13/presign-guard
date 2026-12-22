// Sites named like a well-known crypto site without being it: uniswap-claim.xyz, 0pensea.so, metamask.io.login-app.com.
// Code rules only, no lookups. A hit is orange, never red: a fan site or a local branch can be named this way too.
//
// Measured on 22 Dec 2026: 12,200 of the 119,500 hosts on MetaMask's blocklist, and of the sites of 3,900 DefiLlama
// protocols only www.eigenlayer.magpiexyz.io.

import { domainToUnicode } from "node:url";
import { parse } from "tldts";

// name → its own sites, the first one named in the answer. Only names that aren't ordinary words: a "phantom", "kraken"
// or "curve" in a domain says nothing. typo: false where another real site is one letter away (btcscan.org). word: true
// for a name that is also a word: then only with a hyphen or a wallet word (trezor-app.io, trezorsuite.net, not trezor.gov.rs).
const BRANDS = {
  uniswap: ["uniswap.org", "uniswap.github.io", "uniswapfoundation.org"],
  metamask: ["metamask.io", "metamask.com", "metamask.tools", "metamask.github.io", "metamask.app.link"],
  opensea: ["opensea.io", "opensea.com", "opensea.pro", "opensea.foundation"],
  etherscan: ["etherscan.io", "etherscan.com"],
  basescan: { sites: ["basescan.org"], typo: false },
  bscscan: { sites: ["bscscan.com"], typo: false },
  polygonscan: ["polygonscan.com"],
  arbiscan: { sites: ["arbiscan.io"], typo: false },
  solscan: { sites: ["solscan.io"], typo: false },
  pancakeswap: ["pancakeswap.finance", "pancakeswap.com", "pancakeswap.info"],
  sushiswap: ["sushi.com", "sushiswap.org", "sushiswap.fi"],
  raydium: ["raydium.io"],
  hyperliquid: ["hyperliquid.xyz", "hyperliquid-testnet.xyz", "hyperliquid.gitbook.io"],
  polymarket: ["polymarket.com", "polymarket.us", "polymarketexchange.com"],
  eigenlayer: ["eigenlayer.xyz"],
  walletconnect: ["walletconnect.com", "walletconnect.org", "walletconnect.network", "walletconnect.foundation", "walletconnect.github.io"],
  trustwallet: ["trustwallet.com"],
  myetherwallet: ["myetherwallet.com"],
  solflare: ["solflare.com"],
  trezor: { sites: ["trezor.io"], word: true }, // "safe" or "treasury" in several Slavic languages
  coinbase: ["coinbase.com", "coinbase.github.io"],
  binance: ["binance.com", "binance.us", "binance.org", "binance.info", "binance.vision", "binance.tr", "binance.th", "binance.bh", "binance.me", "binance.kz", "binance.cloud", "binancefuture.com", "trbinance.com"],
  bybit: ["bybit.com", "bybit.eu", "bybit.tr", "bybit.kz", "bybit.ae", "bybit.id", "bybit.nl", "bybit.global", "bybitgeorgia.ge", "bybitglobal.com", "bybit-exchange.github.io"],
  kucoin: ["kucoin.com", "kucoin.eu", "kucoin.th"],
  magiceden: ["magiceden.io", "magiceden.us", "magiceden.dev"],
  dexscreener: ["dexscreener.com"],
  defillama: ["defillama.com", "llama.fi"],
  debank: ["debank.com"],
  coingecko: ["coingecko.com"],
  coinmarketcap: ["coinmarketcap.com"],
};
// Real names that contain one of the above or are one letter away from it.
const ORDINARY = /^(finance|radium|coinmarketcal|solscanner)$|opensearch|openseamap|^debanking/;
// Shorter names: one letter off is too often another word, and only the start of a part counts (bybit-login, not builtbybit).
const LONG_NAME = 7;

const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
// Digits and letters of other scripts that read as a Latin letter.
const LOOKS_LIKE = {
  0: "o", 1: "l", 3: "e", 4: "a", 5: "s", 7: "t", а: "a", с: "c", ԁ: "d", е: "e", һ: "h", і: "i", ı: "i", ј: "j", к: "k", ӏ: "l", ł: "l", м: "m",
  п: "n", ո: "n", о: "o", р: "p", ѕ: "s", т: "t", ѵ: "v", ԝ: "w", х: "x", у: "y", α: "a", ε: "e", ι: "i", κ: "k", ν: "v", ο: "o", ρ: "p", τ: "t", υ: "u", χ: "x",
};
// The name as it reads: accents off, look-alike characters replaced, rn → m, and i and l the same.
const reads = (s) => [...s.normalize("NFKD").replace(/\p{M}/gu, "")].map((c) => LOOKS_LIKE[c] ?? c).join("")
  .replace(/rn/g, "m").replace(/vv/g, "w").replace(/i/g, "l");

const WALLET_WORDS = ["suite", "wallet", "bridge", "login", "start", "connect", "hardware", "live"].map(reads).join("|");
const RULES = Object.entries(BRANDS).map(([name, v]) => {
  const { sites, typo = true, word = false } = Array.isArray(v) ? { sites: v } : v;
  const read = reads(name).split("").join("-?");
  const own = sites.filter((s) => s.startsWith(name)).map(escapeRe).join("|"); // not sushi.com: sushi.com.au is a restaurant
  return {
    name, sites, word,
    reads: new RegExp(word ? `(^|-)${read}(-|${WALLET_WORDS})|-${read}$` : name.length < LONG_NAME ? `(^|-)${read}` : read),
    exact: new RegExp(`^${read}$`),
    typo: typo && name.length >= LONG_NAME,
    siteInside: new RegExp(`(^|[.-])(${own})[.-]`),
  };
});

// One letter added, left out, changed or swapped with its neighbour.
function oneOff(a, b) {
  if (Math.abs(a.length - b.length) > 1 || a === b) return false;
  let i = 0;
  while (i < a.length && a[i] === b[i]) i++;
  if (a.length > b.length) return a.slice(i + 1) === b.slice(i);
  if (a.length < b.length) return a.slice(i) === b.slice(i + 1);
  return a.slice(i + 1) === b.slice(i + 1) || (a[i] === b[i + 1] && a[i + 1] === b[i] && a.slice(i + 2) === b.slice(i + 2));
}

const under = (host, site) => host === site || host.endsWith(`.${site}`);

const shown = (label) => domainToUnicode(label) || label;

// host: from originHost(). { lookalikeOf: the real site, match: "name" | "subdomain" | "site_inside" | "typo" } or null.
export function siteLookalike(host) {
  host = host.toLowerCase().replace(/\.+$/, "");
  if (RULES.some((r) => r.sites.some((s) => under(host, s)))) return null;
  for (const r of RULES) if (r.siteInside.test(host)) return { lookalikeOf: r.sites[0], match: "site_inside" };
  const inside = !DAPP_DOMAINS.some((s) => under(host, s)) && GLUED.find((g) => g.inside.test(host));
  if (inside) return { lookalikeOf: inside.site, match: "site_inside" };
  // The part somebody chose: "uniswap-claim" of uniswap-claim.xyz, of app.uniswap-claim.co.uk and of uniswap-claim.vercel.app.
  // Under eth.limo each name is a suffix of its own on the list, so the first part of the suffix is looked at as well.
  const site = parse(host, { allowPrivateDomains: true, validateHostname: false });
  const chosen = [site.domainWithoutSuffix, site.isPrivate ? site.publicSuffix.split(".")[0] : null].filter(Boolean).map(shown);
  for (const label of chosen) {
    const plain = label.replace(/-/g, "");
    if (ORDINARY.test(plain)) continue;
    const read = reads(label);
    for (const r of RULES) if (r.reads.test(read)) return { lookalikeOf: r.sites[0], match: "name" };
    for (const r of RULES) if (r.typo && oneOff(plain, r.name)) return { lookalikeOf: r.sites[0], match: "typo" };
  }
  // The bare name in front of somebody else's domain: metamask.login-app.com, www.coinbase.claim-rewards.com.
  const front = reads(shown(host.replace(/^(www|app)\./, "").split(".")[0]));
  const inFront = site.subdomain && RULES.find((r) => !r.word && r.exact.test(front));
  if (inFront) return { lookalikeOf: inFront.sites[0], match: "subdomain" };
  const glued = lookalikeOf(host);
  return glued && { lookalikeOf: glued, match: "name" };
}

// The dot of a dapp's domain turned into a hyphen or left out, also for names that are ordinary words: pump-fun.io,
// revoke-cash.app, app-uniswap-org.xyz. Also asked by the second opinion (src/jev.js). Returns the real site or null.
const DAPP_DOMAINS = [
  "uniswap.org", "opensea.io", "aave.com", "curve.fi", "jup.ag", "raydium.io", "pump.fun", "revoke.cash", "lido.fi", "blur.io",
  "magiceden.io", "1inch.io", "cow.fi", "ens.domains", "metamask.io", "phantom.app", "coinbase.com", "morpho.org",
  "aerodrome.finance", "pancakeswap.finance", "safe.global", "hyperliquid.xyz", "eigenlayer.xyz", "pendle.finance", "ether.fi",
  "across.to", "stargate.finance", "zora.co", "rabby.io", "kraken.com", "binance.com", "etherscan.io", "basescan.org", "dexscreener.com",
];
const GLUED = DAPP_DOMAINS.map((site) => {
  const [label, ...rest] = site.split(".");
  const tld = rest.join(".");
  return { site, inside: new RegExp(`(^|[.-])${escapeRe(site)}[.-]`), long: label.length + tld.length >= 5, re: new RegExp(`(^|[.-])${escapeRe(label)}-?${escapeRe(tld).replace(/\\\./g, "-?")}([.-]|$)`) };
});
export function lookalikeOf(origin) {
  const host = String(origin || "").toLowerCase().replace(/^[a-z]+:\/\//, "").split(/[/:?#]/)[0];
  if (!host) return null;
  if (DAPP_DOMAINS.some((site) => under(host, site))) return null;
  return GLUED.find((g) => g.long && g.re.test(host))?.site ?? null;
}
