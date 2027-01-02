import { presignPoppy } from "./src/poppy.js";
import { createPassVerifier, limitKeyOf } from "./src/fizzl-pass.js";
import { createVault, redisVault } from "./src/fizzl-vault.js";
import { partnerKeys } from "./src/partner-keys.js";
import { createRefusalRoutes, PATH as REFUSAL_PATH } from "./src/refusal.js";
import { createRefusalLog } from "./src/refusal-log.js";
import { createErrorReporter } from "./src/error-report.js";
import express from "express";
import http from "node:http";
import { securityHeaders } from "./src/security-headers.js";
import { servePayAgain } from "./src/pay-again.js";
import { securityTxtRoute } from "./src/security-txt.js";
import { headGuard } from "./src/head-guard.js";
import { nohumansClaim } from "./src/nohumans-claim.js";
import { fileURLToPath } from "node:url";
import { paymentMiddleware, x402ResourceServer } from "@x402/express";
import { onPublicHost } from "./src/public-host.js";
import { canonicalHost } from "./src/canonical-host.js";
import { bazaarAliases, PRESIGN_ALIASES } from "./src/bazaar-aliases.js";
import { ExactEvmScheme } from "@x402/evm/exact/server";
import { ExactSvmScheme } from "@x402/svm/exact/server";
import { HTTPFacilitatorClient } from "@x402/core/server";
import { ExactXrplScheme } from "@x402/xrpl/exact/server";
import { createXrplFacilitator, XRPL_NETWORK } from "./src/xrpl-facilitator.js";
import { ExactAvmScheme } from "@x402/avm/exact/server";
import { algorandConfig, ALGORAND_NETWORK, ALGORAND_FACILITATOR } from "./src/algorand.js";
import { ExactStellarScheme } from "@x402/stellar/exact/server";
import { stellarConfig, stellarFacilitator, STELLAR_NETWORK } from "./src/stellar.js";
import { ExactNearScheme } from "@x402/near/exact/server";
import { nearConfig, nearFacilitator, nearStatus, NEAR_NETWORK } from "./src/near-pay.js";
import { xlayerConfig, xlayerFacilitator, XLAYER_NETWORK } from "./src/xlayer.js";
import { monadConfig, monadFacilitator, MONAD_NETWORK } from "./src/monad.js";
import { extraEvmConfig, EXTRA_EVM_FACILITATOR, celoConfig, celoFacilitator, CELO_NETWORK } from "./src/extra-evm.js";
import { facilitator as cdpFacilitator } from "@coinbase/x402";
import { createCheckRouter, x402Routes } from "./src/presign-guard.js";
import { createAfuel } from "./src/afuel.js";
import { createHolders } from "./src/afuel-holders.js";
import { createPaymentRetry } from "./src/payment-retry.js";
import { createPaymentLock } from "./src/payment-lock.js";
import { createVerdictEvidence } from "./src/verdict-evidence.js";
import { createRail } from "./src/payment-rail.js";
import { redisAnswerStore } from "./src/answer-store.js";
import { owsPaymentRequired } from "./src/ows.js";
import { agentCard, agentRegistration, CONTACT, ICON_URL, mirrorChallengeIntoBody, openApi, wellKnown } from "./src/discovery.js";
import { createUsageLog, agentOf, describePresignCall, setTokenPrice } from "./src/usage.js";
import feedbackModule from "./src/feedback.cjs";
import facilitatorStartModule from "./src/facilitator-start.cjs";
import indexNow from "./src/indexnow.cjs";
import mppPayModule from "./src/mpp-pay.cjs";
import { createMppSession, sessionStore } from "./src/mpp-session.js";
import { createMcpRouter, createRateLimiter, FREE_CALLS_PER_HOUR } from "./src/mcp.js";
import { createTokenQuickRouter } from "./src/token-quick.js";
import { fizzlCors } from "./src/fizzl-cors.js";
import { createTokenRouter, validateTokenQuery } from "./src/token-verdict.js";
import { createTokenVerdictRouter, validateTokenVerdictBody } from "./src/token-verdict-card.js";
import { createShareRouter } from "./src/token-share.js";
import { createApprovalsRouter, validateApprovalsQuery } from "./src/approvals.js";
import { createScreenRouter, validateScreenQuery } from "./src/screen.js";
import { createInjectionRouter } from "./src/injection.js";
import { createInjectionQuickRouter } from "./src/injection-quick.js";
import { createCheckQuickRouter } from "./src/check-quick.js";
import { ofacStatus, startOfacSync, sanctionsList } from "./src/ofac.js";
import { phishingListStatus, startPhishingListSync } from "./src/phishing-list.js";
import { pg1KeyStatusNow } from "./src/pg1.js";
import { x402TrustTxtRoute } from "./src/x402-trust-txt.js";
import { postOnlyTerms } from "./src/post-only.js";
import { internalAccess, unlessInternal } from "./src/internal.js";
import { createSigner, signPaidResponses, verifyReceipt, ALGORITHM, AUTHORITY, SERVICE } from "./src/receipt.js";
import { existsSync, readFileSync } from "node:fs";
import { signPageRouter } from "./src/sign-page.js";
import { creditCosts, creditsRouter, isPackRoute, packGate, packRoutes, payWithCredits, redisStore, withCreditsHint, CREDIT_HEADER } from "./src/credits.js";
import { trustProxyHops } from "./src/proxy.js";
import { jevStatus, jevSelfTest } from "./src/jev.js";
import { simulationStatus, simulationSelfTest } from "./src/simulate.js";
import { walletAgeStatus, walletAgeSelfTest } from "./src/wallet-age.js";
import { historyStatus, historySelfTest } from "./src/poisoning.js";
import { memoryStatus } from "./src/memory.js";

const PORT = Number(process.env.PORT ?? 3000);
const NETWORK = process.env.X402_NETWORK ?? "eip155:84532"; // Base Sepolia by default
const MAINNET = NETWORK === "eip155:8453";
const PUBLIC_URL = (process.env.PUBLIC_URL ?? "https://presign-guard.fizzl.eu").replace(/\/$/, "");

// Trimmed: a stray space or newline pasted into the dashboard makes every 402 unpayable.
const PAY_TO = process.env.PAY_TO?.trim();
if (!PAY_TO) throw new Error("PAY_TO is required");
if (!/^0x[0-9a-fA-F]{40}$/.test(PAY_TO)) {
  throw new Error(`PAY_TO must be an EVM address: 0x followed by 40 hex characters (got ${PAY_TO.length} characters)`);
}
// Optional: a Solana wallet for USDC payments on Solana (every paid route).
const PAY_TO_SOLANA = process.env.PAY_TO_SOLANA?.trim() || null;
if (PAY_TO_SOLANA && !/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(PAY_TO_SOLANA)) {
  throw new Error("PAY_TO_SOLANA must be a Solana address (base58)");
}
const SOLANA_NETWORK = MAINNET ? "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp" : "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1";
const SOLANA = PAY_TO_SOLANA ? { network: SOLANA_NETWORK, payTo: PAY_TO_SOLANA } : null;
// XRP Ledger (mainnet only): the same dollar prices in RLUSD to Frits's account (it has the RLUSD trust line),
// settled in-process (src/xrpl-facilitator.js). XRPL_PAY_TO overrides the account, XRPL_PAY_TO=off turns it off.
const XRPL_PAY_TO = process.env.XRPL_PAY_TO === "off" ? null : process.env.XRPL_PAY_TO?.trim() || "r9xmBsRr8Ao7jRgjjxreMiAwGiCK2FGwqw";
// Native XRP next to RLUSD on the HTTP routes (src/xrp-rate.cjs); XRPL_XRP=off turns it off.
const XRPL = MAINNET && XRPL_PAY_TO ? { network: XRPL_NETWORK, payTo: XRPL_PAY_TO, xrp: process.env.XRPL_XRP !== "off" } : null;
// Optional: USDC on Algorand (src/algorand.js), mainnet only, when ALGORAND_PAY_TO is set.
const ALGORAND = MAINNET ? algorandConfig() : null;
// Optional: USDC on Stellar (src/stellar.js), mainnet only, when a Stellar facilitator is configured (STELLAR_FACILITATOR_KEY).
const STELLAR = MAINNET ? stellarConfig() : null;
// Optional: USDC on NEAR (src/near-pay.js), mainnet only, when a relayer is configured (NEAR_RELAYER_ACCOUNT/KEY);
// settled in-process, our relayer pays the NEAR gas.
const NEAR = MAINNET ? nearConfig() : null;
// USD₮0 on X Layer (src/xlayer.js), mainnet only, to PAY_TO unless XLAYER_PAY_TO says otherwise; PayAI settles it.
const XLAYER = MAINNET ? xlayerConfig(process.env, PAY_TO) : null;
// USDC on Monad (src/monad.js), mainnet only, to PAY_TO unless MONAD_PAY_TO says otherwise; CDP settles it where it
// lists Monad, else the facilitator in Monad's own x402 guide.
const MONAD = MAINNET ? monadConfig(process.env, PAY_TO) : null;
const MONAD_FALLBACK = MONAD ? monadFacilitator() : null;
// USDC on Polygon, Arbitrum and Avalanche (src/extra-evm.js), mainnet only, to PAY_TO unless <NAME>_PAY_TO says
// otherwise; CDP settles a network where it lists it, else PayAI.
const EXTRA_EVM = MAINNET ? extraEvmConfig(process.env, PAY_TO) : [];
const EXTRA_EVM_NETWORKS = EXTRA_EVM.map((e) => e.network);
// USDC on Celo (src/extra-evm.js), mainnet only and only with CELO_X402_API_KEY, settled by Celo's own facilitator.
// It rides in the routes with the extra EVM networks (PAY_EVM); PayAI is never asked for it.
const CELO = MAINNET ? celoConfig(process.env, PAY_TO) : null;
const CELO_F = CELO ? celoFacilitator() : null;
const PAY_EVM = [...EXTRA_EVM, ...(CELO && CELO_F ? [CELO] : [])];

if (MAINNET && !(process.env.CDP_API_KEY_ID && process.env.CDP_API_KEY_SECRET)) {
  throw new Error("Mainnet needs CDP_API_KEY_ID and CDP_API_KEY_SECRET for the CDP facilitator");
}

// A facilitator client that only offers the networks `keep` accepts, so the
// next client in the list handles the rest.
function onlyNetworks(client, keep) {
  return {
    verify: (...args) => client.verify(...args),
    settle: (...args) => client.settle(...args),
    async getSupported() {
      const supported = await client.getSupported();
      return { ...supported, kinds: supported.kinds.filter((k) => keep(k.network)) };
    },
  };
}

// Testnet: public x402.org facilitator. Mainnet: Coinbase CDP facilitator for
// Base, PayAI for Solana (when PAY_TO_SOLANA is set), GoPlausible for Algorand, OpenZeppelin for Stellar.
const cdp = new HTTPFacilitatorClient(cdpFacilitator);
// One XRPL facilitator for x402 and MPP, so a signed Payment settles once whichever way it comes in.
const xrplFacilitator = XRPL ? createXrplFacilitator({ wsUrl: process.env.XRPL_WS_URL || "wss://xrplcluster.com" }) : null;
const facilitators = MAINNET
  ? [
    ...(SOLANA ? [onlyNetworks(new HTTPFacilitatorClient({ url: process.env.SOLANA_FACILITATOR_URL ?? "https://facilitator.payai.network" }), (n) => n.startsWith("solana:"))] : []),
    ...(ALGORAND ? [onlyNetworks(new HTTPFacilitatorClient({ url: process.env.ALGORAND_FACILITATOR_URL || ALGORAND_FACILITATOR }), (n) => n.startsWith("algorand:"))] : []),
    ...(STELLAR ? [onlyNetworks(stellarFacilitator(), (n) => n.startsWith("stellar:"))] : []),
    ...(XLAYER ? [onlyNetworks(xlayerFacilitator(), (n) => n === XLAYER_NETWORK)] : []),
    // Celo's own facilitator with our key, only for Celo, before the others.
    ...(CELO && CELO_F ? [onlyNetworks(CELO_F, (n) => n === CELO_NETWORK)] : []),
    cdp,
    // After CDP, so CDP settles Monad wherever it lists it.
    ...(MONAD_FALLBACK ? [onlyNetworks(MONAD_FALLBACK, (n) => n === MONAD_NETWORK)] : []),
    // After CDP too: PayAI settles Polygon, Arbitrum and Avalanche where CDP doesn't list them.
    ...(EXTRA_EVM.length ? [onlyNetworks(new HTTPFacilitatorClient({ url: process.env.EXTRA_EVM_FACILITATOR_URL || EXTRA_EVM_FACILITATOR }), (n) => EXTRA_EVM_NETWORKS.includes(n))] : []),
    ...(xrplFacilitator ? [xrplFacilitator] : []),
    ...(NEAR ? [onlyNetworks(nearFacilitator(), (n) => n === NEAR_NETWORK)] : []),
  ]
  : [new HTTPFacilitatorClient({ url: process.env.FACILITATOR_URL ?? "https://x402.org/facilitator" })];

// Supported kinds fetched without x402's start-up exit (src/facilitator-start.cjs).
const facilitatorStart = facilitatorStartModule.createFacilitatorStart(facilitators, { retryMs: Number(process.env.FACILITATOR_RETRY_MS) || undefined });
const resourceServer = new x402ResourceServer(facilitatorStart.clients).register(NETWORK, new ExactEvmScheme());
if (SOLANA) resourceServer.register(SOLANA_NETWORK, new ExactSvmScheme());
if (XRPL) resourceServer.register(XRPL_NETWORK, new ExactXrplScheme());
if (ALGORAND) resourceServer.register(ALGORAND_NETWORK, new ExactAvmScheme());
if (STELLAR) resourceServer.register(STELLAR_NETWORK, new ExactStellarScheme());
if (XLAYER) resourceServer.register(XLAYER_NETWORK, new ExactEvmScheme());
if (MONAD) resourceServer.register(MONAD_NETWORK, new ExactEvmScheme());
for (const n of EXTRA_EVM_NETWORKS) resourceServer.register(n, new ExactEvmScheme());
if (CELO && CELO_F) resourceServer.register(CELO_NETWORK, new ExactEvmScheme());
if (NEAR) resourceServer.register(NEAR_NETWORK, new ExactNearScheme());
facilitatorStart.attach(resourceServer, [NETWORK, ...(SOLANA ? [SOLANA_NETWORK] : []), ...(XRPL ? [XRPL_NETWORK] : []), ...(ALGORAND ? [ALGORAND_NETWORK] : []), ...(STELLAR ? [STELLAR_NETWORK] : []), ...(XLAYER ? [XLAYER_NETWORK] : []), ...(MONAD ? [MONAD_NETWORK] : []), ...EXTRA_EVM_NETWORKS, ...(CELO && CELO_F ? [CELO_NETWORK] : []), ...(NEAR ? [NEAR_NETWORK] : [])]);
const ROUTES = x402Routes(PAY_TO, NETWORK, SOLANA, XRPL, ALGORAND, process.env.BUILDER_CODE, STELLAR, XLAYER, MONAD, PAY_EVM, NEAR);
// Prepaid credit packs (src/credits.js): only sold when balances persist in Redis.
let creditStore = null;
if (process.env.CREDITS_REDIS_URL) {
  try { creditStore = await redisStore(process.env.CREDITS_REDIS_URL); } catch (err) { console.warn(`[credits] off: ${err.message}`); }
}
const CREDIT_COSTS = creditCosts(ROUTES);
// With packs on, every paid route's description (also in the Bazaar) mentions them.
// $AFUEL (src/afuel.js): with AFUEL_PAYMENTS=on, every USDC-on-Solana option also gets an AFUEL option, discounted.
const afuel = createAfuel();
if (afuel.enabled && SOLANA) afuel.attach(resourceServer);
const PAYWALL_ROUTES = (afuel.enabled && SOLANA ? afuel.withAfuel : (r) => r)(creditStore ? { ...withCreditsHint(ROUTES), ...packRoutes(NETWORK, PAY_TO, SOLANA, XRPL, ALGORAND, STELLAR, XLAYER, MONAD, PAY_EVM, NEAR) } : ROUTES);
if (afuel.enabled && SOLANA) afuel.ensurePrice().catch(() => {});
// $AFUEL holders (src/afuel-holders.js): a wallet that signs and holds Bronze or more gets a few paid calls a day free.
const holders = createHolders();
// The usage log values AFUEL payments at the live AFUEL price, not as if AFUEL base units were USDC.
setTokenPrice(afuel.mint, "AFUEL", () => afuel.usdPrice());
// Paid answers, kept (encrypted) in the credits' Redis, so a restart loses neither them nor what a payment
// (src/payment-lock.js) or a payment id was used for.
const answers = process.env.CREDITS_REDIS_URL ? redisAnswerStore(process.env.CREDITS_REDIS_URL) : null;
const paymentLock = createPaymentLock({ store: answers });
const verdictEvidence = createVerdictEvidence({ store: answers, service: "presign-guard" }); // of what is said about earlier payments
// MPP (src/mpp-pay.cjs): the same Base USDC payment for agents that speak MPP, settled by
// CDP like x402. Mainnet only, and only with its own MPP_SECRET. Prices come from ROUTES.
const MPP = MAINNET && process.env.MPP_SECRET
  ? mppPayModule.createMppPay({
    secret: process.env.MPP_SECRET,
    realm: new URL(PUBLIC_URL).host,
    recipient: PAY_TO,
    routes: Object.fromEntries(Object.entries(ROUTES).map(([route, r]) => [route, r.accepts.find((a) => a.network === NETWORK).price])),
    // CDP settles the Base payment (not whichever facilitator happens to be last in the list).
    facilitator: cdp,
    noteSent: (payment, requirements) => paymentRetry.noteSent(payment, requirements),
    refusalOf: (payment, how) => paymentRetry.refusalOf(payment, how),
    lock: paymentLock,
    // MPP_TEMPO_RECIPIENT adds the tempo method (USDC.e on Tempo, push mode; MPP_TEMPO_CHAIN 42431 = testnet).
    tempo: process.env.MPP_TEMPO_RECIPIENT ? { recipient: process.env.MPP_TEMPO_RECIPIENT, chainId: Number(process.env.MPP_TEMPO_CHAIN || 4217), rpc: process.env.MPP_TEMPO_RPC || undefined } : null,
    // The xrpl method of Ripple's xrpl-mpp-sdk (RLUSD, pull mode) to the same account as x402's xrpl:0; MPP_XRPL=off turns it off.
    xrpl: xrplFacilitator && process.env.MPP_XRPL !== "off" ? { recipient: XRPL.payTo, facilitator: xrplFacilitator } : null,
  })
  : null;
// MPP sessions (src/mpp-session.js): pay-as-you-go over a Tempo payment channel, one voucher per call, paid out to
// MPP_TEMPO_RECIPIENT. Needs the operator key (MPP_TEMPO_OPERATOR_KEY) and Redis for the channel state.
// Not offered in the 402 or openapi.json since 5 Nov 2026 (never used; its challenge took 0.8 KB of the 402's
// headers, the room for Polygon, Arbitrum and Avalanche): MPP_SESSION_OFFER=on offers it again. A channel already
// open still pays and is still settled.
const MPP_SESSION = MPP?.tempo && process.env.MPP_TEMPO_OPERATOR_KEY && creditStore?.client
  ? createMppSession({
    operatorKey: process.env.MPP_TEMPO_OPERATOR_KEY,
    recipient: process.env.MPP_TEMPO_RECIPIENT,
    secret: process.env.MPP_SECRET,
    realm: new URL(PUBLIC_URL).host,
    publicUrl: PUBLIC_URL,
    chainId: Number(process.env.MPP_TEMPO_CHAIN || 4217),
    rpcUrl: process.env.MPP_TEMPO_RPC || undefined,
    store: sessionStore(creditStore.client),
    routes: Object.fromEntries(Object.entries(ROUTES).map(([route, r]) => [route, r.accepts.find((a) => a.network === NETWORK).price])),
    offer: process.env.MPP_SESSION_OFFER === "on",
  })
  : null;
if (MPP_SESSION) console.log(`[mpp-session] on: operator ${MPP_SESSION.operator}, paid out to ${MPP_SESSION.recipient}`);
// Signed verdicts (src/receipt.js); unsigned when RECEIPT_SIGNER_SECRET is not set.
const SIGNER = createSigner();

const app = express();
app.set("trust proxy", trustProxyHops());
// The Render address sends every request to presign-guard.fizzl.eu (src/canonical-host.js), the health check aside.
app.use(canonicalHost(PUBLIC_URL, { redirectRailway: process.env.BACKGROUND_JOBS !== "off" }));
// Search-word paths (/v1/sanctions-screening and others, src/bazaar-aliases.js): the same routes, listed in the Bazaar
// under the words buyers search for.
app.use(bazaarAliases(PRESIGN_ALIASES));
app.disable("x-powered-by");
app.use(securityHeaders);
// Every HEAD is handled as a GET, so paid routes give their 402 instead of running for free (src/head-guard.js).
app.use(headGuard());
app.use(nohumansClaim());

// Free routes first, so they never hit the paywall
// pg1Key: whether PG1 accepts PG1_API_KEY (its license status, never the key itself).
// NEAR payments (src/near-pay.js): whether x402fizzl.near can receive USDC and the relayer's NEAR for gas, read every
// 10 minutes (view calls only).
let nearHealth = NEAR ? { network: NEAR.network, pay_to: NEAR.payTo, relayer: NEAR.relayer, pay_to_registered: null, relayer_near: null } : undefined;
if (NEAR) {
  const refreshNear = () => nearStatus(NEAR).then((s) => {
    nearHealth = s;
    if (s.pay_to_registered === false) console.warn(`[near] ${NEAR.payTo} is not registered on the USDC contract (storage_deposit): NEAR payments will fail`);
  }).catch(() => {});
  refreshNear();
  setInterval(refreshNear, 10 * 60 * 1000).unref();
}
app.get("/health", (_req, res) => res.json({ ok: true, network: NETWORK, ...(nearHealth ? { near: nearHealth } : {}), pg1Key: pg1KeyStatusNow(), jev: jevStatus(), simulation: simulationStatus(), addressHistory: historyStatus(), walletAge: walletAgeStatus(), ofac: ofacStatus(), phishingList: phishingListStatus(), afuel: afuel.status(), afuel_holders: holders.status(), payment_verdicts: verdictEvidence.status(), ...memoryStatus() }));
// Which $AFUEL holder tier a wallet has and how many free calls it has left today (free).
app.get("/v1/afuel/holder", holders.statusHandler());
jevSelfTest().catch(() => {});
simulationSelfTest().catch(() => {});
// Again every 6 hours, so /health shows how simulation works now, not only how it did at startup.
setInterval(() => simulationSelfTest().catch(() => {}), 6 * 3_600_000).unref();
historySelfTest().catch(() => {});
walletAgeSelfTest().catch(() => {});
const HOME = fileURLToPath(new URL("./public/index.html", import.meta.url));
app.get("/", (req, res, next) => (res.vary("Accept"), req.accepts(["json", "html"]) === "html" ? res.sendFile(HOME) : next()));
app.get("/pay-again.js", servePayAgain); // for the pay button on the homepage
// For search engines: the homepage is the one page to index.
app.get("/robots.txt", (_req, res) => res.type("text/plain").send(`User-agent: *\nAllow: /\n\nSitemap: ${PUBLIC_URL}/sitemap.xml\n`));
const SITEMAP_PATHS = ["/", "/llms.txt", "/skill.md", "/openapi.json"];
app.get("/sitemap.xml", (_req, res) => res.type("application/xml").send(`<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${SITEMAP_PATHS.map((p) => `<url><loc>${PUBLIC_URL}${p}</loc></url>`).join("")}</urlset>\n`));
// For AI tools (llmstxt.org) and IndexNow's key check (src/indexnow.cjs).
app.get("/llms.txt", (_req, res) => res.set("cache-control", "public, max-age=300").type("text/plain; charset=utf-8").sendFile(fileURLToPath(new URL("./public/llms.txt", import.meta.url))));
app.get(`/${indexNow.INDEXNOW_KEY}.txt`, (_req, res) => res.type("text/plain").send(indexNow.INDEXNOW_KEY));
app.get("/", (_req, res) => res.json({
  service: "presign-guard",
  docs: "https://github.com/Fizzl13/presign-guard",
  paid: Object.keys(ROUTES),
  credits: creditStore ? { packs: `${PUBLIC_URL}/v1/credits`, header: CREDIT_HEADER, costs: CREDIT_COSTS } : null,
  mcp: `${PUBLIC_URL}/mcp`,
  feedback: `POST ${PUBLIC_URL}/feedback`,
  // Directory listings, also here: crawlers that ask for */* get this JSON, not the page.
  listings: {
    glama: "https://glama.ai/mcp/connectors/io.github.Fizzl13/presign-guard",
    agentic_market: "https://agentic.market/services/presign-guard-fizzl-eu",
    mcpservers: "https://mcpservers.org/servers/presign-guard-fizzl-eu",
  },
  openapi: `${PUBLIC_URL}/openapi.json`,
  signer: `${PUBLIC_URL}/.well-known/presign-guard-signer.json`,
}));
// The videos come from jsDelivr (a free CDN for public GitHub repos), pinned to the deployed commit, so a view
// (5–10 MB) costs no Render bandwidth. Served from here when the commit isn't known (a local run).
const MEDIA_DIR = fileURLToPath(new URL("./public/media", import.meta.url));
const DEPLOYED_COMMIT = process.env.RENDER_GIT_COMMIT || process.env.RAILWAY_GIT_COMMIT_SHA || "";
const MEDIA_COMMIT = /^[0-9a-f]{40}$/.test(DEPLOYED_COMMIT) ? DEPLOYED_COMMIT : null;
app.get("/media/:file", (req, res, next) => {
  const file = req.params.file;
  if (!MEDIA_COMMIT || !/^[\w-]+\.mp4$/.test(file) || !existsSync(`${MEDIA_DIR}/${file}`)) return next();
  res.set("cache-control", "public, max-age=3600").redirect(302, `https://cdn.jsdelivr.net/gh/Fizzl13/presign-guard@${MEDIA_COMMIT}/public/media/${file}`);
});
app.use("/media", express.static(MEDIA_DIR, { maxAge: "1d" }));
// Instructions an AI agent can read and follow ("Connect to presign-guard.fizzl.eu/skill.md").
app.get("/favicon.ico", (_req, res) => res.set("cache-control", "public, max-age=86400").sendFile(fileURLToPath(new URL("./public/favicon.ico", import.meta.url))));
app.get("/skill.md", (_req, res) => res.set("cache-control", "public, max-age=300").type("text/markdown; charset=utf-8").sendFile(fileURLToPath(new URL("./public/skill.md", import.meta.url))));
app.get("/openapi.json", (_req, res) => {
  const spec = openApi(PUBLIC_URL, NETWORK, [NETWORK, ...(SOLANA ? [SOLANA_NETWORK] : []), ...(XRPL ? [XRPL_NETWORK] : []), ...(ALGORAND ? [ALGORAND_NETWORK] : []), ...(STELLAR ? [STELLAR_NETWORK] : []), ...(XLAYER ? [XLAYER_NETWORK] : []), ...(MONAD ? [MONAD_NETWORK] : []), ...EXTRA_EVM_NETWORKS], { credits: Boolean(creditStore) });
  // MPP discovery for MPPScan: the evm offer on the routes MPP sells (not the credit packs).
  if (MPP) mppPayModule.addMppOffers(spec, { categories: ["security", "payments", "blockchain"], docs: { homepage: PUBLIC_URL, apiReference: `${PUBLIC_URL}/openapi.json`, llms: `${PUBLIC_URL}/skill.md` }, contact: CONTACT, include: (path, method) => `${method} ${path}` in ROUTES, tempo: MPP.tempo, session: MPP_SESSION?.offer ? { currency: MPP_SESSION.currency } : null, xrpl: MPP.xrpl });
  res.json(spec);
});
// Where to report a security problem (RFC 9116).
for (const p of ["/.well-known/security.txt", "/security.txt"]) app.get(p, securityTxtRoute(PUBLIC_URL));
// The same list under both names: many directories ask for x402.json.
app.get(["/.well-known/x402", "/.well-known/x402.json"], (_req, res) => res.json(wellKnown(PUBLIC_URL, { credits: Boolean(creditStore) })));
app.get("/.well-known/x402-trust.txt", x402TrustTxtRoute());

// Who signs the verdicts, and how to check one (free).
const AUTH = process.env.RECEIPT_AUTHORITY || AUTHORITY;
app.get("/.well-known/presign-guard-signer.json", async (_req, res) => res.json({
  signing: Boolean(SIGNER),
  signers: SIGNER ? SIGNER.signers : [],
  // The payout wallet authorises signing keys; clients can pin it instead of the keys.
  authority: AUTH,
  certificate: SIGNER ? await SIGNER.certificate() : null,
  certificate_format: "personal_sign by the authority over: fizzl receipt signer\\nservice: <service>\\nsigner: <address>\\nvalid_from: <YYYY-MM-DD>",
  sign_certificate: `${PUBLIC_URL}/sign-receipt-key`,
  algorithm: ALGORITHM,
  canonicalization: "js-json-stringify-sorted-utf16-ascii-v1: keys sorted by UTF-16 code units at every level, no whitespace, every code unit from U+007F up as lowercase \\uXXXX, numbers as JavaScript's JSON.stringify writes them (1.0 -> 1, 0.000001 -> 0.000001), UTF-8 bytes. Python's json.dumps matches only for ASCII keys and integers; Python equivalent: https://github.com/Fizzl13/presign-guard/blob/main/examples/canonical.py",
  input_sha256: "sha256 of the canonical JSON of {route, input}: route like 'POST /v1/check' or 'mcp presign_check'; input = the JSON body (POST), the query parameters as strings (GET) or the tool arguments (MCP)",
  verify: `${PUBLIC_URL}/v1/verify`,
}));
// Certificate signing page, also for Doctor (?service=x402-doctor): the payout
// wallet signs on this one site.
const DOCTOR_URL = (process.env.DOCTOR_URL ?? "https://x402-doctor.fizzl.eu").replace(/\/$/, "");
app.use(signPageRouter({
  page: readFileSync(fileURLToPath(new URL("./public/sign-receipt-key.html", import.meta.url)), "utf8"),
  authority: AUTH,
  self: SERVICE,
  localSigner: async () => ({ signing: Boolean(SIGNER), signers: SIGNER ? SIGNER.signers : [], certificate: SIGNER ? await SIGNER.certificate() : null }),
  remotes: { "x402-doctor": `${DOCTOR_URL}/.well-known/x402-doctor-signer.json` },
}));
// The post-quantum receipt key (src/pq-cosign.js): published even when off, so a client can see it is off.
const pqKeys = () => (SIGNER && SIGNER.pq ? SIGNER.pq.keyFile(SERVICE) : { service: SERVICE, keys: [], note: "Post-quantum cosignatures are off (no PQ_SIGNER_SEED)." });
app.get("/.well-known/fizzl-pq-keys.json", (_req, res) => res.set("cache-control", "public, max-age=300").set("access-control-allow-origin", "*").json({ ...pqKeys(), how: "Ask for a cosignature with the header X-Fizzl-PQ: 1 or ?pq=1 on a paid HTTP route; it is in receipt.pq_cosignature. Signed bytes: UTF-8 of domainPrefix + payload_digest, payload_digest = SHA-256 of the message the EIP-191 signature covers (canonical JSON of the body with the receipt minus signature and pq_cosignature). key id = SHA-256 of the public key. POST /v1/verify checks both signatures." }));
app.get("/.well-known/jwks.json", (_req, res) => res.set("cache-control", "public, max-age=300").set("access-control-allow-origin", "*").json({ keys: SIGNER && SIGNER.pq ? [SIGNER.pq.jwk()] : [] }));
app.post("/v1/verify", express.json({ limit: "256kb" }), async (req, res) => {
  const { response, route, input } = req.body || {};
  const body = response && typeof response === "object" ? response : req.body;
  res.json(await verifyReceipt(body, { signers: SIGNER ? SIGNER.signers : [], route, input, authority: AUTH, pqKeyIds: SIGNER && SIGNER.pq ? [SIGNER.pq.keyId] : null }));
});

// Usage log: every check with what was sent, for the dashboard at
// x402-doctor.fizzl.eu/admin/usage. Does nothing without USAGE_LOG_TOKEN.
// req.body is filled in by the check router before the call is logged.
const usageLog = createUsageLog({ service: "presign" });
app.use(usageLog.middleware((req, res, body) => {
  if (req.method === "POST" && req.path === REFUSAL_PATH) return { route: "refusal received", via: "api", input: res.locals.refusal || {}, result: { status: res.statusCode, error: body && body.error } };
  const d = describePresignCall(req, res, body);
  if (d && req.fizzlInternal) return { ...d, via: "internal" };
  if (d && req.fizzlCredits?.partner) return { ...d, via: `partner:${req.fizzlCredits.partner}`, paid: res.statusCode < 400, partner_usd: req.fizzlCredits.usd };
  if (d && req.fizzlCredits?.holder) return { ...d, via: "holder", tier: req.fizzlCredits.holder, payer: req.fizzlCredits.wallet };
  if (d && req.fizzlCredits?.vault) return { ...d, via: "vault" };
  if (d && req.fizzlCredits) return { ...d, via: "credits", credits: req.fizzlCredits.cost };
  return d;
}));
// Refusals of presign-guard's own 402s (src/refusal.js, draft x402-foundation/x402#4087): why a buyer didn't pay. The
// counts survive a restart: each counted report also goes to a small log of its own (events/presign-refusals/), read
// back at the start (src/refusal-log.js).
const refusalLog = createRefusalLog({ service: "presign-refusals" });
const refusalRoutes = createRefusalRoutes({ publicUrl: PUBLIC_URL, routes: [...new Set([...Object.keys(PAYWALL_ROUTES).map((k) => k.split(" ").pop()), "/mcp"])], record: refusalLog.record, history: refusalLog.history });
app.get(REFUSAL_PATH, (req, res) => { res.set("Access-Control-Allow-Origin", "*"); refusalRoutes.get(req, res); });
app.post(REFUSAL_PATH, express.json({ limit: "4kb" }), (req, res) => { res.set("Access-Control-Allow-Origin", "*"); return refusalRoutes.post(req, res); });
// After the usage log, so reads of the registration are logged.
app.get("/.well-known/agent-registration.json", (_req, res) => res.json(agentRegistration(PUBLIC_URL)));
// Personal Agent Protocol ("Poppy") discovery: personal agents find the APIs here (src/poppy.js).
app.get("/.well-known/poppy.json", (req, res) => res.set("access-control-allow-origin", "*").set("cache-control", "public, max-age=3600").json(presignPoppy(req.get("host"), PUBLIC_URL, ICON_URL)));
app.get("/.well-known/agent-card.json", (_req, res) => res.set("cache-control", "public, max-age=300").set("access-control-allow-origin", "*").json(agentCard(PUBLIC_URL)));
// Free, open data: every digital currency address on the OFAC SDN list with its entry, for anyone who wants to screen
// locally (presign-guard-payer-screen does). The same list GET /v1/screen and the checks use. After the usage log, so who
// downloads it is counted.
app.get("/v1/sanctions", (_req, res) => {
  const list = sanctionsList();
  if (!list) return res.status(503).set("Retry-After", "60").json({ error: "list_loading", message: "The OFAC list is not loaded yet; try again in a minute" });
  res.set("Cache-Control", "public, max-age=3600").set("Access-Control-Allow-Origin", "*").json(list);
});

// POST /feedback (and the MCP tool feedback): agents report a bug or a missing
// feature. Free; it lands in the usage log and a person reads it (src/feedback.cjs).
const feedback = feedbackModule.createFeedback({ service: "presign", record: usageLog.record, agentOf });
app.use(feedback.router(express));

// MCP (POST /mcp): the same checks as tools, paid inside the MCP call via x402. POST /mcp/free: only the free
// checks, for directories whose clients do not pay (Claude's connectors directory).
// One free limit per IP for the free MCP tools, GET /v1/token/quick, POST /v1/injection/quick and POST /v1/check/quick together.
const freeLimiter = createRateLimiter(FREE_CALLS_PER_HOUR, 60 * 60 * 1000);
// Fizzl Pass holders get the tier's higher free limit, counted per pass (src/fizzl-pass.js).
const passVerifier = createPassVerifier({ jwksUrl: process.env.PASS_JWKS_URL || undefined });
// Fizzl Pass vault (src/fizzl-vault.js): credit back after a paid check by a pass wallet, and checks paid from the vault.
// It shares the credits store's Redis connection; off without CREDITS_REDIS_URL.
const vault = createVault({ store: creditStore?.client ? redisVault(null, { client: creditStore.client }) : null, pass: passVerifier, statusUrl: process.env.PASS_STATUS_URL || undefined });
// Buying a credit pack earns no credit back (the router and the paywall take any letter case, so this does too).
app.use((req, res, next) => { if (isPackRoute(req)) res.locals.noVaultCredit = true; next(); });
app.use(vault.creditBack());
app.get("/v1/vault", vault.balanceHandler());
const allowFreeQuick = async (ip, req) => { const { key, factor } = await limitKeyOf(passVerifier, req, ip); return freeLimiter(key, factor); };
app.use(createMcpRouter({ resourceServer, network: NETWORK, payTo: PAY_TO, solana: SOLANA, algorand: ALGORAND, stellar: STELLAR, xlayer: XLAYER, monad: MONAD, extraEvm: PAY_EVM, signer: SIGNER, publicUrl: PUBLIC_URL, limiter: freeLimiter, feedback, pass: passVerifier, vault, credits: creditStore, overMcp: (payment, call) => paymentRetry.overMcp(payment, call) }));
// Free token verdict over HTTP, also for the live demo on fizzl.eu (CORS), before the paywall.
app.use("/v1/token/quick", fizzlCors);
app.use(createTokenQuickRouter({ allowFree: allowFreeQuick }));
// Share links of POST /v1/token/verdict (src/token-share.js): a page and a card, free, rendered from the signed link.
app.use(createShareRouter({ signer: SIGNER, publicUrl: PUBLIC_URL }));
app.use("/v1/injection/quick", fizzlCors);
app.use(createInjectionQuickRouter({ allowFree: allowFreeQuick }));
app.use("/v1/check/quick", fizzlCors);
app.use(createCheckQuickRouter({ allowFree: allowFreeQuick }));

app.use(validateTokenQuery);
app.use(validateTokenVerdictBody);
app.use(validateApprovalsQuery);
app.use(validateScreenQuery);
app.use(mirrorChallengeIntoBody);
// An unpaid GET on a POST-only paid route gets the POST's 402 instead of a 404 (src/post-only.js).
app.use(postOnlyTerms({ paths: Object.keys(ROUTES).filter((k) => k.startsWith("POST ")).map((k) => k.slice(5)), paywall: (req, res, next) => paywall(req, res, next), creditHeader: CREDIT_HEADER }));
// An OWS policy without credits gets a 402 that says what to do (src/ows.js). The body is parsed here for that; one
// that isn't valid JSON still gets the 402 first, and its 400 from the check router once paid, as before.
const checkJson = express.json({ limit: "64kb" });
app.post(["/v1/check", "/v1/check/explain"], (req, res, next) => checkJson(req, res, (err) => { if (err) req.fizzlJsonError = err; next(); }), owsPaymentRequired(PUBLIC_URL));
// Our own services (PlainText) skip the paywall with the internal key (src/internal.js).
const isInternal = internalAccess();
app.use((req, _res, next) => { if (isInternal(req)) req.fizzlInternal = true; next(); });
// A signed $AFUEL holder's free calls come first, before credits and the vault (CREDIT_COSTS are cents).
const routeUsd = (req) => (CREDIT_COSTS[`${req.method} ${req.path}`] ? CREDIT_COSTS[`${req.method} ${req.path}`] / 100 : null);
app.use(holders.payWithHolding(routeUsd));
// A valid credit key with enough credits pays the call instead (src/credits.js).
if (creditStore) app.use(packGate(creditStore));
if (creditStore) app.use(payWithCredits({ store: creditStore, costs: CREDIT_COSTS }));
// A Fizzl Pass proof (X-Fizzl-Pass) with enough credit in its vault pays the call too (CREDIT_COSTS are cents).
app.use(vault.payFromVault(routeUsd));
// A marketplace partner key (X-API-Key, e.g. Orthogonal) pays the call too, billed to the partner (src/partner-keys.js).
app.use(partnerKeys({ priceOf: routeUsd }));
// A retry with an x402 payment id this service already answered (same route and input, same payer) gets that answer
// again, without a second charge (src/payment-retry.js). /v1/check's body is parsed above; /v1/injection's here.
const injectionJson = express.json({ limit: "160kb" });
app.post("/v1/injection", (req, res, next) => injectionJson(req, res, () => next())); // a bad body still gets its 402 first, then 400 once paid
// An id whose payment went out without word of its end is given free only when the chain says so (src/payment-rail.js).
const paymentRetry = createPaymentRetry({ store: answers, service: "presign-guard", rail: createRail(), evidence: verdictEvidence, lock: paymentLock });
paymentRetry.attach(resourceServer);
// Not for a credit pack: its answer is a key worth money, and a retry's payment isn't verified again. A used payment gets the same
// refusal there.
app.use((req, res, next) => {
  if (req.fizzlCredits || req.fizzlInternal) return next();
  return paymentRetry[isPackRoute(req) ? "refusals" : "middleware"](req, res, next);
});
// Challenges (and so the Bazaar listing) name presign-guard.fizzl.eu, also when called on the Render address.
const paywall = unlessInternal((req) => req.fizzlInternal === true, onPublicHost(PUBLIC_URL, paymentMiddleware(PAYWALL_ROUTES, resourceServer, undefined, undefined, false /* no start-up exit: src/facilitator-start.cjs fetches the kinds */)));
if (MPP_SESSION) app.use((req, res, next) => (req.fizzlCredits || req.fizzlInternal ? next() : MPP_SESSION.middleware(req, res, next)));
if (MPP) app.use((req, res, next) => (req.fizzlCredits || req.fizzlInternal || req.mppPaid ? next() : MPP.middleware(req, res, next)));
app.use((req, res, next) => (req.fizzlCredits || req.mppPaid ? next() : paywall(req, res, next)));
app.use(signPaidResponses(SIGNER, Object.keys(ROUTES)));
app.use(createCheckRouter());
app.use(createTokenRouter());
app.use(createTokenVerdictRouter({ signer: SIGNER, publicUrl: PUBLIC_URL }));
app.use(createApprovalsRouter());
app.use(createScreenRouter());
app.use(createInjectionRouter());
if (creditStore) app.use(creditsRouter(express, { store: creditStore, costs: CREDIT_COSTS, publicUrl: PUBLIC_URL }));

// The OFAC SDN list for GET /v1/screen: loaded now, re-checked every hour (OFAC_SDN=off skips it, e.g. locally).
if (process.env.OFAC_SDN !== "off") startOfacSync();
if (process.env.PHISHING_LIST !== "off") startPhishingListSync();

// Last: a 5xx is answered as JSON and reported to Sentry when SENTRY_DSN is set (src/error-report.js).
const errorReporter = createErrorReporter({ dsn: process.env.SENTRY_DSN, service: "presign-guard", release: JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8")).version });
app.use(errorReporter.expressHandler());
errorReporter.installProcessHooks();

// All headers of a request together. Node stops at 16 KB (431), and a payment with post-quantum signatures can be larger.
http.createServer({ maxHeaderSize: 32 * 1024 }, app).listen(PORT, () => {
  console.log(`presign-guard on :${PORT} (${NETWORK}${MAINNET ? ", MAINNET" : ""})`);
  // BACKGROUND_JOBS=off: a second copy (the old host while moving) answers requests but pings no one and settles no
  // MPP sessions (src/mpp-session.js).
  if (process.env.BACKGROUND_JOBS === "off") {
    console.log("[jobs] BACKGROUND_JOBS=off: no IndexNow and no MPP session sweep in this copy");
    return;
  }
  // Tell Bing (and so ChatGPT search and Copilot) about the pages; on Render only.
  indexNow.scheduleIndexNow({ host: new URL(PUBLIC_URL).host, urls: SITEMAP_PATHS.map((p) => PUBLIC_URL + p) });
});
