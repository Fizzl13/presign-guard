// Partner API keys (the same as ichimoku-signal's partner-keys.js and x402-doctor's lib/partner-keys.js, 4 Dec 2026).
// A marketplace that bills its own buyers, such as Orthogonal (orthogonal.com, the data marketplace for agents), calls
// the paid routes with one API key instead of an x402 payment and pays Fizzl per call afterwards.
// PARTNER_API_KEYS holds "name=key" pairs, comma separated (for example "orthogonal=<long random key>"); Frits sets it
// in Render. The key comes in as X-API-Key or as Authorization: Bearer <key>. Without the variable nothing changes.
// A key that doesn't match is a 401, never a free call; a request with a payment, a credit key or a Fizzl Pass is left
// to the paywall as before.
import crypto from "node:crypto";

export const MIN_KEY_LENGTH = 24;
const NAME = /^[a-z0-9][a-z0-9-]{0,31}$/;

const digest = (s) => crypto.createHash("sha256").update(String(s)).digest();

// The configured partners as [{ name, hash }]. Pairs with a bad name or a key under 24 characters are left out.
export function parsePartnerKeys(value) {
  const out = [];
  for (const pair of String(value || "").split(",")) {
    const i = pair.indexOf("=");
    if (i < 1) continue;
    const name = pair.slice(0, i).trim().toLowerCase();
    const key = pair.slice(i + 1).trim();
    if (!NAME.test(name) || key.length < MIN_KEY_LENGTH) continue;
    out.push({ name, hash: digest(key) });
  }
  return out;
}

// The key the request carries, or null: X-API-Key first, else a Bearer token (an MPP "Payment" credential is not one).
export function keyOf(req) {
  const h = req.headers || {};
  const x = Array.isArray(h["x-api-key"]) ? h["x-api-key"][0] : h["x-api-key"];
  if (typeof x === "string" && x.trim()) return x.trim();
  const m = /^Bearer\s+(\S+)\s*$/i.exec(String(h.authorization || ""));
  return m ? m[1] : null;
}

const carriesPayment = (req) => Boolean(req.headers["payment-signature"] || req.headers["x-payment"] || req.headers["x-credit-key"] || req.headers["x-fizzl-pass"] || /^Payment\s/i.test(req.headers.authorization || ""));

// Middleware for the paid routes. priceOf(req) gives the call's price in dollars, or null for a free route.
// On a good key it sets req.fizzlCredits = { partner, usd, cost: 0 }, which skips the paywall (as for vault calls).
export function partnerKeys({ value = process.env.PARTNER_API_KEYS, priceOf } = {}) {
  const partners = parsePartnerKeys(value);
  const middleware = (req, res, next) => {
    if (!partners.length || req.fizzlCredits || req.fizzlInternal || carriesPayment(req)) return next();
    const usd = priceOf(req);
    if (!(usd > 0)) return next();
    const key = keyOf(req);
    if (!key) return next();
    const given = digest(key);
    const hit = partners.find((p) => crypto.timingSafeEqual(p.hash, given));
    res.set("Cache-Control", "private, no-store");
    if (!hit) return res.status(401).json({ error: "invalid_api_key", message: "This API key is not known here. Pay with x402 instead, or ask the marketplace you came from." });
    req.fizzlCredits = { partner: hit.name, usd, cost: 0 };
    next();
  };
  middleware.enabled = partners.length > 0;
  return middleware;
}
