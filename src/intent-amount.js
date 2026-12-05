// The amount in the agent's intent against the amount signing grants, without AI (5 Dec 2026). An agent that says
// "swap 10 USDC for ETH" and is about to approve far more USDC than that, or an unlimited amount, gets
// INTENT_AMOUNT_EXCEEDED (orange: ask the user). The AI intent check (jev.js intentCheck) reads the same intent, but it
// can be off or not answer; this rule always runs, so a huge exact approval below the "unlimited" line is never green
// when the intent named a small amount of that token. Like the AI check it never makes a verdict red.
//
// Only amounts written next to the token's own symbol count ("10 USDC", "10USDC", "USDC 10"), or a dollar amount
// ("$10", "10 dollars", "10 USD") for a USD stablecoin. Anything else is not read, so it can't misfire.

const USD_STABLES = new Set(["USDC", "USDT", "DAI", "USDBC", "USDC.E", "USDT0", "PYUSD", "USDS", "FDUSD", "USD1", "USDE", "GHO", "LUSD", "FRAX", "TUSD", "USDP", "BUSD"]);
const NUM = String.raw`(\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)`;
// More than the intent by over 5% (rounding, a fee) counts as more.
const SLACK_NUM = 105n, SLACK_DEN = 100n;

const clean = (s) => s.replace(/,/g, "");
const escape = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// The amounts the intent names for a token symbol: ["10", "2.5"], as written.
export function intentAmounts(intent, symbol) {
  if (typeof intent !== "string" || !intent || typeof symbol !== "string" || !symbol) return [];
  const text = intent.slice(0, 500);
  const sym = escape(symbol);
  const out = [];
  const patterns = [new RegExp(String.raw`(?<![\w.])${NUM}\s?${sym}(?![\w])`, "gi"), new RegExp(String.raw`(?<![\w])${sym}\s?${NUM}(?![\d.])`, "gi")];
  if (USD_STABLES.has(symbol.toUpperCase())) {
    patterns.push(new RegExp(String.raw`\$\s?${NUM}(?![\d.])`, "g"), new RegExp(String.raw`(?<![\w.])${NUM}\s?(?:usd|dollars?)(?![\w])`, "gi"));
  }
  for (const re of patterns) for (const m of text.matchAll(re)) out.push(clean(m[1]));
  return out;
}

// "10.5" with 6 decimals -> 10500000n; null when it doesn't fit.
export function toBaseUnits(amount, decimals) {
  if (!/^\d+(\.\d+)?$/.test(amount) || !Number.isInteger(decimals) || decimals < 0 || decimals > 36) return null;
  const [whole, frac = ""] = amount.split(".");
  return BigInt(whole) * 10n ** BigInt(decimals) + BigInt((frac + "0".repeat(decimals)).slice(0, decimals) || "0");
}

// grants: the decoded grants ({ token, spender, amount, unlimited, mode }); meta: token -> { symbol, decimals }.
// Returns [{ code, severity, subject, details }].
export function intentAmountReasons(intent, grants, meta) {
  const reasons = [];
  for (const g of grants || []) {
    if (g.allForAll || !g.token) continue;
    const m = meta.get(g.token);
    if (!m?.symbol || !Number.isInteger(m.decimals)) continue;
    const named = intentAmounts(intent, m.symbol).map((a) => [a, toBaseUnits(a, m.decimals)]).filter(([, u]) => u !== null);
    if (!named.length) continue;
    const [said, most] = named.reduce((a, b) => (b[1] > a[1] ? b : a));
    const over = g.unlimited || (g.amount !== null && g.amount * SLACK_DEN > most * SLACK_NUM);
    if (!over) continue;
    reasons.push({
      code: "INTENT_AMOUNT_EXCEEDED", severity: "orange", subject: g.spender,
      details: { token: g.token, symbol: m.symbol, intent_amount: said, granted: g.unlimited ? "unlimited" : g.amount.toString(), decimals: m.decimals, decidedBy: "rule" },
    });
  }
  return reasons;
}
