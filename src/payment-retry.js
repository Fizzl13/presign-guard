// x402's payment-identifier extension: the 402 declares it, the buyer's client sends an id with the payment and keeps
// it when it retries after a lost answer (a timeout, a dropped connection). A retry with an id this service already
// answered, for the same route and input and the same payer, gets that answer again and is not settled a second time.
// Only answers whose payment settled (a PAYMENT-RESPONSE header and a status below 400) are kept, so a failed
// settlement never leaves a free answer behind. In memory: a restart forgets them, and the retry is then a new payment.
//
// The same id with another request (another route, query or body) is refused with a 409 before anything settles, as the
// extension's specification asks (payment_identifier.md, "Request Binding"): it is a client's mistake, and a second
// purchase would charge it for that. An id is used from the moment a request with it runs until that request failed
// without a charge, else for as long as answers are kept. The exception is a Concordium transfer already on chain: that
// money has moved, so a refusal would leave the buyer with neither the money nor an answer. It is a new purchase, known by
// its own transaction (which PAYMENT-RESPONSE names); the id's first purchase keeps its request and its answer.
import { createHash } from "node:crypto";
import { PAYMENT_IDENTIFIER, declarePaymentIdentifierExtension, extractPaymentIdentifier } from "@x402/extensions/payment-identifier";

export const paymentIdentifierExtension = { [PAYMENT_IDENTIFIER]: declarePaymentIdentifierExtension() };
const KEPT_HEADERS = ["content-type", "payment-response", "cache-control"];
const SWEEP_MS = 10 * 60_000;
const sha = (text) => createHash("sha256").update(text).digest("hex");
const MISMATCH = {
  error: "This payment id was already used for another request. Nothing was charged for this one. Repeat that request exactly to get its answer again, or send this one with a new payment id.",
  code: "request_mismatch",
};

function decodePayment(header) {
  try { return JSON.parse(Buffer.from(String(header), "base64").toString("utf8")); } catch { return null; }
}
// Who pays: the payer of an EVM "exact" payment, the hash of a Concordium transaction already sent. Other networks
// carry the payer inside a signed transaction, so "" there: the id alone tells the buyer apart.
const payerOf = (payment) => String(payment?.payload?.submittedTransaction?.hash ?? payment?.payload?.authorization?.from ?? "").toLowerCase();

export function createPaymentRetry({ ttlMs = 86_400_000, max = 2000, maxBytes = 256 * 1024, maxUsed = 20_000, stuckMs = 15 * 60_000, now = () => Date.now() } = {}) {
  const answers = new Map(); // key → { status, headers, body, until }, oldest first
  const used = new Map(); // buyer (id and payer) → { request, until }: which request the id was used for

  function prune() {
    const t = now();
    for (const [key, a] of answers) {
      if (answers.size > max || a.until <= t) answers.delete(key);
      else break;
    }
  }
  function use(buyer, entry) {
    used.delete(buyer);
    used.set(buyer, entry);
    if (used.size > maxUsed) used.delete(used.keys().next().value);
    return entry;
  }
  // Also when nobody comes by with a payment id: an expired answer leaves memory within ten minutes.
  setInterval(() => { prune(); for (const [buyer, u] of used) if (u.until <= now()) used.delete(buyer); }, SWEEP_MS).unref();

  function middleware(req, res, next) {
    const header = req.get("payment-signature");
    const payment = header ? decodePayment(header) : null;
    const id = payment ? extractPaymentIdentifier(payment) : null;
    if (!id) return next();
    const request = `${req.method} ${req.originalUrl} ${req.body === undefined ? "" : sha(JSON.stringify(req.body))}`;
    const buyer = `${id} ${payerOf(payment)}`;
    const key = `${request} ${buyer}`;
    prune();
    const stored = answers.get(key);
    if (stored && stored.until > now()) {
      // The stored answer carries its PAYMENT-RESPONSE, but nothing is paid now, and this request's own header is never
      // verified: no Fizzl Pass credit for it (fizzl-vault.js).
      res.locals.noVaultCredit = true;
      res.status(stored.status);
      for (const [name, value] of Object.entries(stored.headers)) res.setHeader(name, value);
      return res.end(stored.body);
    }
    const mark = sha(request);
    const known = used.get(buyer);
    const before = known && known.until > now() ? known : null;
    if (before && before.request !== mark) {
      res.locals.noVaultCredit = true;
      return res.status(409).set("Cache-Control", "no-store").json(MISMATCH);
    }
    // Used while this request runs; a request that never ends lets go of it after stuckMs.
    const mine = before ? null : use(buyer, { request: mark, until: now() + stuckMs });
    let sent = null;
    const send = res.send.bind(res);
    res.send = (body) => { sent = body; return send(body); };
    // The paywall holds the response back until the payment has settled, and calls this end then, also when the buyer
    // is gone ("finish" never comes in that case).
    const end = res.end;
    res.end = function (...args) {
      res.end = end;
      if (res.statusCode < 400 && res.getHeader("payment-response")) {
        use(buyer, { request: mark, until: now() + ttlMs });
        const body = sent == null ? null : Buffer.isBuffer(sent) ? sent : Buffer.from(typeof sent === "string" ? sent : JSON.stringify(sent));
        if (body && body.length <= maxBytes) {
          const headers = {};
          for (const name of KEPT_HEADERS) if (res.getHeader(name) != null) headers[name] = String(res.getHeader(name));
          answers.delete(key);
          answers.set(key, { status: res.statusCode, headers, body, until: now() + ttlMs });
          prune();
        }
      } else if (mine && used.get(buyer) === mine) used.delete(buyer);
      return end.apply(res, args);
    };
    next();
  }

  return { middleware, size: () => answers.size };
}
