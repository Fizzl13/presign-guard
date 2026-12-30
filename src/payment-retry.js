// x402's payment-identifier extension: the 402 declares it, the buyer's client sends an id with the payment and keeps
// it when it retries after a lost answer (a timeout, a dropped connection). A retry with an id this service already
// answered, for the same route and input and the same payer, gets that answer again and is not settled a second time.
//
// The answer is kept when the handler has ended the response, not when it reached the buyer: a buyer that hung up
// while the work was still going on gets it too. A retry that comes while the first request is still running waits for
// it, and hears the same when that one fails: only a request sent after that starts a new purchase.
//
// Kept are answers whose payment settled (a PAYMENT-RESPONSE header and a status below 400), so a failed settlement
// never leaves a free answer behind; an answer whose payment was sent while nobody said how that ended, for when the chain does (see
// below); and what a route marks with res.locals.keepForRetry (Fizzl Pay's "your CCD was
// sent back", for a payment that was on chain before the answer).
//
// What shows that a retry comes from the buyer is the id: it is the buyer's secret, so a client should pick a random one.
// (A payment without an id is remembered only when it was sent and nobody said how that ended: handleBare.)
// The payment itself is not checked again. Where the payer can be read it must be the same too: on EVM the
// authorization's `from`. A Concordium transaction the buyer already sent (submittedTransaction) counts by its hash,
// which is public on chain: another transaction is another payment that has already moved money, never a retry.
//
// The same id with another request (another route, query, body or sealing key) is refused with a 409 before anything
// settles, as the extension's specification asks (payment_identifier.md, "Request Binding"): it is a client's mistake, and
// a second purchase would charge it for that. The exception is a CCD transfer already on chain: that money has moved, so a
// refusal would leave the buyer with neither the money nor an answer. It is a new purchase, known by its own transaction
// (which PAYMENT-RESPONSE names); the id's first purchase keeps its request and its answer. An answer of its own that is
// still there always goes first, also under an id that later got another request.
//
// The terms of the payment (scheme, network, asset, amount, payTo) are part of it too: on other terms the same request is refused
// with that 409 as well, also when its answer is there and nothing would be sent. The refusal says so (`reason: payment_terms`), and
// that the payment sent first still gets the answer: that buyer may be looking for a lost one, and shouldn't buy it twice.
//
// What an id was used for is in one of these states:
//   running  its request is being worked on: nothing has been sent to settle
//   sent     its payment went to settle, and nobody said it settled. Written down, with the answer, before it is sent
//            (beforeSettle), so a server that stops right after sending still knows. It may have moved the money, so the
//            id stays with its request until the chain says how it ended (src/payment-rail.js):
//              landed  the buyer paid, so a retry gets the answer that was made for it, and nothing is charged
//              never   the id is free
//              open    refused (409) until the payment can't land any more, and the chain can't take that back
//              unknown refused (409) too. On a network this can't read the same payment may go again, once the request that
//                      sent it is over: a chain takes it only once, and nothing is ever given there on the
//                      chain's word
//            What was read, and where, goes along with every answer it decided: CHECK_HEADER, and `check` in a refusal. With it goes
//            the nonce of the payment in the request itself, and on a request that got the id what became of the earlier one
//   paid     settled: the id stays with that purchase, also when its answer is no longer kept
//   refunded a CCD transfer that was sent back: the same request may go again
// All of it ends after a week (holdMs); answers are kept for a day (ttlMs). For a payment whose end nobody knew by then, that
// week is this service's own limit, not proof that it failed: the refusal says until when (held_until). After it the id is
// free, and for another week (rememberMs) a purchase with it says why: expired_unknown. That is what this service had found
// out by the end of the hold, not what the chain shows: nobody asked again in that week, or nobody could say. The chain isn't
// asked any more then. When the end was found out in time, there is no second week. Then the id is forgotten.
//
// An answer on the chain's word is given at once, also while the chain can still take that payment back (paid_provisional).
// Once it can't, the chain is asked again, also when nobody comes by. What it says then goes along with that answer from there on, in
// a header of its own (RECHECK_HEADER) next to the first one, which stays as it was:
//   pending              not looked at again yet, or neither of the next two shown yet; never after decide-by
//   paid_confirmed       the payment is there, for longer than the margin
//   settlement_vanished  it isn't, and it can't land any more
//   unresolved           after decide-by neither was shown, by a look that was carried out to its end
// The first process that knows writes it down, and it stays that. Only the record comes of it: the buyer keeps the answer
// and isn't charged.
//
// Next to each of these words, in both headers and in `check`, goes how often it was found before: src/verdict-evidence.js.
// A request that failed before its payment was sent frees the id. If a next request brings another payment, the chain is
// asked about the first one all the same.
//
// One payment pays one answer. Each request that works for an id is a run with a number of its own. Before its payment is
// sent, the run writes three things down under that number: the id is its (one run at a time, also when two processes run
// next to each other: the second one's payment is stopped), the authorization is its, and its answer. (That a payment is sent
// once at a time, and not again once it paid, with an id or without, is src/payment-lock.js. That no other request is worked for
// with it meanwhile is `working` below.) An answer is given on
// the chain's word only when all three still name the same run. An authorization that is also sent for something else, here
// (a paid MCP tool, a call without an id), over MPP (noteSent) or at another Fizzl service on the same store, is nobody's from
// then on. So is one the facilitator refused in so many words: when it landed all the same, somebody else sent it, perhaps
// for an answer of theirs. And the other way round: an authorization that gave its answer on the chain's word is never sent
// again (a facilitator may still say "settled" for one it broadcast earlier). The chain's word is for a payment whose end
// nobody told: a crash, a timeout, a facilitator in trouble.
//
// How long all this is remembered goes along with every answer to a request that brings a payment (RETENTION_HEADER), and with
// `retention` in a refusal: a used payment for a week after it was used and after it ran out (src/payment-lock.js), an id for a
// week, an answer for a day. A payment that ran out longer ago is refused as well, but as one that nobody here can tell anything
// about any more (payment_retention_expired), never as one that was used. Where a payment doesn't say when it runs out (every
// network but EVM and Concordium) the week counts from its use, and after that it is the facilitator's to refuse. That a payment
// was sent and nobody said how it ended is remembered as long as that it was used: it may be sent again, and when it is refused
// then, that is no reason to sign a new one.
//
// In memory, and with a store (src/answer-store.js) also outside this process, so a restart doesn't lose them.
import { AsyncLocalStorage } from "node:async_hooks";
import { createHash, randomBytes } from "node:crypto";
import { authorizationOf, lookUp } from "./payment-rail.js";
import { createPaymentLock, keyOf, endOf, AMBIGUOUS } from "./payment-lock.js";
import { PAYMENT_IDENTIFIER, declarePaymentIdentifierExtension, extractPaymentIdentifier } from "@x402/extensions/payment-identifier";

const paymentIdentifierExtension = { [PAYMENT_IDENTIFIER]: declarePaymentIdentifierExtension() };
// How the chain was read, on every answer that depended on it: a structured field, `branch=expired, verdict=free, …`. On a
// purchase it says on what the id was freed.
const CHECK_HEADER = "x-payment-id-check";
const RECHECK_HEADER = "x-payment-id-recheck";
const checkField = (check) => Object.entries(check).map(([k, v]) => `${k.replace(/_/g, "-")}=${typeof v === "string" && /^\d| /.test(v) ? `"${v}"` : v}`).join(", ");
// The same in words, for the request that gets the id: not only that it is free, but what became of the payment that was read.
// Named by its nonce, and nothing about any other one: an id can have more signatures than these two (one of them let go after a
// week with an unknown end, one that never got as far as being sent), and this request's own payment may fail or hang too. One that
// ran out leaves its nonce free, so a buyer can sign that nonce again with a later end: there the end is named as well. An agent does
// what it reads here, so nothing says that signing again is safe.
const FATES = {
  expired: ({ valid_before }) => ` and valid-before ${valid_before} ran out unused, so it can't go through any more. This says nothing about any other payment, also not about one with the same nonce.`,
  cancelled: () => " was cancelled before it was used, so it can't go through any more. This says nothing about any other payment.",
  other_transfer: () => " can't go through any more: its nonce went to another transfer. This says nothing about any other payment.",
};
const noted = (check) => {
  if (check.verdict === "free" && FATES[check.branch]) return { ...check, note: `The payment with nonce ${check.nonce}${FATES[check.branch](check)}` };
  if (check.verdict !== "expired_unknown") return check;
  const one = check.nonce ? `the payment with nonce ${check.nonce}` : "the earlier payment with this id";
  return { ...check, note: `This service never found out whether ${one} went through, and it still can if it hasn't run out. Look it up before you sign another one.` };
};
// The nonce of the payment in this request, next to the one that was read: with a new signature those two differ, and only this
// service sees both. It is this request's own: whoever hears a kept answer sent another one than the request that it was made for.
// Whatever a buyer wrote there, only 64 hex digits are repeated.
const nonceSent = (payment) => {
  const found = /^(?:0x)?([0-9a-f]{64})$/i.exec(text(payment?.payload?.authorization?.nonce));
  return found && `0x${found[1].toLowerCase()}`;
};
const withSent = (field, nonce) => field.replace(/, nonce-sent="0x[0-9a-f]{64}"$/, "") + (nonce ? `, nonce-sent="${nonce}"` : "");
const RETENTION_HEADER = "x-payment-retention";
const KEPT_HEADERS = ["content-type", "payment-response", "cache-control", CHECK_HEADER];
// What a retry hears that waited for a request that failed: that same answer.
const FAILED_HEADERS = [...KEPT_HEADERS, "payment-required", "retry-after"];
const SWEEP_MS = 10 * 60_000; // expired answers leave memory within this, also when nobody comes by

function decodePayment(header) {
  try { return JSON.parse(Buffer.from(String(header), "base64").toString("utf8")); } catch { return null; }
}
// A buyer can send anything where a text belongs.
const text = (v) => (typeof v === "string" ? v : "");
// Who pays: the payer of an EVM "exact" payment, the hash of a Concordium transaction already sent. Other networks
// carry the payer inside a signed transaction, so "" there: the id alone tells the buyer apart.
const payerOf = (payment) => (text(payment?.payload?.authorization?.from) || text(payment?.payload?.submittedTransaction?.hash)).toLowerCase();

const sha = (what) => createHash("sha256").update(what).digest("hex");
// The payment itself, whatever id or request it came with. An authorization by its payer and nonce: written in another
// way it is still the same one.
function fingerprint(payment) {
  const payload = payment?.payload;
  const from = text(payload?.authorization?.from), nonce = text(payload?.authorization?.nonce), hash = text(payload?.submittedTransaction?.hash);
  if (from && nonce) return `auth:${text(payment.accepted?.network)}:${from}:${nonce}`.toLowerCase();
  if (hash) return `tx:${hash.toLowerCase()}`;
  return `payload:${sha(JSON.stringify(payload ?? null))}`;
}
const buyerOf = (payment, id) => `${id} ${payerOf(payment)}`;
// What the buyer says to pay: the option of the 402 that the paywall took this payment for. An EVM address can be written in two ways.
// The amount doesn't count in a coin whose price moves: our dollar price is another amount of it a minute later, and a buyer who
// signs again for a lost answer would be refused for that. (The mint is $AFUEL's.)
const MOVING = new Set(["CCD", "XRP", "8Qj1i5Q8DJ1HJW2rEpdzED47jNi2f5XvaqwykqQQpump"]);
function offerOf(payment) {
  const { scheme, network, asset, amount, payTo } = payment?.accepted ?? {};
  const address = (v) => (/^eip155:/.test(text(network)) ? text(v).toLowerCase() : text(v));
  return sha(JSON.stringify([text(scheme), text(network), address(asset), MOVING.has(asset) ? "" : text(amount), address(payTo)]));
}
// was: an earlier use of the id, or its answer. One from before the terms were written down has none, and fits any.
const otherOffer = (was, offer) => Boolean(was?.offer) && was.offer !== offer;

// check: what src/payment-rail.js says about how it read the chain, when it did.
const refusal = (says, headers = {}) => ({ status: 409, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...(says.check && { [CHECK_HEADER]: checkField(says.check) }), ...headers }, says });
// How long a service remembers these, in ms (0: not at all).
const retentionOf = (used, id, answer) => ({ used_payment_seconds: Math.floor(used / 1000), payment_id_seconds: Math.floor(id / 1000), answer_seconds: Math.floor(answer / 1000) });
const retentionField = (retention) => Object.entries(retention).map(([k, v]) => `${k.replace("_seconds", "").replace("_", "-")}=${v}`).join(", ");
const mismatch = (check) => refusal({ error: "This payment id was already used for another request. Nothing was charged for this one. Send it again with a new payment id.", code: "request_mismatch", check });
const MISMATCH = mismatch();
const otherTerms = (check) => refusal({ error: "This payment id was already used for this request on other payment terms: another scheme, network, asset, amount or payTo. Nothing was charged for this one. To get the answer while it is kept (retention.answer_seconds), repeat that first request exactly, with the payment you sent then. Only to buy it once more, use a new payment id.", code: "request_mismatch", reason: "payment_terms", check });
const OTHER_TERMS = otherTerms();
const ALREADY_PAID = refusal({ error: "This payment id already paid for this request, and its answer is no longer kept. Nothing was charged for this one. To buy it again, send it with a new payment id.", code: "already_paid" });
// 409 and not 402: a client that only looks at the status signs a new payment for a 402, and would pay twice.
const SPENT = refusal({ error: "This payment was already used: it paid for an earlier request. It was not sent again, and nothing was charged for this one. If you lost that answer and its request carried a payment id, repeat it exactly, with the same id: most answers are kept for a day. To buy again, start with a request without a payment.", code: "payment_already_used" });
// The same goes for a payment that isn't sent because of another request, or because it is too old to know. By the reason below
// (NOT_SENT) that the paywall's 402 carries.
const NO_SECOND = {
  payment_already_used: SPENT,
  payment_in_use: refusal({ error: "This payment is being used by another request right now. It was not sent for this one, and nothing was charged for it. That request gets the answer; to buy another one, start with a request without a payment.", code: "payment_in_use" }, { "retry-after": "10" }),
  payment_id_in_use: refusal({ error: "Another request with this payment id is being paid. This payment was not sent, and nothing was charged for it. Send the same request again in a few seconds.", code: "payment_id_in_use" }, { "retry-after": "10" }),
  payment_retention_expired: refusal({ error: "This payment ran out longer ago than this service remembers used payments (retention.used_payment_seconds), so it can't tell any more whether this one paid for an answer. It was not sent, and nothing was charged for this request. Look it up on chain before you sign a new one. To buy, start with a request without a payment.", code: "payment_unknown", reason: "retention_expired" }),
  settlement_unclear: refusal({ error: "This payment was sent, and it isn't known whether it went through. There is no answer for this request. Look the payment up in your wallet before you sign a new one: if it went through and you got no answer for it, write to frits@fizzl.eu with its transaction. To buy, start with a request without a payment.", code: "payment_unknown", reason: "settlement_unclear" }),
  used_on_chain: refusal({ error: "The facilitator says that the chain has this payment already, and this service doesn't know what for. It was not sent again, and nothing was charged for this request. Look it up on chain before you sign a new one: if it paid this service and you got no answer for it, write to frits@fizzl.eu with its transaction. To buy, start with a request without a payment.", code: "payment_already_used", reason: "used_on_chain" }),
};
// What facilitators call that. One may put its own words after the reason ("…_nonce_already_used: authorization is used").
const CHAIN_HAS_IT = /nonce_(already_)?used(:|$)|^permit2_invalid_nonce(:|$)/;
// And that they are settling it already, or did so a moment ago.
const SETTLES_IT = /^(duplicate_settlement|already_settling)(:|$)/;
// The first word on a payment that was just sent, and of one without an id that was sent before: it is remembered here with its answer,
// so the same request with the same payment finds out.
const SAME_AGAIN = refusal({ error: "This payment was sent, and it isn't known yet whether it went through. There is no answer for this request yet. Don't sign a new payment: send this same request again, with this same payment, after Retry-After seconds. If the payment went through, you get your answer then.", code: "payment_unknown", reason: "settlement_unclear" }, { "retry-after": "10" });
// The same where this service can't read the chain (src/payment-rail.js): sending it again is the only way to find out.
const SEND_AGAIN = refusal({ error: "This payment was sent, and it isn't known yet whether it went through. There is no answer for this request yet. Don't sign a new payment: send this same request again, with this same payment, after Retry-After seconds. If it had not gone through, it is sent again and you get your answer when it settles. This service can't look this network up itself: if that doesn't settle either, look the payment up in your wallet before you sign a new one.", code: "payment_unknown", reason: "settlement_unclear" }, { "retry-after": "10" });
const OTHER_REQUEST = refusal({ error: "This payment was sent for another request, and it isn't known yet whether it went through. It was not sent for this one, and nothing was charged for it. Repeat that other request exactly, with this payment, to find out. Don't sign a new payment for it before that.", code: "payment_unknown", reason: "settlement_unclear" });
const NOT_KEPT = refusal({ error: "This payment was sent before, and it isn't known whether it went through. The answer that was made for it is no longer here, so it was not sent again. Look the payment up in your wallet before you sign a new one: if it went through and you got no answer for it, write to frits@fizzl.eu with its transaction.", code: "payment_unknown", reason: "settlement_unclear" });
// Where answers aren't kept for a retry.
const SPENT_FOR_GOOD = { payment_already_used: refusal({ error: "This payment was already used: it paid for an earlier request. It was not sent again, and nothing was charged for this one. If you lost what it paid for: an answer of this route isn't kept, so write to frits@fizzl.eu with that payment's transaction; for another route, when that request carried a payment id, repeat it exactly, with the same id. To buy again, start with a request without a payment.", code: "payment_already_used" }) };
// This request had the payment sent as well, and that failed, or nobody knows how it ended: so nothing is said here about what
// it cost.
const takenOver = ({ status, headers, says: { error, ...says } }) => ({ status, headers, says: { error: `Settling this payment for this request failed, or it isn't known how that ended, and by now ${says.code === "payment_already_used" ? "it counts as used" : "another request is using it"}. There is no answer for this one. Look the payment up in your wallet before you sign a new one.`, ...says } });
// The refusal of a payment after which nobody should sign a new one just like that, else null. why: the reason that the library or
// the facilitator gave. is: how the payment stands by now (standing). sent: it was sent for this request. own: other words for
// some of them. again: the same request with the same payment finds out: "sent" when it was just sent, "chain" when it was sent before
// and the chain can be asked about it, also after the facilitator said that the chain has it. "blind": just sent, where the chain
// can't be asked.
function noNewPayment(why, { is = null, sent = false, own = null, again = null } = {}) {
  const said = CHAIN_HAS_IT.test(why) ? "used_on_chain" : SETTLES_IT.test(why) ? "settlement_unclear" : why;
  const known = Object.hasOwn(NO_SECOND, said);
  // That nobody knows how it ended is the last thing to say: any other word tells more.
  if (!is && !known) return null;
  const name = is && !(is === "unclear" && known) ? NOT_SENT[is].reason : said;
  if (again && (name === "settlement_unclear" || (again === "chain" && name === "used_on_chain"))) return again === "blind" ? SEND_AGAIN : SAME_AGAIN;
  return sent && name !== "settlement_unclear" ? takenOver(NO_SECOND[name]) : (own?.[name] ?? NO_SECOND[name]);
}
// Around a paid route: x402's 402 with such a reason goes out as that 409. A 402 without a header of x402 is MPP's (src/mpp-pay.cjs):
// that one stays, whatever x402 payment came along. (A paid MCP tool has no status: overMcp below.)
// standing: how the payment that came with this request stands by now ("used", "in_use", "forgotten", "unclear" or null). A
// facilitator refuses a payment that another request sent a moment ago with a reason of its own, before or while it settles, and
// that is no reason to sign a new one either. run: this request's own (start, startBare). When its payment was sent and nobody said
// how that ended, that goes out as a 409 as well: x402's own 402 has an empty body then, and a 502 when the facilitator's answer
// couldn't be read. again: a function.
function notAgain(res, { standing = null, own = null, again = () => null, retention, run = null } = {}) {
  const send = res.send;
  const say = (why, body, how) => {
    const no = noNewPayment(why, { ...how, own, again: again() });
    if (!no) return send.call(res, body);
    res.locals.notSent = how?.is ? NOT_SENT[how.is].reason : why; // for the usage log
    res.removeHeader("payment-required");
    res.status(no.status).set(no.headers);
    return send.call(res, JSON.stringify({ ...no.says, retention }));
  };
  res.send = function (body) {
    const asks = res.getHeader("payment-required"), settled = res.getHeader("payment-response");
    const lost = Boolean(run?.unheard) && res.statusCode >= 400;
    if (!lost && (res.statusCode !== 402 || !(asks || settled))) return send.call(res, body);
    res.send = send; // Express calls this again for a body that isn't text yet
    const failed = text(decodePayment(settled)?.errorReason); // a facilitator may leave it out
    const why = failed || (settled || lost ? "" : text(decodePayment(asks)?.error));
    const how = { sent: (Boolean(settled) || lost) && !Object.hasOwn(NO_SECOND, failed) };
    // One that can't be told from another isn't written down, and all the same nobody knows how it ended.
    const open = how.sent && unheard(why) ? "unclear" : null;
    if (!standing) return say(why, body, { ...how, is: open });
    standing().then((is) => say(why, body, { ...how, is: is ?? open }));
    return res;
  };
}
const iso = (ms) => new Date(Math.min(ms, 253_402_300_799_000)).toISOString(); // up to the year 9999
const unreadable = (heldUntil) => refusal({ error: `An earlier payment with this id was sent, and this service can't tell whether it went through. Nothing was charged for this one. Look that payment up in your wallet: if it did not go through, send this request with a new payment id. This id is held until ${iso(heldUntil)}; that is this service's own limit, not proof that the payment failed.`, code: "payment_unknown", reason: "not_readable", held_until: iso(heldUntil) });
// terms: of that earlier payment (the rail's). The buyer can look it up on chain himself, but only by its own nonce: the payment
// he sends now with the same id may be another one.
const unclear = (heldUntil, terms) => refusal({ error: `An earlier payment with this id was sent, and what the chain shows doesn't tell whether it went through. Nothing was charged for this one. Send the same request again in a minute. If this stays, look that payment up in your wallet: if it did not go through, use a new payment id. This id is held until ${iso(heldUntil)}; that is this service's own limit, not proof that the payment failed.`, code: "payment_unknown", reason: "chain_unclear", held_until: iso(heldUntil), earlier_payment: lookUp(terms) }, { "retry-after": "30" });
const noNode = (terms) => refusal({ error: "An earlier payment with this id was sent, and this service can't look up right now whether it went through. Nothing was charged for this one. Send the same request again in a minute; to buy it separately now, use a new payment id.", code: "payment_unknown", reason: "chain_not_read", earlier_payment: lookUp(terms) }, { "retry-after": "30" });
const NO_STORE = refusal({ error: "This service can't look up right now what this payment id was used for, or its answer. Nothing was charged for this one. Send the same request again in a few seconds.", code: "payment_unknown", reason: "no_store" }, { "retry-after": "10" });
const NO_STORE_BARE = refusal({ ...NO_STORE.says, error: "This service can't look up right now what this payment was used for, or its answer. Nothing was charged for this request. Send the same request again in a few seconds, with this same payment." }, { "retry-after": "10" });
const STILL_RUNNING = refusal({ error: "This purchase is still running. Send the same request again in a few seconds for its answer; it is not charged twice.", code: "payment_id_in_use", reason: "still_running" }, { "retry-after": "10" });
const SETTLING = refusal({ error: "An earlier request with this payment id may still be settling its payment. Nothing was charged for this one. Send the same request again in a few seconds.", code: "payment_open", reason: "still_settling" }, { "retry-after": "10" });
// seconds comes from the buyer's own authorization (validBefore), which may name any year, or from the chain.
const openUntil = (seconds, now, check) => {
  const pending = check?.verdict === "pending_finality";
  const what = pending ? `The chain says that an earlier payment with this id did not go through, but its last blocks can still change; that is settled at ${iso(seconds * 1000)}` : `An earlier payment with this id can still go through until ${iso(seconds * 1000)}`;
  // It may land any moment, and then the answer is there.
  return refusal({ error: `${what}. Nothing was charged for this one. Send the same request again after that; to buy it separately now, use a new payment id.`, code: "payment_open", reason: pending ? "pending_finality" : "still_valid", check }, { "retry-after": String(Math.min(30, Math.max(10, Math.ceil(seconds - now / 1000)))) });
};
const landedAlone = ({ tx, check }, why = "but its answer is not kept here") => refusal({ error: `Your earlier payment with this id went through (${tx}), ${why}. Nothing was charged for this request. Write to frits@fizzl.eu with that transaction; to buy it again now, use a new payment id.`, code: "payment_landed", transaction: tx, check });
const landedLater = ({ tx, check }, why = "but its answer can't be looked up just now") => refusal({ error: `Your earlier payment with this id went through (${tx}), ${why}. Nothing was charged for this request. Send the same request again in a minute.`, code: "payment_landed", transaction: tx, check }, { "retry-after": "30" });
const landedShared = (is) => landedAlone(is, "but it may also have been sent for something else, or by someone else, so this service can't tell whether it already had an answer");
// Reasons of a facilitator that say it had trouble: the payment may be on its way. Any other says that it was not sent, or
// failed.
const TROUBLE = /^settle_failed(:|$)|unexpected|pending|time[_ ]?d?[_ ]?out|unavailable|internal|network_error|node|rpc|rate[_ ]?limit|congest/i;
// Why a payment is not sent (src/payment-lock.js).
const NOT_SENT = {
  ambiguous: { reason: "invalid_payload", message: "This payment's authorization can't be read. It was not sent." },
  in_use: { reason: "payment_in_use", message: "This payment is being used by another request right now. It was not sent for this one." },
  used: { reason: "payment_already_used", message: "This payment already went through for another request. It was not sent again." },
  forgotten: { reason: "payment_retention_expired", message: "This payment ran out longer ago than used payments are remembered here. It was not sent." },
  unclear: { reason: "settlement_unclear" }, // it was sent, and may be sent again
};
// Reasons after which the payment may have gone through all the same. Libraries say no more than that it failed also when they sent
// it and heard nothing back (@x402/evm, svm, avm, near, stellar, xrpl), when the chain refused it because it was there already, or
// when it went through and its receipt isn't what they looked for. The XRP Ledger's own no has a code that starts with tec.
const NO_WORD = /(^|_)unknown(_\w*error)?(:|$)|not_confirmed|submission|receipt|event_mismatch|block_height_exceeded|failed_to_execute|(transaction|settlement|confirmation|deployment)_failed(?!: tec)/;
const unheard = (why) => !why || TROUBLE.test(why) || NO_WORD.test(why) || SETTLES_IT.test(why);
// Or it did: a facilitator that is asked a second time may say only that the chain has it.
const mayHavePaid = (why) => unheard(why) || CHAIN_HAS_IT.test(why);
// Nobody paid over x402 before this: a time before it is no time a payment ran out.
const X402_FROM = Date.UTC(2025, 4, 1);
const UNKNOWN_END = { state: "unknown" };
const UNREAD = { state: "unread" }; // the store didn't say what the id was used for
const holdEnds = (use) => use.held ?? use.until; // when an id whose payment has an unknown end is let go
// What a promise gives, or `late` when that takes longer than ms.
const soon = (promise, ms, late) => {
  let timer;
  return Promise.race([promise, new Promise((resolve) => { timer = setTimeout(() => resolve(late), ms); timer.unref?.(); })]).finally(() => clearTimeout(timer));
};

// What each id was used for, by buyer (id and payer). One for all routes of a service, also when they keep their answers
// apart (buy-server.js), so an id used on one route isn't free on another; `service` keeps the ids of services that share a
// store apart. attach() it to the resource server that settles the payments. Entries are small; over max the oldest go.
// A store that doesn't answer doesn't stop a purchase: this process's own memory then decides alone. Except that a request
// with an id this process doesn't know hears "in a few seconds", until the store has been away for awayMs: another process may
// have sold it already.
// rememberMs: how long after holdMs an id whose payment had an unknown end is still known.
// lock: src/payment-lock.js, so that a payment is sent once at a time and pays one answer, whatever ids or requests it comes with.
function createUsedIds({ holdMs = 7 * 86_400_000, rememberMs = 7 * 86_400_000, awayMs = 60_000, shareAgainMs = [6_000, 30_000, 120_000], max = 20_000, stuckMs = 15 * 60_000, settleMs = 120_000, lookMs = 3000, store = null, service = "", rail = null, now = () => Date.now(), log = console, lock = createPaymentLock({ store, stuckMs, storeMs: settleMs, keepMs: holdMs, waitMs: lookMs, againMs: shareAgainMs, now, log }) } = {}) {
  const used = new Map(); // buyer → { run, request, offer, state: "sent" | "paid" | "refunded", payment: its fingerprint, terms: what the rail needs, ended: its request is over, at, held: until when the id is, until }; not written down: looked, over, check, noted
  const running = new Map(); // buyer → the request running now, see start()
  const unsent = new Map(); // buyer → the payment of a request that failed before it was sent: { payment, terms, at, until }
  const auths = new Map(); // authorization → { holder, answered, until }: the run it was sent for, or SHARED; answered on the chain's word
  // The run that the code running now belongs to. A payment sent outside a run's own request (an MCP tool, a call without an
  // id) has none, also when it carries the same id and payment.
  const context = new AsyncLocalStorage();
  const SHARED = "shared";
  const bare = new AsyncLocalStorage(); // the same for a payment without an id, see startBare()
  const unsure = new Map(); // payment (keyOf) → { over, until }: it was sent, and nobody said how that ended. over: the chain did later, it didn't land
  const working = new Map(); // payment (keyOf) → { payload, until }: found valid, and a request of this process is worked for now
  const nameAtWork = new WeakMap(); // that payment, as the hooks get it → its name there
  const holds = new WeakMap(); // the payment that was sent, as its hooks get it → its hold on the lock
  const mcpCall = new AsyncLocalStorage(); // what the hooks below hear of the payment of a paid MCP tool: { refused, sent, failed }, see overMcp
  let away = null; // { since, last }: the store doesn't say what an id or a payment was used for
  // It didn't say so just now. Whether that has lasted awayMs: only times that follow each other count, not two moments with a
  // while between them in which nobody asked.
  const longAway = () => {
    const t = now();
    away = away && t - away.last <= awayMs / 2 ? { since: away.since, last: t } : { since: t, last: t };
    return t - away.since >= awayMs;
  };
  const scope = service ? `${service} ` : "";
  const nameOf = (buyer) => `${scope}id-use ${buyer}`;
  // The authorization a payment carries (src/payment-rail.js). One name at every service on this store.
  const authOf = (payment, option) => (rail ? authorizationOf(payment, option) : null);
  const authOfTerms = (terms) => authOf({ payload: { authorization: terms } }, terms);
  const authName = (auth) => `sent-payment ${auth}`;
  const answeredName = (auth) => `answered-payment ${auth}`;
  const word = (what, until) => ({ status: 0, headers: {}, body: Buffer.from(what), until });
  // The same use of an id: read again from the store it is another object.
  const same = (a, b) => a.state === b.state && a.run === b.run && a.at === b.at;
  const live = (map, key) => { const e = map.get(key); return e && e.until > now() ? e : null; };
  // For a payment whose end isn't known. Written over when it is.
  const heldFor = () => ({ held: now() + holdMs, until: now() + holdMs + rememberMs });
  const letGo = (use) => use.state === "sent" && now() >= holdEnds(use);
  const warn = (what) => (err) => { log.warn?.(`[retry] ${what}: ${err.message}`); return null; };
  function put(map, key, entry, limit = max) {
    map.delete(key);
    map.set(key, entry);
    if (map.size > limit) map.delete(map.keys().next().value);
  }
  setInterval(() => { const t = now(); for (const map of [used, running, unsent, auths, unsure, working]) for (const [key, e] of map) if (e.until <= t) map.delete(key); }, SWEEP_MS).unref();

  const packed = ({ until, looked, over, check, noted, ...entry }) => ({ status: 0, headers: {}, body: Buffer.from(JSON.stringify(entry)), until });
  const unpacked = (found) => ({ ...JSON.parse(found.body.toString("utf8")), until: found.until });

  // Writes down in the store what this run used the id for, as this process knows it by then. When the store can't be written to
  // now, again later (shareAgainMs).
  function save(buyer, run, tried = 0) {
    const entry = live(used, buyer);
    if (!store || entry?.run !== run) return undefined;
    return store.put(nameOf(buyer), packed(entry), { kind: "small" }).catch((err) => {
      warn("id not stored")(err);
      if (tried < shareAgainMs.length) setTimeout(() => save(buyer, run, tried + 1), shareAgainMs[tried]).unref();
    });
  }
  // Writes down in the store that the id is this run's; false when another run was first. One run may come after a use that is
  // over: the first that says so. after: the one that this run was told is over. A hold that ended needs no telling: the store
  // may have been away when this run looked.
  async function first(buyer, entry, after) {
    const name = nameOf(buyer);
    // Once more when that fails: it may have been written all the same, and then it finds its own word.
    const claim = () => store.claim(name, packed(entry));
    const found = await claim().catch(claim);
    if (!found) return true;
    const there = unpacked(found);
    if (there.run === entry.run) return true;
    if (!(after && same(there, after)) && !letGo(there)) { put(used, buyer, there); return false; }
    const next = () => store.claim(`${name} after ${there.run} ${there.at}`, word(entry.run, now() + stuckMs));
    const was = await next().catch(next); // once more, as above
    if (was && was.body.toString("utf8") !== entry.run) return false;
    // Only over the use that was found: it may have run out just now, and then another run finds the name free.
    const over = () => store.replace(name, (is) => same(unpacked(is), there), packed(entry));
    try {
      for (let tries = 1; !(await over()); tries++) {
        const other = await store.claim(name, packed(entry));
        if (!other) break;
        // Still that use: only its end was written down meanwhile (endKnown).
        if (tries < 3 && same(unpacked(other), there)) continue;
        put(used, buyer, unpacked(other));
        return false;
      }
      put(used, buyer, entry);
    } catch (err) { warn("id not stored")(err); put(used, buyer, entry); save(buyer, entry.run); }
    return true;
  }
  // An authorization is about to be sent: writes down for which run, or that it is shared when it was sent for something else
  // too. false: it already gave its answer (answering), so it may not be sent. Who sends writes first and then looks for an
  // answer; who answers writes first and then looks who sent: whatever the order, one of the two sees the other.
  async function sending(auth, holder) {
    const answered = async () => live(auths, auth)?.answered || Boolean(await store?.get(answeredName(auth)).catch(warn("store")));
    // Looks before it writes too: a store that is slow says this first, and noteSent doesn't wait for the rest.
    if (await answered()) return false;
    const had = live(auths, auth);
    put(auths, auth, { holder: had && had.holder !== holder ? SHARED : holder, until: now() + holdMs }); // the same run: startBare
    return (await mark(auth)) || !(await answered());
  }
  // Writes down in the store whom this process holds an authorization for. true: nobody had sent it before. Another process may
  // hold it too, and must hear that it is shared: a store that can't be written to now is tried again later (shareAgainMs).
  async function mark(auth, tried = 0) {
    const mine = live(auths, auth);
    if (!mine || !store) return Boolean(mine) && mine.holder !== SHARED;
    try {
      if (mine.holder !== SHARED) {
        const there = await store.claim(authName(auth), word(mine.holder, mine.until), { always: true });
        if (!there) return true;
        if (there.body.toString("utf8") === mine.holder) return false; // written by an earlier try that seemed to fail
      }
      put(auths, auth, { ...live(auths, auth), holder: SHARED, until: mine.until });
      await store.put(authName(auth), word(SHARED, mine.until), { kind: "small", always: true });
    } catch (err) {
      warn("payment not stored")(err);
      if (tried < shareAgainMs.length) setTimeout(() => mark(auth, tried + 1), shareAgainMs[tried]).unref();
    }
    return false;
  }
  // This payment was sent and nobody says how that ended. Without a payment id nothing else would know that, and a facilitator
  // refuses it later in words that sound like a clear no: that it ran out, or that there is no money for it any more. Written down
  // before the hold on it is let go, so whoever sends it next finds it. A store that is slow holds nobody up for long.
  const unsureName = (key) => `unsure-payment ${key}`;
  function noWord(payment, option) {
    const key = keyOf(payment, option?.network);
    if (!key || key.endsWith(`:${AMBIGUOUS}`)) return;
    put(unsure, key, { over: false, until: lock.usedUntil(endOf(payment)) });
    return soon(writeUnsure(key), lookMs);
  }
  async function writeUnsure(key, tried = 0) {
    const mine = live(unsure, key);
    if (!store || !mine) return;
    await store.put(unsureName(key), word(mine.over ? "over" : "sent", mine.until), { kind: "small", always: true }).catch((err) => {
      warn("payment not stored")(err);
      if (tried < shareAgainMs.length) setTimeout(() => { if (live(unsure, key) === mine) writeUnsure(key, tried + 1); }, shareAgainMs[tried]).unref();
    });
  }
  // null: the store can't say, and this process doesn't know it. Until that has lasted awayMs, as for an id (before).
  async function isUnsure(payment) {
    const key = keyOf(payment);
    if (!key) return false;
    const mine = live(unsure, key);
    if (mine?.over) return false;
    if (!store) return Boolean(mine);
    // Another process may have heard from the chain since. A slow store holds nobody up for long.
    const said = await soon(store.get(unsureName(key)).then((there) => ({ there })).catch(warn("store")), lookMs, null);
    if (said) { away = null; return said.there ? said.there.body.toString("utf8") === "sent" : Boolean(mine); }
    const long = longAway();
    return mine ? true : long ? false : null;
  }
  function share(auth) {
    put(auths, auth, { ...live(auths, auth), holder: SHARED, until: now() + holdMs });
    return mark(auth);
  }
  // The chain's word on an entry's payment. A buyer may ask often, and many at once: the chain is asked again only 5 s after
  // its last answer, and never after a final one.
  function look(entry) {
    const was = entry.looked;
    if (!was || (was.done && !was.final && now() - was.at >= 5000)) {
      const looked = { done: false, final: false, at: 0 };
      looked.is = rail.outcome(entry.terms, entry.at).catch(() => UNKNOWN_END).then((is) => Object.assign(looked, { done: true, final: is.state === "never" || (is.state === "landed" && is.check?.verdict !== "paid_provisional"), at: now() }) && is);
      entry.looked = looked;
    }
    return entry.looked.is;
  }

  // Takes the lock on a payment that is about to be sent. network: the server's own word for it, not the buyer's.
  async function take(payment, option) {
    return lock.take(keyOf(payment, option?.network) ?? `:${AMBIGUOUS}`, { end: endOf(payment) });
  }
  // The first word on how a payment ended counts; a payment that was never sent has no hold.
  function over(paymentPayload, settled) {
    const hold = holds.get(paymentPayload);
    holds.delete(paymentPayload);
    hold?.done(settled);
    const key = nameAtWork.get(paymentPayload);
    if (key && working.get(key)?.payload === paymentPayload) working.delete(key);
  }

  // The request of this payment, when that has no id.
  const bareOf = (paymentPayload) => { const run = bare.getStore(); return run?.payment === fingerprint(paymentPayload) ? run : null; };

  // Used or in use, says standing: then this one stops here.
  function elsewhere(paymentPayload, is) {
    const run = context.getStore();
    if (is === "in_use" && run?.payment === fingerprint(paymentPayload)) run.lost = true; // maybe by another process with this same id
    return is ? stop(NOT_SENT[is]) : undefined;
  }

  // Stops a payment, with the reason.
  const stop = (no) => {
    const heard = mcpCall.getStore();
    if (heard) heard.refused = no.reason;
    return { abort: true, ...no };
  };

  const api = {
    retention: (answerMs, idMs = holdMs) => retentionOf(lock.keepMs, idMs, answerMs),
    attach(resourceServer) {
      resourceServer.onBeforeVerify(api.beforeVerify);
      resourceServer.onAfterVerify(api.verified);
      resourceServer.onVerifyFailure(api.notVerified);
      resourceServer.onBeforeSettle(api.beforeSettle);
      resourceServer.onAfterSettle(api.settled);
      resourceServer.onVerifiedPaymentCanceled(api.notSent);
      resourceServer.onSettleFailure(api.failed);
      return api;
    },
    // A facilitator may refuse a payment with an HTTP error, or not answer. Over HTTP the 402 says so; the MCP library makes
    // "Internal Server Error" of it (@x402/mcp). Handed over as a payment that isn't valid, the reason stays there too.
    async notVerified({ error }) {
      if (!mcpCall.getStore()) return;
      if (!error?.invalidReason || error.statusCode === 429 || error.statusCode >= 500) log.warn?.(`[retry] a payment over MCP could not be checked: ${JSON.stringify(String(error?.message).slice(0, 200))}`);
      return { recovered: true, result: { isValid: false, invalidReason: text(error?.message) } };
    },
    // How this payment stands: "used" when it gave its answer already, here or at another Fizzl service on this store, "in_use"
    // when another request has it now, "forgotten" when it ran out so long ago that nobody here would know, else null. A slow
    // store holds nobody up for long: whether the payment may be sent is asked again right before that (beforeSettle).
    async standing(payment) {
      const inLock = async () => { const key = keyOf(payment); return key ? lock.standing(key) : null; };
      const onChain = async () => {
        const auth = authOf(payment, payment?.accepted);
        return auth && auth !== "unreadable" && (live(auths, auth)?.answered || (await store?.get(answeredName(auth)).catch(warn("store")))) ? "used" : null;
      };
      // One that can't be read is refused by beforeSettle.
      const known = await soon(Promise.all([inLock, onChain].map((look) => look().catch(() => null))).then(([a, b]) => b ?? a), lookMs, null);
      const end = endOf(payment);
      return known ?? (end >= X402_FROM && now() >= end + lock.keepMs ? "forgotten" : null);
    },
    locked: (payment) => lock.standing(keyOf(payment)).catch(() => null),
    // Whether that is only because it gives the answer of this run on the chain's word (answering): one that couldn't be given then is
    // given later. Not when somebody settled it, or has it now.
    async givenBy(payment, { run, terms }) {
      const auth = authOfTerms(terms);
      if (!auth || (await lock.standing(keyOf(payment)))) return false;
      const mine = live(auths, auth);
      return (mine?.answered ? mine.holder : (await store?.get(answeredName(auth)))?.body.toString("utf8")) === run;
    },
    // For when it is refused: that, or "unclear" when it was sent before and nobody said how that ended. It may be sent again, so
    // this doesn't stop one. When the store doesn't answer, only this process's own memory says so. Asked after the lock: another
    // process writes it down before it lets go.
    async refusedAs(payment) {
      return (await api.standing(payment)) ?? ((await isUnsure(payment)) ? "unclear" : null);
    },
    // The chain showed that it did not go through and can't any more.
    neverWent(payment) {
      const key = keyOf(payment);
      if (!key) return;
      put(unsure, key, { over: true, until: lock.usedUntil(endOf(payment)) });
      writeUnsure(key);
    },
    // Before the facilitator is asked and any work is done, on every paid route and for every paid MCP tool. handle() below has
    // looked already for the payment of its own request.
    async beforeVerify({ paymentPayload }) {
      const one = context.getStore(), run = one?.payment === fingerprint(paymentPayload) ? one : bareOf(paymentPayload);
      return elsewhere(paymentPayload, run ? run.stands : await api.standing(paymentPayload));
    },
    // Right before the work starts. A payment is only claimed when it is sent (beforeSettle), and until then another request that
    // comes with it would be worked for as well, for nothing. Only a payment that was found valid counts, so nobody can keep one busy
    // that isn't his. In this process: two of them can still both do the work, and then one of the two is sent.
    async verified({ paymentPayload, requirements, result }) {
      const key = result.isValid && keyOf(paymentPayload, requirements.network);
      if (!key || key.endsWith(`:${AMBIGUOUS}`)) return undefined;
      // Asked again: it may have been sent, or have paid, while this one was verified.
      const is = (await api.standing(paymentPayload)) ?? (live(working, key) ? "in_use" : null);
      if (is) return elsewhere(paymentPayload, is);
      // No longer than a request counts as running: then a retry takes over.
      nameAtWork.set(paymentPayload, key);
      put(working, key, { payload: paymentPayload, until: context.getStore()?.until ?? now() + stuckMs });
      return undefined;
    },
    // A payment that is sent without beforeSettle (src/mpp-pay.cjs): it has its answer there. { refused }: it must not be sent
    // (src/payment-lock.js says why), else a hold on it: done(settled, why) says how it ended, why with the facilitator's reason
    // when it didn't settle. A store that is slow holds nobody up for long.
    async noteSent(payment, option) {
      const hold = await api.hold(payment, option);
      return hold.refused ? hold : { ...hold, async done(settled, why) {
        if (!settled && mayHavePaid(text(why))) await noWord(payment, option);
        return hold.done(settled);
      } };
    },
    async hold(payment, option, holder = SHARED) {
      const auth = authOf(payment, option);
      if (auth === "unreadable") return { refused: "ambiguous" };
      const from = Date.now();
      const hold = await take(payment, option);
      if (hold.refused || !auth || (await soon(sending(auth, holder), Math.max(lookMs - (Date.now() - from), lookMs / 4), true))) return hold;
      hold.done(false);
      return { refused: "used" };
    },
    async settled({ paymentPayload }) {
      over(paymentPayload, true);
      // The lock says "used" from here on, also when this process stops before its answer has left. Where the chain can't be
      // asked, nothing else would lead a retry to that answer.
      const run = context.getStore();
      if (run?.kept && run.payment === fingerprint(paymentPayload) && !live(used, run.buyer)?.terms) api.paid(run.buyer, run);
    },
    // The facilitator's word on a payment that did not settle. It gave no answer, so it may be sent again.
    async failed({ paymentPayload, requirements, result, error }) {
      const why = text((result ?? error)?.errorReason);
      const heard = mcpCall.getStore();
      if (heard) Object.assign(heard, { sent: true, failed: why });
      const lost = unheard(why), run = context.getStore(), one = bareOf(paymentPayload), terms = rail?.describe(paymentPayload, requirements) ?? null;
      const how = lost && (terms ? "sent" : "blind");
      if (run?.payment === fingerprint(paymentPayload)) run.unheard = how;
      if (one) one.unheard = how;
      if (mayHavePaid(why)) await noWord(paymentPayload, requirements);
      // Before the hold is let go: who sends it next finds this.
      if (one && lost) await one.lost(terms).catch(warn("a lost payment not written down"));
      over(paymentPayload, false);
      // One that was sent before may have landed then: a no to the second time isn't about that. Nor when the store couldn't say.
      const auth = why && !TROUBLE.test(why) && !one?.was && !one?.unread ? authOf(paymentPayload, requirements) : null;
      if (auth && auth !== "unreadable") share(auth);
    },
    // What this process knows of the id: the request running with it, or what it was used for.
    known(buyer) {
      const last = live(used, buyer);
      return live(running, buyer) ?? (last?.over ? null : last);
    },
    // What it was used for before this request, also before this process started. over: that use is over, the id is free. UNREAD
    // when nobody can say.
    async before(buyer) {
      const mine = live(used, buyer);
      // Free by now, so another process may have used it again.
      const over = mine && (mine.over || letGo(mine));
      // Sent by another process, that may have written since how it ended.
      const waiting = mine?.state === "sent" && !over && !mine.terms && !mine.ended;
      // Its hold is over, and the store doesn't have it, or can't say: another process may know how it ended (endKnown).
      const own = mine && letGo(mine) ? null : mine;
      if ((mine && !over && !waiting) || !store) return mine;
      try {
        const found = await store.get(nameOf(buyer));
        away = null;
        const entry = found && found.until > now() ? unpacked(found) : null;
        if (!entry) return own;
        if (mine && same(mine, entry)) { if (entry.ended) mine.ended = true; return mine; }
        put(used, buyer, entry);
        return entry;
      } catch (err) {
        warn("store")(err);
        const long = longAway();
        return waiting || long ? own : UNREAD;
      }
    },
    // What the store has of the id by now, over what this process remembered.
    async reread(buyer) {
      const there = await store?.get(nameOf(buyer)).catch(warn("store"));
      if (there && there.until > now()) put(used, buyer, unpacked(there));
      return live(used, buyer);
    },
    // A run. save(): keeps the answer as it is now, for when only the chain knows that it was paid. go(next): the request's
    // own work, and nothing else, belongs to it. after: the use of the id that it comes after.
    start(buyer, request, payment, { offer, save = async () => {} } = {}) {
      const mine = { run: randomBytes(12).toString("hex"), buyer, request, offer, state: "running", payment, save, after: null, sent: false, stopped: false, lost: false, until: now() + stuckMs, going: false };
      put(running, buyer, mine);
      mine.end = () => { if (running.get(buyer) === mine) running.delete(buyer); };
      mine.go = (next) => { mine.going = true; return context.run(mine, next); };
      return mine;
    },
    // The request of a payment without an id. run: the same for each time that this request comes with this payment, also when the
    // store can't say that it did before, so that its answer stays that of this payment; another one at each service. was: what its payment was used for before,
    // when that was sent, nobody said how it ended, and it goes again now. lost(terms): called when it was sent and nobody said how
    // that ended.
    startBare(payment, { run, stands = null, was = null, unread = false, lost }) {
      const mine = { run, payment, stands, was, unread, lost, at: now(), unheard: false };
      mine.go = (next) => bare.run(mine, next);
      return mine;
    },
    // Writes down that nobody said how this payment without an id ended. A store that is slow holds nobody up for long.
    async lost(buyer, { run, at }, { request, offer, payment, terms }) {
      put(used, buyer, { run, request, offer, state: "sent", payment, terms, ended: true, at, ...heldFor() });
      if (store) await soon(save(buyer, run), lookMs);
    },
    // It settled after all, so from here on the lock says that it is used.
    async forget(buyer, { run }) {
      if (live(used, buyer)?.run === run) used.delete(buyer);
      await store?.replace(nameOf(buyer), (found) => unpacked(found).run === run, null).catch(warn("id not stored"));
    },
    // Sent, and nobody said how that ended. Asked by who pays a seller first (x402 Doctor's Fizzl Buy): that is done once for a payment. null:
    // nobody can say now.
    unsure: isUnsure,
    // The last moment before a payment is sent. Never throws: that would stop the settlement.
    async beforeSettle({ paymentPayload, requirements }) {
      const auth = authOf(paymentPayload, requirements);
      // Nobody signs like that, and it could not be told apart from the same payment sent elsewhere.
      const no = (refused) => stop(NOT_SENT[refused]);
      if (auth === "unreadable") return no("ambiguous");
      try {
        const run = context.getStore();
        const mine = run && !run.sent && run.payment === fingerprint(paymentPayload) ? run : null;
        if (mine) mine.sent = true;
        const one = mine ? null : bareOf(paymentPayload);
        if (one && !one.was) one.at = now();
        const hold = await (mine ? take(paymentPayload, requirements) : api.hold(paymentPayload, requirements, one?.run));
        if (hold.refused) {
          // in_use: maybe by another process with this same id, so nothing is said about the id being free.
          if (mine) {
            Object.assign(mine, { stopped: true, lost: hold.refused === "in_use" });
            // Who sent it may have done so for this id: then the next request with it hears that.
            await api.reread(mine.buyer);
          }
          return no(hold.refused);
        }
        holds.set(paymentPayload, hold); // let go by the hooks below: settled, failed, or notSent when this one stops it
        if (!mine) return undefined;
        const { buyer, request, offer, payment, after } = mine;
        // older: the runs of this same payment before this one, where nobody can say how it ended (a network this can't read).
        if (after?.state === "sent" && !after.over) mine.older = [...(after.older ?? []), after.run].slice(-10);
        const entry = { run: mine.run, request, offer, state: "sent", payment, terms: rail?.describe(paymentPayload, requirements) ?? null, at: now(), ...heldFor(), ...(mine.older && { older: mine.older }) };
        // The id first. When another process works for it too, one of the two payments is enough, and the first one there keeps
        // its authorization and its answer.
        if (store && !(await first(buyer, entry, after).catch((err) => { warn("id not stored")(err); return true; }))) {
          mine.stopped = mine.lost = true;
          return stop({ reason: "payment_id_in_use", message: "Another request with this payment id is being paid. This payment was not sent." });
        }
        put(used, buyer, entry);
        const [may] = await Promise.all([auth ? sending(auth, mine.run) : true, mine.save()]);
        if (!may) { mine.stopped = true; return no("used"); }
      } catch (err) { if (auth) share(auth); warn("before settling")(err); }
      return undefined;
    },
    // state: "refunded" when the money went back. after: its answer on the way to the store. Who reads there that the id is
    // paid must find the answer too.
    paid(buyer, { run, request, offer, payment }, { state = "paid", after = null } = {}) {
      const entry = { run, request, offer, state, payment, at: now(), until: now() + holdMs };
      put(used, buyer, entry);
      Promise.resolve(after).then(() => save(buyer, run));
    },
    // Sent, but by a way that doesn't call beforeSettle.
    sent(buyer, { run, request, offer, payment }) {
      const entry = { run, request, offer, state: "sent", payment, terms: null, ended: true, at: now(), ...heldFor() };
      put(used, buyer, entry);
      store?.put(nameOf(buyer), packed(entry), { kind: "small" }).catch(warn("id not stored"));
    },
    // The request that sent this payment is over, and nobody said that it settled. Where the chain can't be asked, the same
    // payment may go again from now on, also from another process.
    ended(buyer, { run }) {
      const entry = live(used, buyer);
      if (entry?.run !== run || entry.state !== "sent") return;
      entry.ended = true;
      if (!entry.terms) store?.put(nameOf(buyer), packed(entry), { kind: "small" }).catch(warn("id not stored"));
    },
    // The chain showed how this payment ended, so that isn't unknown when its hold is over: no second week.
    async endKnown(buyer, entry, tried = 0) {
      if (!entry.held || (!tried && entry.noted)) return;
      entry.until = entry.held;
      entry.noted = true;
      try { await store?.replace(nameOf(buyer), (found) => same(unpacked(found), entry), packed(entry)); } catch (err) {
        warn("id not stored")(err);
        if (tried < shareAgainMs.length) setTimeout(() => api.endKnown(buyer, entry, tried + 1), shareAgainMs[tried]).unref();
        else entry.noted = false; // with the next request, then
      }
    },
    // A payment that was found valid, but not sent: its request failed, or beforeSettle stopped it.
    async notSent({ paymentPayload, requirements }) {
      over(paymentPayload, false);
      const id = extractPaymentIdentifier(paymentPayload);
      if (!id) return;
      const buyer = buyerOf(paymentPayload, id), payment = fingerprint(paymentPayload);
      const mine = context.getStore();
      if (mine?.payment === payment && !mine.sent) mine.stopped = true;
      const terms = rail?.describe(paymentPayload, requirements);
      if (terms) put(unsent, buyer, { payment, terms, at: now(), until: now() + holdMs }, 2000);
    },
    // How the payment of an earlier use ended: { state: "landed", tx } | { state: "never" } | { state: "open", until } |
    // { state: "unknown" }.
    async outcome(entry) { return rail && entry.terms ? look(entry) : UNKNOWN_END; },
    // The payment of this earlier use landed and gives its answer now: from here on it isn't sent again (sending). false: it
    // was sent for something else too, so it gives none. null: the store can't say now.
    async answering({ terms, run }) {
      const auth = authOfTerms(terms);
      const mine = live(auths, auth);
      if (mine && mine.holder !== run) return false;
      if (!store && !mine) return false;
      const until = lock.usedUntil(terms.validBefore * 1000);
      put(auths, auth, { holder: run, answered: true, until });
      if (!store) return true;
      if (mine) await mark(auth); // when that failed as it was sent
      try {
        await store.put(answeredName(auth), word(run, until), { kind: "small", always: true });
        const there = await store.get(authName(auth));
        return there?.body.toString("utf8") === run && live(auths, auth)?.holder === run;
      } catch (err) { warn("store")(err); return null; }
    },
    // A payment this service did not send, and all the same went through (whoever holds a signed authorization can send
    // it): what the chain says of it, else null.
    async sentByOthers(buyer, payment) {
      const entry = live(unsent, buyer);
      if (!entry || entry.payment === payment) return null;
      const is = await soon(look(entry), lookMs, null); // slow nodes don't hold up a new purchase for long
      if (!is) return null;
      if (is.state === "landed") {
        // Sent for another purchase, here or at another Fizzl service: that one has its answer.
        const auth = authOfTerms(entry.terms);
        if (!live(auths, auth) && !(await store?.get(authName(auth)).catch(() => null))) return { ...is, entry };
      }
      if (unsent.get(buyer) === entry) unsent.delete(buyer);
      return null;
    },
    // The payment itself, whatever id, request or wording it came with: on chain an authorization is one.
    moneyOf: ({ terms, payment }) => (terms && authOfTerms(terms)) || payment,
    // Where there is no 402 of x402 to look at (MCP, MPP): what a buyer hears instead of being asked for a new payment, when that
    // could be paying twice; else null. why: the reason why this one wasn't taken. sent: it went to settle for this request. An
    // answer isn't kept there.
    // before: it isn't looked at yet. One that was sent, and nobody said how that ended, may be sent again then.
    async refusalOf(payment, { why = "", sent = false, before = false } = {}) {
      const open = sent && unheard(why);
      const is = await (before ? api.standing : api.refusedAs)(payment);
      const no = noNewPayment(why, { is: is ?? (open ? "unclear" : null), sent, own: SPENT_FOR_GOOD });
      return no && { ...no, says: { ...no.says, retention: api.retention(0, 0) } };
    },
    // A paid MCP tool has no status, and its library answers a payment that isn't taken with a new one to sign, whatever the
    // reason (@x402/mcp). Here the result says why, and offers nothing to sign when it shouldn't. call: runs the tool.
    async overMcp(payment, call) {
      const heard = {};
      const out = await mcpCall.run(heard, call);
      const asks = out?.isError && out.structuredContent;
      if (!payment || !asks?.accepts) return out;
      const { refused, sent = false, failed } = heard;
      const no = await api.refusalOf(payment, { why: refused ?? failed ?? text(asks.error), sent });
      if (!no && !sent && !refused) return out;
      const again = Number(no?.headers["retry-after"]);
      // The library loses the reason of a settlement that was stopped or threw.
      const says = no ? { ...no.says, ...(again && { retry_after: again }) } : { ...asks, error: `Payment settlement failed: ${failed ?? refused}` };
      return { ...out, structuredContent: says, content: [{ type: "text", text: JSON.stringify(says) }] };
    },
    size: () => used.size,
    forgetLooks() { for (const map of [used, unsent]) for (const e of map.values()) delete e.looked; }, // for tests
  };
  return api;
}

// maxBytes: a larger answer is not kept; maxTotalBytes: over it the oldest go. waitMs: how long a retry waits for the
// first request; maxWaiting: how many may, over all buyers. stuckMs: a request that never ends stops counting as running.
// settleMs: how long a payment sent by another process, which didn't say how it ended, may still be settling.
// onLanded({ work, tx, payer }): what a route does once it is paid never ran for a payment that only the
// chain knows of. Such a route sets res.locals.afterPaid to what it takes (plain JSON); that is kept with the answer and
// comes back here as `work`, before the buyer gets the answer. When it throws, the buyer hears payment_landed.
// onUnpaid({ work }): this payment didn't land and no longer can, so what the route did for it may go.
// payFirst: making an answer pays a seller (buy-server.js), so while nobody can say whether a payment was sent before, none is made.
// evidence: src/verdict-evidence.js, one for all routes of a service. Without it nothing is said about how often.
// decideMs: how long after the margin it is decided at the latest whether a payment is there that an answer was given on while the
// chain could still take it back. lagMs: how much later than the margin that is looked at first, for nodes that are a few seconds
// behind; recheckAgainMs: the wait before the second time, twice as long each time after that.
function createPaymentRetry({ ttlMs = 86_400_000, holdMs = 7 * 86_400_000, rememberMs, decideMs = 3_600_000, lagMs = 5000, recheckAgainMs = 30_000, max = 2000, maxBytes = 256 * 1024, maxTotalBytes = 64 * 1024 * 1024, waitMs = 60_000, maxWaiting = 200, stuckMs = 15 * 60_000, settleMs = 120_000, store = null, service = "", rail = null, onLanded = null, onUnpaid = null, payFirst = false, evidence = null, awayMs, shareAgainMs, lookMs = 3000, now = () => Date.now(), log = console, lock, used = createUsedIds({ holdMs, rememberMs, awayMs, shareAgainMs, lookMs, stuckMs, settleMs, store, service, rail, now, log, lock }) } = {}) {
  const scope = service ? `${service} ` : "";
  const retention = used.retention(ttlMs);
  // With how often its verdict was found before. entry: what the payment is known by (used.moneyOf). Waits for nothing.
  const graded = (check, entry) => (check && evidence ? { ...check, ...evidence.of(check.verdict, used.moneyOf(entry)) } : check);
  const answers = new Map(); // key → { status, headers, body, offer, until }, oldest first
  const running = new Map(); // key → a promise of how that request ended: its answer when it failed, else true
  const landing = new Map(); // key of a payment without an id → its answer on the chain's word, being looked up
  const looks = new WeakMap(); // the recheck of an answer → what this process knows of it, see recheck()
  let waiting = 0;
  let total = 0; // bytes of all bodies in answers

  function forget(key) {
    const a = answers.get(key);
    if (a) { total -= a.body.length; answers.delete(key); }
  }
  function prune() {
    const t = now();
    // All of them: an answer read back from the store is older than its place in the map.
    for (const [key, a] of answers) if (a.until <= t) forget(key);
    for (const key of answers.keys()) {
      if (answers.size <= max && total <= maxTotalBytes) break;
      forget(key);
    }
  }
  setInterval(prune, SWEEP_MS).unref();
  const keep = (key, answer) => { forget(key); answers.set(key, answer); total += answer.body.length; prune(); };
  const kept = (key) => { const a = answers.get(key); return a && a.until > now() ? a : null; };

  // What is known by now of the payment under an answer that was given while the chain could still take it back. r goes with the
  // answer: { run, terms, at: when it was sent, tx, from: when to look, by: from then on it is never "pending" any more }. null:
  // nobody can say now: another process may have decided it and the store doesn't answer, or the time is up and this look
  // didn't get to its end (within ms, or at all). The next one can say.
  async function recheck(buyer, r, ms = 20_000) {
    if (!looks.has(r)) looks.set(r, { terms: r.terms, at: r.at });
    const mine = looks.get(r);
    if (mine.said) return mine.said;
    const name = `${scope}recheck ${buyer} ${r.run}`;
    const read = (found) => (mine.said = JSON.parse(found.body.toString("utf8")));
    try {
      const there = await store?.get(name);
      if (there) return read(there);
      if (now() < r.from) return { verdict: "pending" };
      const { state, tx, skipped, check: { verdict, ...check } = {} } = (await soon(used.outcome(mine), ms, null)) ?? { skipped: true };
      const late = now() >= r.by;
      const word = state === "never" ? "settlement_vanished" : state === "landed" && verdict === "paid" ? "paid_confirmed" : late && !skipped ? "unresolved" : null;
      if (!word) return late ? null : { verdict: "pending" };
      const said = { verdict: word, ...(word !== "unresolved" && check), ...(word === "paid_confirmed" && { transaction: tx }) };
      const first = await store?.claim(name, { status: 0, headers: {}, body: Buffer.from(JSON.stringify(said)), until: r.by + ttlMs });
      if (first) return read(first);
      mine.said = said;
      graded(said, r); // it counts, also when nobody asks for this answer again
      if (word === "settlement_vanished") log.error?.(`[retry] an answer was given on a payment that the chain took back (${r.tx})`);
      if (word === "unresolved") log.warn?.(`[retry] an answer was given on a payment (${r.tx}), and it isn't known whether the chain kept it`);
      return said;
    } catch (err) { log.warn?.(`[retry] recheck: ${err.message}`); return null; }
  }
  // Looks by itself, so that it is decided when nobody asks again: also right at the time that it must be, and when nobody could
  // say then, some more times while the answer is kept (until).
  function watch(buyer, r, until, tried = 0) {
    const next = recheckAgainMs * 2 ** (tried - 1);
    const wait = !tried ? Math.max(r.from - now(), 0) : now() < r.by ? Math.min(next, r.by - now()) : next;
    if (now() + wait >= until) return;
    setTimeout(async () => {
      const said = await recheck(buyer, r);
      if (!said || said.verdict === "pending") watch(buyer, r, until, tried + 1);
    }, wait).unref();
  }

  // payment: the one in this request.
  async function give(res, a, buyer, payment, kept = retention) {
    const said = a.recheck && graded(await recheck(buyer, a.recheck, lookMs), a.recheck);
    if (said) res.set(RECHECK_HEADER, checkField({ ...said, decide_by: Math.floor(a.recheck.by / 1000) }));
    // The stored answer carries its PAYMENT-RESPONSE, but nothing is paid now, and this request's own header is never
    // verified: no Fizzl Pass credit for it (src/fizzl-vault.js).
    res.locals.noVaultCredit = true;
    res.status(a.status);
    const nonce = nonceSent(payment);
    for (const [name, value] of Object.entries(a.headers)) res.setHeader(name, name === CHECK_HEADER ? withSent(value, nonce) : value);
    const check = a.says?.check && { ...a.says.check, ...(nonce && { nonce_sent: nonce }) };
    return res.end(a.says ? JSON.stringify({ ...a.says, ...(check && { check }), retention: kept }) : a.body);
  }

  const answerOf = (res, sent, names) => {
    const headers = {};
    for (const name of names) if (res.getHeader(name) != null) headers[name] = String(res.getHeader(name));
    return { status: res.statusCode, headers, body: Buffer.isBuffer(sent) ? sent : Buffer.from(sent == null ? "" : typeof sent === "string" ? sent : JSON.stringify(sent)) };
  };

  // Waits until the running request has ended, the retry's own caller is gone, or time is up (false).
  async function waitFor(done, res, ms) {
    let timer, gone;
    waiting += 1;
    try {
      return await Promise.race([
        done,
        new Promise((resolve) => { timer = setTimeout(() => resolve(false), ms); gone = () => resolve(false); res.once("close", gone); }),
      ]);
    } finally { waiting -= 1; clearTimeout(timer); res.removeListener("close", gone); }
  }

  // Rejects when the store can't say.
  const inStore = async (key) => {
    const a = store ? await store.get(`${scope}${key}`).catch((err) => { log.warn?.(`[retry] store: ${err.message}`); throw err; }) : null;
    return a && a.until > now() ? a : null;
  };
  const none = () => null;
  // Another process may have ended the purchase since this one looked for its answer.
  const ownOf = (key) => async () => { const a = await inStore(key); if (a) keep(key, a); return a; };
  // Whether it is there now.
  const toStore = async (key, answer, options) => {
    try { await store?.put(`${scope}${key}`, answer, options); return Boolean(store); } catch (err) { log.warn?.(`[retry] not stored: ${err.message}`); return false; }
  };
  // An answer whose payment went to settle and nobody said it settled, by the run that made it. A name of its own, so it is
  // never taken for a paid one, nor for another run's: only the chain's word gives it to the buyer.
  const waitingOf = (buyer, { run }) => `unpaid ${buyer} ${run}`;
  // UNREAD: the store can't say, so nobody hears that it is gone.
  const waitingAnswer = async (name) => kept(name) ?? (await soon(inStore(name).catch(() => UNREAD), lookMs, UNREAD));
  // Its payment can't land any more.
  async function discard(name) {
    const work = onUnpaid && (kept(name) ?? await inStore(name).catch(none))?.work;
    forget(name);
    await store?.del(`${scope}${name}`).catch(() => {});
    if (work) try { await onUnpaid({ work }); } catch (err) { log.warn?.(`[retry] unpaid work not undone: ${err.message}`); }
  }

  // Two processes may each have made an answer for a payment without an id, when one of them couldn't look (handleBare): the one that
  // is in the store is given, by both, and only what goes with that one is released.
  async function firstOf(name, mine) {
    if (!store) return mine;
    try { return (await store.claim(`${scope}${name}`, mine, { kind: "waiting" })) ?? mine; } catch (err) {
      log.warn?.(`[retry] store: ${err.message}`);
      return (await inStore(name)) ?? mine; // it may be full
    }
  }

  // The payment of an earlier use landed: its answer, or why there is none. own: looks for an answer that another process gave.
  // name: of the answer that waits for it. again: the payment, when it may be sent again for this same run (handleBare).
  async function landedNow(key, buyer, before, is, own, name = waitingOf(buyer, before), again = null) {
    let alone = await used.answering(before);
    // One that may go again has one run for each time: who sends it takes the lock first and then looks for an answer, and here it is
    // the other way around, so one of the two sees the other.
    if (alone && again && (await used.locked(again))) alone = null;
    if (alone === null) return landedLater(is);
    let waited, mine;
    try {
      waited = alone && ((again && kept(name) ? await firstOf(name, kept(name)) : kept(name)) ?? await inStore(name));
      if (!waited) mine = await own();
    } catch { return landedLater(is); }
    const { work, ...a } = waited || {};
    if (!waited) {
      if (mine) return mine;
      if (!alone) return landedShared(is);
      log.error?.(`[retry] paid (${is.tx}) and its answer is gone`);
      return landedAlone(is);
    }
    if (work) {
      try { await onLanded({ work, tx: is.tx, payer: before.terms.from }); } catch (err) {
        log.error?.(`[retry] paid (${is.tx}), but what it paid for could not be released: ${err.message}`);
        return landedLater(is, "but what it paid for could not be released just now");
      }
    }
    const receipt = { success: true, transaction: is.tx, network: before.terms.network, payer: before.terms.from };
    const answer = { ...a, headers: { ...a.headers, "payment-response": Buffer.from(JSON.stringify(receipt)).toString("base64"), ...(is.check && { [CHECK_HEADER]: checkField(is.check) }) }, until: now() + ttlMs };
    if (is.check?.verdict === "paid_provisional") {
      const { margin_seconds: margin, observed_seconds: observed, event_block_time: since } = is.check;
      // by: from the chain's time, so that two processes that give this answer name the same moment.
      answer.recheck = { run: before.run, terms: before.terms, at: before.at, tx: is.tx, from: now() + (margin - observed + 1) * 1000 + lagMs, by: (since + margin) * 1000 + decideMs };
      watch(buyer, answer.recheck, answer.until);
    }
    keep(key, answer);
    used.paid(buyer, before, { after: toStore(key, answer) });
    return answer;
  }

  // What the id was used for before decides: null to go on with this request (before.check: what the chain said then), else the
  // answer it gets.
  async function decide(key, buyer, request, offer, payment, before) {
    const own = ownOf(key);
    if (before === UNREAD) return NO_STORE;
    if (before?.state === "sent" && !before.over && now() >= holdEnds(before)) {
      Object.assign(before, { over: true, check: graded({ verdict: "expired_unknown", held_until: Math.floor(holdEnds(before) / 1000), ...(before.terms && lookUp(before.terms)) }, before) });
    }
    if (!before || before.over) {
      // Again, for when the store couldn't take it then.
      if (before && before.check?.verdict !== "expired_unknown") used.endKnown(buyer, before);
      const is = await used.sentByOthers(buyer, payment);
      return is ? landedAlone({ ...is, check: graded(is.check, is.entry) }) : null;
    }
    // Used for something else than this. On other terms that only counts once it paid: until then it is the same purchase, and the
    // buyer hears how that payment stands.
    const other = before.request !== request, terms = !other && otherOffer(before, offer);
    if (before.state === "paid") {
      if (other) return MISMATCH;
      if (terms) return OTHER_TERMS;
      try {
        // When the store had no room for it as a paid answer, it is still there as the one that waited for its payment.
        const { work, ...a } = (await own()) ?? (await inStore(waitingOf(buyer, before))) ?? {};
        return a.body ? a : ALREADY_PAID;
      } catch { return NO_STORE; }
    }
    if (before.state === "refunded") return other ? MISMATCH : null; // that buyer may buy again, on terms of his choice
    const found = await used.outcome(before);
    const is = { ...found, check: graded(found.check, before) };
    if (is.state === "never" || is.state === "landed") used.endKnown(buyer, before);
    if (is.state === "never") {
      Object.assign(before, { over: true, check: is.check });
      await discard(waitingOf(buyer, before)); // the answer made for that payment goes too: another payment gets its own
      return decide(key, buyer, request, offer, payment, before);
    }
    if (other) return mismatch(is.check);
    if (is.state === "landed") return terms ? otherTerms(is.check) : landedNow(key, buyer, before, is, own);
    if (is.state === "open") return openUntil(is.until, now(), is.check);
    if (before.terms) return is.unclear ? unclear(holdEnds(before), before.terms) : noNode(before.terms);
    if (before.payment !== payment) return unreadable(holdEnds(before));
    if (terms) return OTHER_TERMS;
    // The chain takes it only once. But not while another process may still be settling it: then both could hear "settled". One
    // that stopped meanwhile never says so.
    return before.ended || now() - before.at > settleMs ? null : SETTLING;
  }

  // payment: its fingerprint. sentNow: the payment itself.
  async function handle(req, res, next, key, buyer, request, payment, sentNow) {
    const until = now() + waitMs, offer = offerOf(sentNow);
    const fits = (a) => (otherOffer(a, offer) ? OTHER_TERMS : a);
    // A loop: a request that ended without an answer to give (it hung for stuckMs) leaves the purchase to one of the
    // waiting retries, and the others wait for that one.
    for (;;) {
      const a = kept(key);
      if (a) return give(res, fits(a), buyer, sentNow);
      const busy = used.known(buyer);
      if (busy && (busy.request !== request || otherOffer(busy, offer))) {
        // Its own answer may be in the store all the same: bought before a restart, or before ids were remembered.
        const own = await inStore(key).catch(none);
        if (own) { keep(key, own); return give(res, fits(own), buyer, sentNow); }
        const no = busy.state !== "running" ? await decide(key, buyer, request, offer, payment, busy) : busy.request !== request ? MISMATCH : busy.going ? OTHER_TERMS : null;
        if (no) return give(res, no, buyer, sentNow);
        if (used.known(buyer) !== busy) continue; // else it doesn't stand in the way
      }
      // It isn't known yet whether that run on other terms may have the id: this one waits for that, and looks again.
      const others = busy?.request === request && otherOffer(busy, offer);
      const first = running.get(key);
      if (!first) break;
      const left = until - now();
      const ended = left <= 0 || waiting >= maxWaiting ? false : await waitFor(first, res, left);
      if (res.destroyed || res.writableEnded) return undefined; // nobody to answer, and nothing is bought for them
      if (ended.status) {
        // Those terms, or that payment: what was said is not about this request's.
        if (others || (ended.status === 409 && ended.payment && ended.payment !== payment)) continue;
        // Its 402 is about its own payment too. This one may have paid for something else, and then nobody should sign a new one.
        const no = ended.status === 402 && ended.payment !== payment && noNewPayment("", { is: await used.refusedAs(sentNow) });
        return give(res, no || ended, buyer, sentNow);
      }
      if (!ended) {
        return give(res, STILL_RUNNING, buyer, sentNow);
      }
    }
    let ended;
    const done = new Promise((resolve) => { ended = resolve; });
    running.set(key, done);
    let sent = null, worked = false;
    const mine = used.start(buyer, request, payment, {
      offer,
      save: async () => {
        if (sent === null) return;
        const answer = { ...answerOf(res, sent, KEPT_HEADERS), ...(res.locals.afterPaid && { work: res.locals.afterPaid }), offer, until: now() + ttlMs };
        if (answer.body.length > maxBytes) return;
        keep(waitingOf(buyer, mine), answer);
        mine.kept = !answer.work; // with work it is for onLanded, which needs the chain's word
        await toStore(waitingOf(buyer, mine), answer, { kind: "waiting" });
      },
    });
    const finish = (how = true) => { clearTimeout(stuck); if (running.get(key) === done) running.delete(key); ended(how); };
    const stuck = setTimeout(() => finish(), stuckMs);
    stuck.unref?.();
    let answer;
    try {
      const [found, before, stands] = await Promise.all([inStore(key).catch(none), used.before(buyer), used.standing(sentNow)]);
      if (found) keep(key, found);
      answer = found ? fits(found) : await decide(key, buyer, request, offer, payment, before);
      // Used or in use, perhaps by another process and for this same id: then that says more. If not, the paywall refuses it (beforeVerify).
      if (!answer && stands) answer = await decide(key, buyer, request, offer, payment, await used.reread(buyer));
      Object.assign(mine, { after: before, stands });
      // The same payment again where the chain can't be asked: what was made for it then is still there (madeBefore).
      if (!answer && before?.state === "sent" && !before.over && before.payment === payment) {
        const made = await waitingAnswer(waitingOf(buyer, before));
        if (made === UNREAD) answer = NO_STORE; else res.locals.madeBefore = made;
      }
    } catch (err) { mine.end(); finish(); throw err; }
    if (answer) { mine.end(); finish(answer); return give(res, answer, buyer, sentNow); }
    if (mine.after?.check) res.set(CHECK_HEADER, withSent(checkField(noted(mine.after.check)), nonceSent(sentNow)));
    if (mine.after?.check?.verdict === "free" && mine.after.payment === payment) used.neverWent(sentNow);
    // Hung up meanwhile: go on all the same. A CCD payment is on chain already, so stopping here would lose it.
    const send = res.send.bind(res);
    res.send = (body) => { sent = body; if (res.statusCode < 400) worked = true; return send(body); };
    notAgain(res, { standing: () => used.refusedAs(sentNow), again: () => mine.unheard || null, retention, run: mine });
    // The paywall holds the response back until the payment has settled, and calls this end then, also when the buyer
    // is gone ("finish" never comes in that case).
    const end = res.end;
    res.end = function (...args) {
      res.end = end;
      try {
        // Sent to settle: beforeSettle saw it. Without that, PAYMENT-RESPONSE says so, also when it failed; and a facilitator
        // whose answer can't be read gives an error without it, after the handler's own answer was fine.
        const settling = !mine.stopped && (mine.sent || res.getHeader("payment-response") || (worked && res.statusCode >= 400));
        const settled = res.statusCode < 400 && Boolean(res.getHeader("payment-response"));
        if (mine.lost && !res.headersSent) res.removeHeader(CHECK_HEADER); // the id was free, but another payment has it now
        mine.end();
        if (settled || res.locals.keepForRetry) {
          forget(waitingOf(buyer, mine));
          const answer = sent === null ? null : { ...answerOf(res, sent, KEPT_HEADERS), ...(settled && { offer }), until: now() + ttlMs }; // money sent back: any terms
          const small = answer && answer.body.length <= maxBytes;
          if (small) keep(key, answer);
          const after = Promise.resolve(small && toStore(key, answer));
          used.paid(buyer, mine, { state: settled ? "paid" : "refunded", after });
          if (mine.sent && store) after.then((there) => there && store.del(`${scope}${waitingOf(buyer, mine)}`)).catch(() => {}); // it ends by itself within a day
          // The same payment went before, and nobody could say how that ended. It settled now, and gives one answer: this one.
          if (settled) for (const run of mine.older ?? []) discard(waitingOf(buyer, { run }));
        } else if (mine.sent) used.ended(buyer, mine);
        else if (settling) used.sent(buyer, mine);
      } finally { finish(res.statusCode >= 400 ? { ...answerOf(res, sent, FAILED_HEADERS), payment } : true); }
      return end.apply(res, args);
    };
    return mine.go(next);
  }

  const paymentOf = (header) => (header ? decodePayment(header) : null);
  const unkept = used.retention(0, 0); // without an id, or on a route whose answers aren't kept
  const retentionFor = (payment) => (payment && extractPaymentIdentifier(payment) ? retention : unkept);
  const headerOf = (req) => req.get("payment-signature") || req.get("x-payment"); // the paywall reads both
  // For a paid route whose answers aren't kept for a retry: only the refusals.
  function refusals(req, res, next) {
    const payment = paymentOf(headerOf(req));
    if (payment) res.set(RETENTION_HEADER, retentionField(unkept));
    notAgain(res, { standing: payment && (() => used.refusedAs(payment)), own: SPENT_FOR_GOOD, retention: unkept });
    return next();
  }

  // What a retry must repeat. A sealed answer (x402 Doctor's) only opens with the key it was sealed to: another key, or
  // none, is another answer, so the key is part of it.
  function requestOf(req) {
    const input = req.body === undefined ? "" : sha(JSON.stringify(req.body));
    const sealedKey = req.get("x-sealed-delivery");
    return { input, sealed: sealedKey ? sha(sealedKey.trim()) : "-" };
  }

  // A payment without an id. Nothing is written down for it, until it is sent and nobody says how that ended (lost): then the
  // payment itself is the name of its request. The same request with it gets the answer that was made for it once the chain shows
  // that it landed. Until then it may go again as it is, and the chain takes it once. A payment is public once it is on the chain, and
  // an id is not: whoever has the payment and knows the whole request (its body too) gets such an answer. The names of the answers
  // hold that request, so what a store keeps doesn't open with the payment alone.
  async function handleBare(req, res, next, payment) {
    res.set(RETENTION_HEADER, retentionField(unkept));
    const print = fingerprint(payment), buyer = `bare ${print}`, offer = offerOf(payment);
    const { input, sealed } = requestOf(req), request = sha(`${req.method} ${req.originalUrl} ${input} ${sealed}`);
    const asked = sha(`answer to ${req.method} ${req.originalUrl} ${input} ${sealed}`); // written down nowhere
    const key = `bare-answer ${print} ${asked}`, waits = (use) => `${waitingOf(buyer, use)} ${asked}`;
    // Who has it first, and then what it was used for: that was written down before it was let go. In use, it stops at the paywall
    // (beforeVerify), also when it is let go meanwhile.
    const stands = await used.standing(payment);
    const later = () => give(res, NO_STORE_BARE, buyer, payment, unkept);
    let was = stands === "in_use" ? null : await soon(used.before(buyer), lookMs, UNREAD);
    // The store can't say. Then this doesn't stop a payment on most routes: the chain takes it once. Where a seller is paid first it
    // does, and one that is used may have its answer there.
    const unread = was === UNREAD;
    if (unread && (payFirst || stands === "used")) return later();
    // Used since: another process may have let it settle, or gave its answer, and only the store knows which.
    if (stands === "used" && was?.state === "sent" && !landing.has(key)) {
      was = await soon(used.reread(buyer), lookMs, UNREAD);
      const mine = was?.state === "sent" ? await soon(used.givenBy(payment, was).catch(() => UNREAD), lookMs, UNREAD) : true;
      if (was === UNREAD || mine === UNREAD) return later();
      if (!mine) was = null;
    }
    if (unread || (was && (was.over || now() >= holdEnds(was)))) was = null;
    const same = was?.request === request && !otherOffer(was, offer);
    if (was?.state === "paid") {
      const a = same && (await waitingAnswer(key));
      if (a === UNREAD) return later();
      if (a) return give(res, a, buyer, payment, unkept);
      was = null; // the lock says that it is used
    }
    if (was) {
      const found = await used.outcome(was), is = { ...found, check: graded(found.check, was) };
      if (is.state === "never") {
        used.neverWent(payment);
        if (same) { was.over = true; await discard(waits(was)); }
        was = null; // the facilitator refuses it: it ran out
      } else if (!same) return give(res, OTHER_REQUEST, buyer, payment, unkept);
      else if (is.state === "landed") {
        // Many may ask at once: what it paid for is released once.
        if (!landing.has(key)) landing.set(key, landedNow(key, buyer, was, is, ownOf(key), waits(was), payment).finally(() => landing.delete(key)));
        const a = await landing.get(key);
        return give(res, a.says ? { ...a, says: { ...a.says, error: a.says.error.replace("Your earlier payment with this id", "This payment").replace("; to buy it again now, use a new payment id", "") } } : a, buyer, payment, unkept);
      }
    }
    // It gives its answer on the chain's word (givenBy), and the chain can't be read just now.
    if (was && stands === "used") return give(res, SAME_AGAIN, buyer, payment, unkept);
    let sent = null;
    const answer = was && (await waitingAnswer(waits(was)));
    if (answer === UNREAD) return later();
    if (was) res.locals.madeBefore = answer;
    const mine = used.startBare(print, { run: sha(`run ${scope}${print} ${asked}`).slice(0, 24), stands, was, unread, lost: async (terms) => {
      if (sent !== null && !answer) {
        const made = { ...answerOf(res, sent, KEPT_HEADERS), ...(res.locals.afterPaid && { work: res.locals.afterPaid }), offer, until: now() + ttlMs };
        if (made.body.length <= maxBytes) {
          keep(waits(mine), made);
          await soon(toStore(waits(mine), made, { kind: "waiting" }), lookMs);
        }
      }
      if (!was) await used.lost(buyer, mine, { request, offer, payment: print, terms });
    } });
    const send = res.send.bind(res);
    res.send = (body) => { sent = body; return send(body); };
    notAgain(res, { standing: () => used.refusedAs(payment), again: () => mine.unheard || (was?.terms || unread ? "chain" : null), retention: unkept, run: mine });
    if (was) {
      const { end } = res;
      res.end = function (...args) {
        res.end = end;
        if (res.statusCode < 400 && res.getHeader("payment-response")) { discard(waits(was)); used.forget(buyer, was); }
        return end.apply(res, args);
      };
    }
    return mine.go(next);
  }

  // After the paywall, where making an answer costs money (buy-server.js): a payment that is sent again gives the answer that was
  // made for it the first time, and no seller is paid for it twice. Without that answer it isn't sent.
  function madeBefore(req, res, next) {
    const a = res.locals.madeBefore;
    if (a === undefined) return next();
    if (!a) return res.status(NOT_KEPT.status).set(NOT_KEPT.headers).send(JSON.stringify({ ...NOT_KEPT.says, retention: unkept }));
    for (const name of ["content-type", "cache-control"]) if (a.headers[name]) res.setHeader(name, a.headers[name]);
    return res.status(a.status).send(a.body);
  }

  function middleware(req, res, next) {
    const payment = paymentOf(req.get("payment-signature"));
    const id = payment ? extractPaymentIdentifier(payment) : null;
    if (!id) {
      const paid = paymentOf(headerOf(req)), name = paid && keyOf(paid);
      if (name && !name.endsWith(`:${AMBIGUOUS}`)) return handleBare(req, res, next, paid).catch(next);
      if (paid) res.set(RETENTION_HEADER, retentionField(unkept));
      notAgain(res, { standing: paid && (() => used.refusedAs(paid)), retention: unkept });
      return next();
    }
    res.set(RETENTION_HEADER, retentionField(retention));
    const { input, sealed } = requestOf(req);
    return handle(req, res, next, `${req.method} ${req.originalUrl} ${input} ${id} ${sealed} ${payerOf(payment)}`, buyerOf(payment, id), sha(`${req.method} ${req.originalUrl} ${input} ${sealed}`), fingerprint(payment), payment).catch(next);
  }

  const paidOnes = () => [...answers.keys()].filter((key) => !key.startsWith("unpaid ")).length;
  return { middleware, madeBefore, refusals, size: paidOnes, retentionFor, attach: used.attach, noteSent: used.noteSent, refusalOf: used.refusalOf, overMcp: used.overMcp, forgetLooks: used.forgetLooks };
}

export { createPaymentRetry, createUsedIds, notAgain, paymentIdentifierExtension };
