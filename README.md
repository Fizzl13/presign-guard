# presign-guard

[![x402 payable](https://x402-doctor.fizzl.eu/badge.svg?url=https%3A%2F%2Fpresign-guard.fizzl.eu%2Fv1%2Ftoken)](https://x402-doctor.fizzl.eu/trust?url=https%3A%2F%2Fpresign-guard.fizzl.eu%2Fv1%2Ftoken) · [Live status](https://x402-doctor.fizzl.eu/status) · [![presign-guard MCP connector on Glama](https://glama.ai/mcp/connectors/io.github.Fizzl13/presign-guard/badges/score.svg)](https://glama.ai/mcp/connectors/io.github.Fizzl13/presign-guard)

A pre-sign risk check for AI agents. Before an agent signs a transaction, approval, or EIP-712 signature, it pays a few cents per call over [x402](https://x402.org) and gets back a **green / orange / red** verdict with machine-readable reason codes. Optionally, it also gets a plain-language explanation in Dutch or English.

**Watch the 1-minute explainer:** [presign-guard.fizzl.eu/media/explainer.mp4](https://presign-guard.fizzl.eu/media/explainer.mp4)

[![presign-guard explainer video](public/media/explainer.jpg)](https://presign-guard.fizzl.eu/media/explainer.mp4)

**New: the token verdict in 45 seconds:** [presign-guard.fizzl.eu/media/token.mp4](https://presign-guard.fizzl.eu/media/token.mp4)

Part of [Fizzl](https://fizzl.eu).

## NEAR HACKATHON (tracks: AI Security & Defense, Agent Economy, Unstoppable DeFi)

**Demo video (2 min):** [watch on YouTube](https://youtu.be/TsTTRbaKNiA) · [demo post on X](https://x.com/x402fizzl/status/2120458980019601513). It shows a real run of `near/demo.mjs`: two transactions signed, four refused.

**The problem.** On NEAR an AI agent can be given a function-call key: it can only call the methods it names on one contract, without a deposit, within a gas allowance. That is the right sandbox for an agent with money. But the transactions and NEAR Intents messages an agent signs can take that sandbox apart: a full-access key added, the account deleted, code deployed over the wallet, a key added to NEAR Intents, a swap that gives far more than it gets, a deposit into a look-alike of `intents.near`. An agent reading a tool result or a web page can be talked into signing any of them.

**What we built for NEAR (in the hackathon window).** presign-guard, an existing pre-sign check for EVM, Solana, XRPL, Algorand and Stellar, now checks NEAR before an agent signs:

- **NEAR transactions** (`type: "near"`): base64 borsh (unsigned or signed), wallet-selector JSON or several transactions; every action judged, meta transactions by their inner actions. Red for a full-access key added, the account deleted, code deployed over the wallet, the last full-access key deleted (read from the account), `add_public_key` on intents.near, a forced `storage_unregister`, fake USDC/USDT/wNEAR (`ft_metadata`), look-alike accounts. Details: [NEAR transactions](#near-transactions).
- **NEAR Intents messages** (`nep413`): the message an agent signs to trade, also inside `execute_intents`. Red for a `token_diff` that only gives, or gives back less than half its value at NEAR Intents' own 1Click prices (orange under 90%), a key added, fake tokens received, look-alike receivers; orange for another verifier than intents.near or a deadline days away.
- **For trading agents (Unstoppable DeFi):** an agent that settles swaps through NEAR Intents signs a NEP-413 message, not a transaction. The price check above compares what it gives with what it gets at 1Click's own prices, so a bad quote, a tampered quote or a slipped-in key is refused before the agent signs.
- Every party screened against the OFAC SDN list; the same rules over MCP (`presign_check`, `presign_quick_check`).

The NEAR code: [src/near-tx.js](src/near-tx.js), [test/near-tx.test.mjs](test/near-tx.test.mjs), [near/demo.mjs](near/demo.mjs), and the wiring in src/presign-guard.js, src/mcp.js and src/discovery.js. Pull requests [#259](https://github.com/Fizzl13/presign-guard/pull/259), [#260](https://github.com/Fizzl13/presign-guard/pull/260) and [#261](https://github.com/Fizzl13/presign-guard/pull/261); everything before them is the existing product (baseline). Libraries: `@near-js/transactions` and `@near-js/utils` (decoding only), FastNEAR's public RPC, NEAR Intents' 1Click API (dry quotes and token prices).

**Try it (no keys, no money):**

1. `npm install && node near/demo.mjs`: an agent gets a real NEAR Intents quote (1 wNEAR to USDC, `dry: true`), builds the message it would sign, and checks it and five attacks. See: the honest swap green; a quote tampered to 30% of the value red (`NEAR_INTENTS_BAD_PRICE`); a key slipped into the swap red (`NEAR_INTENTS_KEY_ADDED`); a deposit into `intents-near.near` red (`NEAR_LOOKALIKE_ACCOUNT`); a prompt-injected full-access key red (`NEAR_FULL_ACCESS_KEY_ADDED`); a function-call key for intents.near only green. Each case also shows the live server's verdict.
2. Free, no install: `curl -s -X POST https://presign-guard.fizzl.eu/v1/check/quick -H 'content-type: application/json' -d '{"type":"near","tx":{"signerId":"alice.near","receiverId":"alice.near","actions":[{"type":"DeleteAccount","params":{"beneficiaryId":"thief.near"}}]}}'` and see `"verdict":"red"`.
3. `npm test`: the NEAR rules against a stand-in RPC (`test/near-tx.test.mjs`).

The full answer with reason codes (`POST /v1/check`) costs $0.01 over x402; the verdict-only `/v1/check/quick` and MCP `presign_quick_check` are free (10 an hour).

## Use it in a few lines: `presign-guard-wallet`

For agents on [viem](https://viem.sh), the npm package [`presign-guard-wallet`](https://www.npmjs.com/package/presign-guard-wallet) wraps the wallet so every `sendTransaction`, `writeContract` and `signTypedData` is checked first: green signs, orange stops (or asks), red never signs. Each verdict's signed receipt is verified before the wallet acts.

```js
import { guardWallet } from "presign-guard-wallet";

const wallet = guardWallet(walletClient, { pay, onOrange: "stop" }); // pay = an x402 fetch, $0.01 per check
await wallet.writeContract({ address: token, abi, functionName: "approve", args: [spender, amount] });
```

`npm install presign-guard-wallet viem @x402/fetch @x402/evm` · [source and options](https://github.com/Fizzl13/x402-examples/tree/main/guard-wallet)

## Endpoints

| Route | Price | Returns |
|---|---|---|
| `POST /v1/check` | $0.01 USDC | Verdict, reason codes, decoded subject |
| `POST /v1/check/explain` | $0.03 USDC | The same, plus a plain-language explanation (`lang: "nl"` or `"en"`) |
| `GET /v1/token?chain=…&address=…` | $0.01 USDC | Token verdict: grade, reason codes, one-line summary, market data (see below) |
| `POST /v1/token/verdict` | $0.01 USDC | The same token verdict for agents, as a JSON body: plus `decision`, a plain-language `take`, a `sell_check` (simulated on Base) and a signed `share` link (see [below](#token-verdict-for-agents-post-v1tokenverdict)) |
| `GET /v/token/<link>`, `…/card.png`, `…/card.svg` | free | The page and 1200x630 card (PNG and SVG) of a share link, rendered from the signed link itself |
| `GET /v1/approvals?chain=…&address=…` | $0.02 USDC | Wallet approval audit: every open token approval (EVM) or token delegation (Solana), its spender, and which to revoke (see below) |
| `GET /v1/screen?address=…` | $0.01 USDC | Wallet screen: any chain's address against the OFAC SDN list, plus theft and phishing reports for EVM (see below) |
| `GET /v1/screen/batch?address=…,…` | $0.15 USDC | Up to 25 addresses in one payment, each the same answer as `/v1/screen`, plus totals and the flagged ones first |
| `POST /v1/injection` | $0.01 USDC | Prompt-injection check: is a text your agent received (page, email, tool result, API answer, another agent's message) a trap? (see below) |
| `POST /v1/injection/quick` | free, shares the 10 calls/hour | The prompt-injection verdict only, for texts up to 8,000 characters |
| `POST /v1/check/quick` | free, shares the 10 calls/hour | The pre-sign verdict only, for the same body as `POST /v1/check` (as the MCP tool `presign_quick_check`) |
| `GET /v1/sanctions` | free | Open data: every digital currency address on the OFAC SDN list with its entry (name, programs, currency), the list's publish date; refreshed every hour. Solana addresses also carry their USDC and USDT token accounts, because a token transfer names that account and not the owner (ready for a denylist such as a Privy condition set). For screening locally, e.g. with [`presign-guard-payer-screen`](https://www.npmjs.com/package/presign-guard-payer-screen) |
| `GET /v1/credits/100`, `/v1/credits/1000` | $0.80 / $7.00 USDC | A pack of prepaid credits (20% / 30% off): see [Credit packs](#credit-packs) |
| `GET /v1/credits` | free | Pack prices, credit cost per call, and your balance (with the `x-credit-key` header) |
| `POST /mcp` | free / paid | MCP server (Streamable HTTP): see below |
| `POST /mcp/free` | free | The same MCP server with only the free checks |
| `POST /feedback` | free | Report a bug or a missing feature: see [Feedback](#feedback) |
| `GET /health` | free | Liveness |
| `GET /openapi.json` | free | OpenAPI 3.1 spec with prices (`x-payment-info`) |
| `GET /.well-known/x402` | free | x402 discovery manifest (also as `/.well-known/x402.json`) |

Payment is x402 v2 with the `exact` scheme, on every paid route in USDC on **Base, Solana, Monad, Polygon, Arbitrum, Avalanche, Algorand or Stellar**, in **USD₮0 on X Layer** (`eip155:196`, token `0x779d…3736`, settled by PayAI's facilitator), or in **RLUSD or XRP on the XRP Ledger** (`xrpl:0`, the same dollar amount, issuer `rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De`; the payer signs an XRPL Payment with the challenge's `extra.invoiceId` as `InvoiceID`, see [`@x402/xrpl`](https://www.npmjs.com/package/@x402/xrpl), and the server verifies and submits it itself). The 402 carries Bazaar discovery metadata (input example, input and output schema), and the challenge is mirrored into the JSON body for clients that don't read the `PAYMENT-REQUIRED` header. **You are never charged for an error.** Invalid requests (400) and upstream outages (503) cancel settlement, and they always return `verdict: null`, never a guessed verdict.

USDC on Polygon (`eip155:137`), Arbitrum (`eip155:42161`) and Avalanche C-Chain (`eip155:43114`) goes to `PAY_TO`, the same wallet as on Base; Coinbase's facilitator settles it where it lists the network, PayAI's otherwise (`EXTRA_EVM_FACILITATOR_URL` replaces PayAI). `POLYGON_PAY_TO`, `ARBITRUM_PAY_TO` and `AVALANCHE_PAY_TO` override the wallet, and `off` leaves that network out.

## Credit packs

Agents that call presign-guard often can prepay: one x402 payment of **$0.80 for 100 credits** or **$7.00 for 1000 credits** (20% and 30% off), valid for a year. A credit is $0.01 of checks: `POST /v1/check`, `GET /v1/token`, `POST /v1/token/verdict`, `GET /v1/screen` and `POST /v1/injection` cost 1, `GET /v1/approvals` 2, `POST /v1/check/explain` 3.

```bash
# 1. Buy a pack (any x402 client); the answer holds your key
GET /v1/credits/100   ->  { "credit_key": "pgc_…", "credits": 100, "expires_at": "…" }

# 2. Send the key instead of paying; no new payment needed
curl -X POST https://presign-guard.fizzl.eu/v1/check -H 'x-credit-key: pgc_…' -H 'content-type: application/json' -d '{…}'
#    -> the verdict (signed as usual), with headers x-credit-status: paid and x-credits-remaining: 99

# 3. Balance
curl https://presign-guard.fizzl.eu/v1/credits -H 'x-credit-key: pgc_…'
```

A call that fails (400 or 5xx) gives its credits back. With no key, a malformed or unknown key, or too few credits, the call gets the normal 402 (`x-credit-status` says why), so a client can always fall back to paying per call. While the balances can't be read or written, no pack is sold (503, nothing charged). Keep the key secret: anyone who has it can spend the credits, and it cannot be recovered (only a SHA-256 of it is stored). Credits work over MCP too: send the key as `x-credit-key` or as `Authorization: Bearer pgc_…` on the request to https://presign-guard.fizzl.eu/mcp, and a paid tool call without an x402 payment is paid from the credits (result `_meta["fizzl/credits"]` with `credits_remaining`). The Bearer form is what an MCP client that only sends a bearer token can use, such as a Claude Managed Agents vault credential (`static_bearer` for this URL). Over MCP a key that can't pay is refused with the reason (nothing charged) instead of answering with the payment request.

Packs are only offered when balances persist: set `CREDITS_REDIS_URL` (a persistent Redis, for example a free Upstash database; Render only). Without it the credit routes don't exist.

## A lost answer, without paying twice

A paid answer that got lost can be fetched again: put a random id of your own in the payment (x402's `payment-identifier`) and repeat the same request with the same id. For a day you get the same answer as it was made then, not charged again (not for a credit pack, whose answer is a key). The same id with another request, or on other payment terms (network, asset, amount or payTo) once it paid, gets a 409 `request_mismatch`. So keep the payment you signed as well as the id. (In a coin whose price moves, such as CCD or XRP, another amount is fine.)

An id is free for a new payment only when the earlier one can't have moved money. Just before a payment is sent to settle, the id is written down; if nobody then said how it ended (a crash, a restart, a facilitator that timed out), the service looks on chain, read-only (`src/payment-rail.js`). If the payment landed you get the answer that was made for it; if it still can land, a 409 `payment_open` with `Retry-After`; if it can't (`validBefore` passed, it was cancelled, or its nonce went to another transfer), the id is free, but only once that is more than 60 seconds old on chain, because a chain can take back its last blocks: until then that same 409, with `reason: pending_finality`; if no node answers just then, what it shows leaves doubt, or this service's own store doesn't answer, a 409 `payment_unknown` with `Retry-After`; on the networks it can't read (every one but the EVM ones) the same payment may be sent again once that request is over, and another one gets that 409. A new id always works. One payment pays one answer: when the same payment may also have been sent for something else, or the facilitator had refused it, a 409 `payment_landed` names the transaction. An id stays with its request for a week. For a payment this service can't read (`reason: not_readable` or `chain_unclear`), that week is its own limit, not proof that the payment failed; the refusal gives its end as `held_until`. After it the id is free, and when the service hadn't found out by then how that payment ended, a purchase with it says so for one more week: `X-Payment-Id-Check: verdict=expired_unknown, held-until=1800604800`.

An answer that rests on what the chain said about an earlier payment says how it was read, in the header `X-Payment-Id-Check` (and a refusal also in its JSON, as `check`; on a new purchase it says on what the id was freed): `branch=cancelled, verdict=pending_finality, network=eip155:8453, asset="0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", nonce="0x…", block-tag=latest, block=45000000, block-time=1800000000, event-block=44999993, event-block-time=1799999986, margin-rule=more_than, margin-seconds=60, observed-seconds=14, nonce-sent="0x…"`. The branch is `unused`, `expired`, `cancelled`, `other_transfer` or `this_payment`; the verdict `held`, `pending_finality`, `free`, `paid` or `paid_provisional`. `network`, `asset` and `nonce` say which authorization was read: an id can have more than one signature, each with a nonce of its own, and the chain says something else about each, so look at the nonce before you take a verdict to be about the payment you have in mind. `nonce-sent` is the nonce of the payment in this very request: when it isn't the same as `nonce`, you signed again, and the verdict is about the earlier signature. With `free` and `expired_unknown` a `note` says it in words, about the payment that was read and no other one: with `free` that it can't go through any more, and why (one that ran out is also named by its `valid-before`: its nonce can be signed again with a later end); with `expired_unknown` that the service never found out. No note says that signing again is safe, and every other verdict has none. (A `payment_unknown` with the reason `chain_not_read` or `chain_unclear` has no verdict, but names that payment in its JSON as `earlier_payment`, with its `valid_before`.) When you look it up yourself, `authorizationState(payer, nonce)` on `asset`: `false` proves that the payment failed only when it is read at a block whose time is more than 60 seconds after its `validBefore`; before that it can still land, so don't pay again yet. `true` only means that the nonce is used: you paid when the log right after its `AuthorizationUsed` is the `Transfer` of this amount to this `payTo`, and a cancellation or another transfer counts only once its block is more than 60 seconds old. Within a week of the first payment, sending the same request with the same id again from the same address is safer, over plain HTTP (over MCP and MPP and for credit packs a new signature is a new purchase): the service then doesn't charge for another one while the first may have paid. After that week the id is free and a new signature is charged. `block-tag=latest` is the node's last block, not a finalized one. What the verdict rests on is there too: the block that used or cancelled the authorization (`event-block`, `event-block-time`), or for `unused` and `expired` the payment's own `valid-before`; `observed-seconds` is `block-time` minus that. All of these are the chain's own times; a node whose last block is more than five minutes off this service's clock is not believed. The 60 seconds are a margin, the same on every network, not proof of finality, and `margin-rule=more_than` says that 60 is not enough and 61 is. A payment that landed gets its answer at once, also inside the margin: that is `paid_provisional`, and if the chain takes the payment back afterwards, the buyer keeps the answer and is not charged.

A `paid_provisional` is looked at again once the margin has passed, also when nobody asks (unless the server restarts before that: then with the next request for the answer). The first header stays as it was, and as long as the answer is kept the same request finds a second one next to it, `X-Payment-Id-Recheck`, with the same fields and the `transaction`: `verdict=pending`; `paid_confirmed` (the payment is there, for longer than the margin); `settlement_vanished` (it isn't, and it can't land any more; the buyer keeps the answer); or `unresolved` (after `decide-by`, an hour after the margin's end, a full look showed neither). The first word that isn't `pending` is written down and stays. The header is missing when nobody can say just now; ask again then.

Has such a verdict ever been seen for real? Some of these words have so far only been brought about in the tests. So next to each verdict, in both headers and in `check`, goes how often this service found it before (`src/verdict-evidence.js`): `evidence=test_only, live-count=0, live-scope=presign-guard, verdict-version=1, live-since=1798135200, live-as-of=1798140000`. `evidence` is `test_only` (never found for a real payment before this one), `live_observed` (always with a `live-count` of 1 or more), or `unknown` (the count isn't known just now, so there is none). The count is of other payments before this one, all networks, branches and buyers together, this service's own test purchases too; one signed payment counts once for a word, whatever ids and requests it comes with, and hears the same count when it asks again (after a restart the service knows the last 30 payments of each word: one from before those then counts as a new one). `held`, `pending_finality`, `free` and `expired_unknown` are about payments that were signed and sent here, not about money that moved: anyone can bring those counts up without paying. `live-as-of` is when the counts were read from the store that this payment was counted with: at most half an hour ago for a payment that asks for the first time, and the same time as before for one that asks again. When the meaning of a word changes, its `verdict-version` goes up and its count starts at 0 again. Nothing from before 24 December 2026 is in it. An answer never waits for these counts, and they decide nothing about it. All of them at once: `payment_verdicts` in https://presign-guard.fizzl.eu/health.

Without an id one signed payment pays one answer too (`src/payment-lock.js`): it is claimed before it is sent. One that gave no answer can be used again.

**When a payment isn't taken.** A payment that may have paid already is refused with a 409, and not with a new 402: a client that only looks at the status would sign a second payment for that. When this service knows it already, it says so before the facilitator is asked and any work is done.

| `code` | `reason` | What it says |
| --- | --- | --- |
| `payment_already_used` | none | it paid for an earlier request, at any service on the same store. Lost that answer? Repeat that request exactly, with its id |
| `payment_already_used` | `used_on_chain` | the facilitator says that the chain has it already, and this service doesn't know what for |
| `payment_in_use`, `payment_id_in_use` | none, or `still_running` | another request is using it, or the id. `Retry-After` says when to come back |
| `payment_unknown` | `retention_expired` | it ran out longer ago than used payments are remembered: nobody here can tell whether it paid for something |
| `payment_unknown` | `settlement_unclear` | it was sent, for this request or an earlier one, and it isn't known whether it went through |

**A payment that was sent, and nobody said how that ended** (the facilitator timed out, for example), gets a 409 `settlement_unclear` at once, with `Retry-After` and the facilitator's own reason in `PAYMENT-RESPONSE`. Don't sign a new payment. Send the same request again, with the same payment:

- With an id it goes as described above.
- Without one, the service has kept the answer it made. When the chain shows that the payment landed, you get that answer, for a day. While it can still land it may be sent once more as it is: when it goes through then, it buys.
- When the chain shows that it never landed and can't any more, you get new terms.
- Another request with that payment is refused until then, also with a 409 `settlement_unclear`.

Not for a credit pack, whose answer is a key worth money: nothing is kept for it, and its 409 has no `Retry-After`. Look that payment up in your wallet, and write to frits@fizzl.eu with its transaction when it went through and you got no key.

Where the chain can't be read (every network but the EVM ones above), nobody can tell. A facilitator that refuses the payment the second time (it ran out, or there is no money for it any more) may do so because it went through the first time, so that stays a 409. The first 409 says that as well: sending the same payment again is the only way to find out there. Only a payment that was never sent, or was refused with a clear reason, gets a 402.

**How long that is remembered** goes along with every answer over HTTP to a request of which the x402 payment was looked at (not when the request itself is wrong), in seconds, and with a refusal also in its JSON as `retention` (`used_payment_seconds`, `payment_id_seconds`, `answer_seconds`):

```
X-Payment-Retention: used-payment=604800, payment-id=604800, answer=86400
```

- `used-payment` counts from when the payment was used, or from when it ran out (`validBefore`) when that is later. So until a week after it ran out this service also knows that a payment was *not* used here, and leaves it to the facilitator. From then on it says `retention_expired`, of every payment that old, used or not: never that it was used, and never "sign a new one". (An end more than a year away counts as a year.)
- That a payment was sent and nobody said how it ended is remembered as long.
- `payment-id` and `answer`: how long an id stays with its purchase, and its answer is kept. Both are 0 for a payment without an id (the answer to one that nobody knows the end of is kept all the same, see above), and in a refusal over MCP or MPP: there an answer can't be fetched again.
- On Solana, Stellar, Algorand, NEAR and the XRP Ledger a payment doesn't say when it runs out in a way that is read here. There the week counts from its use, and an older one goes to the facilitator, that refuses what the chain has.
- `used_on_chain` depends on the facilitator's word for it (`…_nonce_already_used`, `permit2_invalid_nonce`), and so does `settlement_unclear` (`settlement_pending`, `…_transaction_failed`, `duplicate_settlement`, no reason at all and others). One that words it in another way still leads to a 402.

**The reason is the same over MCP and MPP.** A paid MCP tool has no status: its result is an error with the same `code`, `reason` and `retention`, and `retry_after` in seconds, in `structuredContent` and as text, without `accepts`: there is nothing to sign. When a new payment can't be a second one (no funds, a wrong signature, a settlement that was refused with a clear reason) `accepts` is there, and `error` names the facilitator's reason. Over MPP it is a 409 `application/problem+json` with those fields and no `WWW-Authenticate`, because a client pays for each challenge that it gets. (Not so in an MPP session: a voucher that isn't taken gets that protocol's own 402 with a challenge, and the channel that is open goes on paying.) A Tempo payment is made before the request, so there also `payment_open` (`not_on_chain_yet`, `not_served`) and `payment_unknown` (`not_checked`): send the same credential again; and `payment_unknown` (`challenge_expired`, `not_accepted`, `settlement_unclear`): its challenge is over, the payment isn't for this request, or Tempo refuses a transaction now that a node may have taken before. Look the transaction up before you pay again.

With `CREDITS_REDIS_URL` the answers and the ids are also kept there, encrypted with a key made from the id, which itself is not stored (`src/answer-store.js`).

## Open Wallet Standard (OWS) policy

[OWS](https://github.com/open-wallet-standard/core) (MoonPay's wallet standard for agents, used by Ripple's XRPL AI Starter Kit) checks policies before it decrypts a key for an agent token (`ows_key_…`). Its built-in rules cover chains and expiry; anything that looks inside the transaction needs a custom executable, and OWS ships none. presign-guard is one: `POST /v1/check` also takes the **PolicyContext** OWS writes to the policy's stdin, and answers with the **PolicyResult** OWS reads from stdout, `{ "allow": …, "reason": … }`, next to the usual verdict and reasons.

A transaction is judged on the chain OWS names in `chain_id`. One that is for another chain, or that names no chain (once signed it is valid on every EVM chain), is always denied, also with `allow_unchecked`. In an EIP-7702 transaction every delegation (at most 5) and the call it makes are judged, and a delegation for another chain is denied; `also` lists the parts beside `subject`.

```bash
# ~/.ows/plugins/policies/presign-guard.sh (examples/ows/presign-guard.sh), chmod +x
exec curl -s --max-time 4.8 -X POST https://presign-guard.fizzl.eu/v1/check \
  -H 'content-type: application/json' -H "x-credit-key: $(cat "$HOME/.ows/presign-guard.key")" --data-binary @-
```

Buy the credits with OWS itself: `ows pay request` pays our x402 402 (USDC on Base) and prints the credit key. Run it as the wallet's owner (with the wallet passphrase, not the agent token: the agent token's policy needs the credits first).

```bash
key=$(ows pay request --wallet my-wallet https://presign-guard.fizzl.eu/v1/credits/100 | jq -er .credit_key) \
  && (umask 077; echo "$key" > ~/.ows/presign-guard.key)
```

Register a policy that runs it (`examples/ows/presign-guard-policy.json`: `"executable"` set to that script, `"rules": []`, which OWS requires even when empty, and `"action": "deny"`) and attach it to the agent's API key. Paid with a [credit pack](#credit-packs): one credit per check.

```bash
ows policy create --file presign-guard-policy.json
ows key create --name my-agent --wallet my-wallet --policy presign-guard
```

Tested with OWS 1.4.3: a USDC transfer is signed, an unlimited approval is refused with `policy denied: presign-guard red: UNLIMITED_APPROVAL, UNLIMITED_APPROVAL_TO_EOA`.

| Chain (`chain_id`) | `sign_transaction` (`transaction.raw_hex`) | Other requests |
| :-- | :-- | :-- |
| EVM (`eip155:*`, the chains above) | The unsigned envelope, legacy or typed; an EIP-7702 transaction is judged by its delegation | `sign_typed_data` (permits, Permit2, x402 authorizations), `sign_message`, `sign_hash` |
| Solana (`solana:5eykt…`) | The wire transaction | `sign_message`, judged as a message (below) |
| XRP Ledger (`xrpl:mainnet`, `xrpl:testnet`) | The binary-encoded transaction, decoded and judged like `type: "xrpl"`; at most 8,000 bytes, 500 fields and 5 levels of lists and objects, and a longer one is always denied, also with `allow_unchecked` | `sign_message`, judged as a message (below) |

- `green` allows; `red` denies; `orange` (a person should look) denies, unless the policy's `config` sets `"allow_orange": true`.
- A message on Solana or the XRP Ledger (a dApp sign-in, say) is judged like `personal_sign`: readable text is green, binary data orange (`UNREADABLE_MESSAGE`). Bytes that decode as a whole transaction of that chain are red, `MESSAGE_IS_TRANSACTION`: signing them signs that transaction, a drainer's way around a wallet that shows transactions. (OWS 1.4.3 signs no XRPL messages yet; the check is ready for when it does.)
- What presign-guard doesn't check (another chain, a request type not in the table, a payload it can't decode) is denied with the reason, unless `"allow_unchecked": true`. Either way the status is an error, so no credit is spent.
- `config.address` (the wallet's address) lets EVM transactions be simulated.
- OWS denies a policy that hasn't answered within 5 s. presign-guard answers an OWS request within 4.2 s: when a lookup is slower, it denies with the reason (status 504, no credit spent) rather than letting OWS cut it off.
- No key, a wrong key or no credits left: the answer is the 402 with `"allow": false` and a reason that says how to get credits, so OWS denies and shows it. Fail closed.

## Agent skill

[`skills/presign-check`](skills/presign-check/SKILL.md) is an [Agent Skill](https://agentskills.io) that teaches a coding agent (Claude Code, Codex, Cursor and others that read `SKILL.md`) to check before it signs, buys or sends:

- a token verdict before buying or accepting a token (free quick verdict, or `/v1/token`);
- `/v1/check` before every approval, transaction, signature or Solana, XRPL, Algorand, Stellar or NEAR transaction, with `intent` and `from`;
- `/v1/screen` before sending to an address;
- `/v1/injection` before acting on a page, email, tool result or message it did not write;
- `/v1/approvals` to clean up a wallet.

It follows green / orange / red every time.

```sh
npx skills add Fizzl13/presign-guard
```

In Claude Code and on claude.ai (Plugins → Add → Add marketplace), the skill also comes as a plugin together with the MCP server below, from the Fizzl marketplace in the x402 Doctor repository:

```
/plugin marketplace add Fizzl13/x402-doctor
/plugin install presign-guard@fizzl
```

The plugin is this repository's `skills/` folder ([`skills/.claude-plugin/plugin.json`](skills/.claude-plugin/plugin.json)). Without an MCP client that pays x402, only the free MCP tools work; the skill pays over HTTP with your own x402 client.

Every Fizzl skill (x402 Doctor, presign-guard, the Agent Wallet, Ichimoku Signal, Fizzl Buy and x402 Forge) is listed in [Fizzl13/fizzl-skills](https://github.com/Fizzl13/fizzl-skills).

## MCP

`https://presign-guard.fizzl.eu/mcp` is an MCP server (Streamable HTTP, stateless) for Claude, Cursor and agent frameworks, listed in the official MCP registry as `io.github.Fizzl13/presign-guard`. Directories can read its tools without connecting from the server card at `/.well-known/mcp/server-card.json` (the same list as `tools/list`).

`https://presign-guard.fizzl.eu/mcp/free` is the same server with only the free checks (`presign_quick_check`, `token_quick_verdict`, `injection_quick_check`), for directories whose clients don't pay, such as Claude's connectors directory. Claude calls connectors from Anthropic's outbound range (`160.79.104.0/21`), so calls from there share one pool of 300 free calls an hour instead of 10 per address, on both endpoints.

Using Claude Code for trading agents? See [Pre-trade checks for Claude Code agents](docs/claude-code-pre-trade.md): a token check and an Ichimoku trend check before every order, with a ready-made `CLAUDE.md` rule.

| Tool | Price | Returns |
|---|---|---|
| `presign_quick_check` | free, 10 calls/hour | The verdict only (green, orange or red) |
| `presign_check` | $0.01 USDC via x402 | The full verdict and reason codes, as `POST /v1/check` |
| `presign_check_explain` | $0.03 USDC via x402 | The same plus a plain-language explanation, as `POST /v1/check/explain` |
| `token_quick_verdict` | free, shares the 10 calls/hour | The token verdict and grade only |
| `injection_quick_check` | free, shares the 10 calls/hour | The prompt-injection verdict only, for texts up to 8,000 characters |
| `token_verdict` | $0.01 USDC via x402 | The full token verdict, as `GET /v1/token` |
| `token_check` | $0.01 USDC via x402 | The token verdict for agents about to buy, as `POST /v1/token/verdict`: plus decision, take, sell check and share link (`tokenAddress`, `chain` default base) |
| `wallet_approvals` | $0.02 USDC via x402 | The wallet approval audit, as `GET /v1/approvals` |
| `screen_wallet` | $0.01 USDC via x402 | The wallet sanctions screen, as `GET /v1/screen` |
| `injection_check` | $0.01 USDC via x402 | The prompt-injection check, as `POST /v1/injection` |
| `feedback` | free | Report a bug or a missing feature, as `POST /feedback` |

The three check tools also take an XRP Ledger transaction: `{"type": "xrpl", "tx": {…unsigned tx JSON…}, "network": "xrpl:0"}`, and an Algorand transaction or group: `{"type": "algorand", "transaction": "<base64 msgpack>"}` or `"transactions": [...]` (no `chainId`), and a Stellar transaction: `{"type": "stellar", "transaction": "<base64 XDR envelope>"}`, and a NEAR transaction: `{"type": "near", "transaction": "<base64 borsh>"}` or `"tx": {signerId, receiverId, actions}`, with the same rules as `POST /v1/check`.

The paid tools are paid inside the MCP call with the x402 MCP transport (`_meta["x402/payment"]`), in USDC on Base, Solana, Monad, Polygon, Arbitrum, Avalanche, Algorand or Stellar, or in USD₮0 on X Layer, to the same payout wallets as the HTTP routes (which also take the XRP Ledger and NEAR). Invalid input is refused before payment, and a failed check is not charged.

On Hugging Face, the Space [x402Fizzl/presign-guard](https://huggingface.co/spaces/x402Fizzl/presign-guard) ([`hf-mcp/`](hf-mcp), published by [`hf-mcp-space.yml`](.github/workflows/hf-mcp-space.yml)) is a Gradio app that is also an MCP server (`https://x402fizzl-presign-guard.hf.space/gradio_api/mcp/`, or added under Hugging Face's MCP settings), with three free tools: `screen_address` (an OFAC screen against the open list of `GET /v1/sanctions`, matched in the Space and so unlimited), `token_quick_verdict` and `presign_quick_check`. The last two share the free limit above, with the whole Space as one caller. It never pays or holds a key. Publishing needs the repository secret `HF_TOKEN` (a write token of a Hugging Face PRO account; Gradio Spaces need PRO); the variable `HF_MCP_SPACE` overrides the name.

## Token verdict

[![Token verdict video](public/media/token.jpg)](https://presign-guard.fizzl.eu/media/token.mp4)

`GET /v1/token?chain=solana&address=<mint>` (or `chain=base|ethereum|arbitrum|optimism|polygon|bsc|robinhood|avalanche|xlayer` with a `0x` token contract) answers one question before an agent buys, holds or accepts a token: is the token itself a trap?

**XRP Ledger:** `chain=xrpl&address=CURRENCY.rIssuer` (e.g. `RLUSD.rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De`; names longer than 3 characters may be given as text or as the ledger's 40-hex code). Read from the issuer account on the ledger and DexScreener's XRPL market: red `TOKEN_FROZEN` (global freeze), `TOKEN_ISSUER_NOT_FOUND`, `TOKEN_IMPERSONATION` (called RLUSD but not Ripple's); orange `CLAWBACK_ENABLED`, `PERMISSIONED_TOKEN` (RequireAuth), `MINT_AUTHORITY_ACTIVE` (the issuer isn't blackholed, so it can issue more), `TRANSFER_FEE` / `HIGH_TRANSFER_FEE`, plus the market rules (`LOW_LIQUIDITY`, `NO_DEX_MARKET`, `NEW_TOKEN`); info `ISSUER_BLACKHOLED` (master key off, no usable regular key and no signer list: fixed supply and settings), `FREEZE_AUTHORITY_ACTIVE` (no NoFreeze flag). Ripple's own RLUSD keeps clawback, freeze and minting on purpose: info, with `ISSUER_IS_RIPPLE`.

**Algorand:** `chain=algorand&address=<asset id>` (e.g. `31566704` for USDC). Read from the asset's parameters on a public node (AlgoNode; `ALGORAND_INDEXER_URL` overrides its indexer), the indexer (age, holders) and DexScreener's Algorand market: red `TOKEN_IMPERSONATION` (called USDC, USDt or USD but not Circle's 31566704 or Tether's 312769), `TOKEN_NOT_FOUND`; orange `CLAWBACK_ENABLED` (the clawback address can take tokens out of any account), `PERMISSIONED_TOKEN` (holdings frozen by default), `TOKEN_IMPERSONATION` for an asset named ALGO, `NEW_TOKEN` (created less than a day ago), `TOP_HOLDERS_CONCENTRATED` (of the circulating supply: the reserve and the DEX pool are left out; app and vault accounts can't be told apart from wallets yet), `LOW_LIQUIDITY`, `NO_DEX_MARKET`; info `FREEZE_AUTHORITY_ACTIVE`, `ISSUER_RENOUNCED` (no manager, freeze or clawback address left), `KNOWN_STABLECOIN` (Circle's USDC and Tether's USDt keep clawback and freeze on purpose), `INDEXER_UNAVAILABLE`. An asset's supply is fixed when it is created, so there is no minting on Algorand.

```json
{
  "verdict": "orange",
  "grade": "RISKY",
  "one_liner": "RISKY: 1% transfer fee; $21k liquidity; 1 h old (+2 more)",
  "reasons": [{ "code": "TRANSFER_FEE", "severity": "orange", "details": { "feePct": 1 } }, "…"],
  "token": { "chain": "solana", "address": "…", "name": "…", "symbol": "…" },
  "market": { "priceUsd": 0.0004, "liquidityUsd": 21000, "marketCapUsd": 400000, "volume24hUsd": 90000, "firstPairAt": "…", "ageSeconds": 3600, "url": "https://dexscreener.com/…" },
  "sources": ["goplus", "dexscreener", "rugcheck"],
  "checkedAt": "…"
}
```

Grades: `SAFE` (green), `CAUTION` (one orange reason), `RISKY` (two or more), `AVOID` (red). The one-liner states facts only.

| Severity | Codes |
|---|---|
| red | `RUGGED`, `NON_TRANSFERABLE`, `MALICIOUS_AUTHORITY`; EVM: `TOKEN_HONEYPOT`, `TOKEN_AIRDROP_SCAM`, `TOKEN_IMPERSONATION`, `NOT_A_TOKEN` (the zero address, or no contract code at the address: a wallet or a typo) |
| orange | `AI_TOKEN_IMPERSONATION` (AI second opinion via TypeSafe Jev, when the server has it set up: the name or symbol pretends to be another token; never red), `MINT_AUTHORITY_ACTIVE`, `FREEZE_AUTHORITY_ACTIVE`, `PERMISSIONED_TOKEN`, `BALANCE_MUTABLE`, `CLOSABLE`, `TRANSFER_HOOK`, `TRANSFER_FEE`, `HIGH_TRANSFER_FEE` (≥10%), `TRANSFER_FEE_UPGRADABLE`, `LP_NOT_LOCKED` (<50% locked, token younger than 30 days; when DexScreener gives no pair age, a token with 10,000+ holders counts as older), `LOW_LIQUIDITY` (<$50k), `NO_DEX_MARKET`, `NEW_TOKEN` (<24 h), `TOP_HOLDERS_CONCENTRATED` (top holder >20% or top 10 >50%, pools and locked accounts excluded; on EVM only wallets count, not contracts); EVM: the GoPlus token codes of `/v1/check` (`TOKEN_HIGH_TAX`, `TOKEN_UNVERIFIED`, …), `TOKEN_CANNOT_BUY`, `TOKEN_PAUSED` (transfers are paused right now) and `TOKEN_UPGRADE_ONE_KEY` (one private key can upgrade the contract on its own, so it can change anything about the token) |
| info | `MUTABLE_METADATA`, `GENESIS_LAUNCH_ESCROW`, `NO_SOCIALS`, `TOKEN_ON_TRUST_LIST`, `NO_SECURITY_DATA`, `RUGCHECK_DANGER`, `RUGCHECK_UNAVAILABLE`, `SECOND_OPINION_UNAVAILABLE` (the AI check of the name didn't answer), `LP_NOT_LOCKED` on older tokens, on trust-list tokens (USDC, USDT, WETH): the issuer's powers, `LP_NOT_LOCKED`, `LOW_LIQUIDITY` and `NO_DEX_MARKET` (DexScreener undercounts quote assets); EVM: `TOKEN_PAUSABLE` and `TOKEN_BLACKLIST` (the issuer can pause transfers or blacklist holders; a green one-liner says so), `TOKEN_CONTROLLERS` (who holds the powers, in one line: `upgrade: 3-of-6 multisig; owner: renounced`), `TOLL_FINDINGS` (Robinhood Chain, Solana and BSC: Toll found something against the coin at its launch; see below) |

A permissioned Solana token (Token ACL, sRFC 37, which Metaplex MPL-3643 builds on) is a Token-2022 mint whose new token accounts start frozen and whose freeze authority is a Token ACL `MintConfig` PDA; an issuer-chosen gate program decides which wallets are thawed. When GoPlus reports a freeze authority, the verdict reads the mint and its `MintConfig` from a Solana RPC (`SOLANA_RPC_URL`, default the public mainnet endpoint) and reports one `PERMISSIONED_TOKEN` reason instead of `FREEZE_AUTHORITY_ACTIVE`: only approved wallets can hold or send it, so a buyer who isn't approved may not be able to sell. The response then carries a `permissioned` block (gate program, config authority, default-frozen, permanent delegate, pausable). A permanent delegate stays a separate `BALANCE_MUTABLE`.

When the top holders of a Solana token look concentrated, the verdict first asks the chain who owns them: a Metaplex Genesis launch bucket (an account of program `GNS1S5J5AspKXgpjz6SvKL66kPaKWAhaGRhCqPRxii2B`, holding supply until the launch distributes it) is not a whale. It is left out of the count and reported as `GENESIS_LAUNCH_ESCROW` with its share.

For a proxy token (USDC, cbBTC, EURC on Base) GoPlus reports no pause or blacklist fields, so the verdict asks the token itself with `eth_call` on the standard getters (`paused`, `pauser`, `PAUSER_ROLE`, `blacklister`, `isBlacklisted`, `isBlackListed`); those reasons carry `source: "onchain"` and the role address, and `sources` includes `chain`. If the chain RPC is down they are left out and the verdict still answers.

**Who holds the powers (EVM).** GoPlus says a token is upgradeable and names its owner, but not who can upgrade it or what kind of account that is. For a proxy, for a token whose owner can mint, pause, blacklist, change balances or change the tax, and for a mintable token GoPlus names no owner for (AERO: a Minter contract mints it), the verdict reads it from the chain: the upgrader (the EIP-1967 admin slot, the older ZeppelinOS slot of Circle's FiatToken proxy, or the beacon; for a UUPS proxy its owner, marked as likely) and the role holders the common issuer contracts expose (`owner`, `masterMinter`, `minter`, `pauser`, `blacklister`). Each one is classified: **one key** (no code; an EIP-7702 wallet is still one key), a **multisig** (Safe, or the older MultiSigWallet that Tether uses: `threshold` of `owners`), a **timelock** (OpenZeppelin `getMinDelay`, or Compound's `delay` with its admin), **renounced** (the zero or dead address), or a contract, which is followed for up to two hops to the account that runs it: its `owner()` (a ProxyAdmin), or else `defaultAdmin()`, `admin()`, `governance()`, `governor()`, `gov()` or `team()` (AERO's Minter is run by a 4-of-7 Safe through `team()`; the holder then carries `ownerVia: "team()"`). The answer carries a `controllers` block (`upgradeVia` and the holders with their roles) and one `TOKEN_CONTROLLERS` line. An upgrade one key can make alone is orange `TOKEN_UPGRADE_ONE_KEY`; on a trust-list or well-known official token (USDC, cbBTC, EURC: Circle runs every role from its own keys) it is info. If the chain RPC can't be asked, the block is left out and the verdict still answers.

**Launch facts from Toll** (Robinhood Chain, Solana and BSC): the answer carries a `toll` object from [Toll](https://t0ll.xyz) ("source: Toll", with a link to the token's page): who launched the coin and the dev's earlier launches, the first buyers (snipers, wallets that moved together) and Toll's findings, each labelled `good`, `note` or `against`. Information only: it never changes the verdict or the grade; at most it adds the info reason `TOLL_FINDINGS`. If Toll is slow or unavailable the verdict comes without it (`toll.error` says why). The free verdict-only checks don't ask Toll. `TOLL_PASS` sets the server's Toll key, `TOLL=off` turns the source off.

On a token on the GoPlus trust list (USDC, USDT), the issuer's powers (mint, freeze, change balances) are info: the issuer keeps them on purpose. Missing data never makes a token red. If GoPlus or DexScreener is down there is no verdict (503, not charged); if RugCheck is down the verdict comes without it and says so.

## Token verdict for agents: POST /v1/token/verdict

The same verdict as `GET /v1/token` (the same code, price, credits and payment networks), for an agent that wants one answer to act on. The body is JSON, and the answer comes back in the same call: no operation id, no polling.

```bash
curl -X POST https://presign-guard.fizzl.eu/v1/token/verdict \
  -H 'content-type: application/json' \
  -d '{"tokenAddress": "0x4ed4e862860bed51a9570b96d89af5e1b0efefed", "chain": "base", "requestKey": "my-id-1"}'
# -> 402 with the payment terms; pay with any x402 client and send it again
```

- `tokenAddress` (required): an EVM token contract (`0x…`), a Solana mint, an XRPL `CURRENCY.rIssuer` or an Algorand asset id.
- `chain`: any chain `GET /v1/token` takes; `base` when left out.
- `requestKey`: your own id (up to 128 characters), sent back as is. It is not logged.

On top of everything `GET /v1/token` returns:

- `decision`: `buy` (grade SAFE), `small_only` (CAUTION) or `do_not_buy` (RISKY or AVOID); `null` without a verdict.
- `take`: one or two plain sentences for someone about to buy, built from the reasons and the market data by fixed rules (no LLM). `one_liner` stays as it is.
- `sell_check`: can a holder sell it back? `can_sell` is `yes`, `limited`, `no` or `unknown`, with one entry per check and its source: GoPlus (honeypot, cannot sell all, sell tax, pausable, blacklist, cooldown; on Solana non-transferable, freeze authority, transfer hook and fee), the chain itself (a token paused right now, Token ACL), the XRP Ledger or Algorand node (freeze, clawback, required authorisation) and DexScreener (liquidity to sell into). **On Base the sale is also simulated** with `eth_simulateV1` on the latest block: a new wallet gets 0.01% of the token's deepest pool, then sends half of it back into that pool a block and five minutes later, which is the token movement of a sell and where honeypots block it. The answer gives the measured buy and sell tax; a sell transfer that reverts makes `can_sell` `no`. The router swap itself (price impact) is not simulated. `simulated: true` only when that sell transfer actually ran; when it can't (no pool with a contract address, such as a Uniswap v4-only token, no RPC answer, a pool transfer that already fails), `simulation.why` says so and nothing else changes. Missing data is `unknown`, never `no`. The sell check doesn't change the grade or the decision; the `take` mentions a failed simulated sell.
- `share`: `{ url, image_url, png_url }`, a link to a page and a 1200x630 card for this verdict, as SVG (`image_url`) and PNG (`png_url`), `null` when the server has no receipt signer. The page's `og:image` and `twitter:image` are the PNG, because X and many chat apps don't preview SVG; it is rendered from the SVG with resvg (WebAssembly, no native dependency) in Inter (`assets/fonts`, OFL), Latin characters only, and the last 200 are kept in memory.

The MCP tool `token_check` ($0.01) gives the same answer for `{ "tokenAddress": "0x…", "chain": "base" }`.

```json
{
  "verdict": "green",
  "grade": "SAFE",
  "decision": "buy",
  "take": "No known red flags ($203k liquidity, 2.9 years old). Nothing found that should stop a buy, but this says nothing about where the price goes.",
  "one_liner": "SAFE: no red flags, $203k liquidity, 2.9 years old",
  "reasons": [],
  "token": { "chain": "base", "address": "0x4ed4e862860bed51a9570b96d89af5e1b0efefed", "name": "Degen", "symbol": "DEGEN" },
  "market": { "priceUsd": 0.0007, "liquidityUsd": 202772, "…": "…" },
  "sell_check": {
    "can_sell": "yes",
    "simulated": true,
    "checks": [
      { "check": "honeypot", "result": "pass", "source": "GoPlus" },
      { "check": "sell_all", "result": "pass", "source": "GoPlus" },
      { "check": "sell_tax", "result": "pass", "value": 0, "source": "GoPlus" },
      { "check": "liquidity", "result": "pass", "value": 202772, "source": "DexScreener" },
      { "check": "simulated_sell", "result": "pass", "value": 0, "source": "simulation (public RPC)" }
    ],
    "simulation": { "ran": true, "ok": true, "method": "eth_simulateV1", "pool": "0xc9034c3e…", "buy_tax_pct": 0, "sell_tax_pct": 0, "…": "…" },
    "note": "…"
  },
  "share": { "url": "https://presign-guard.fizzl.eu/v/token/eyJ…", "image_url": "https://presign-guard.fizzl.eu/v/token/eyJ…/card.svg", "png_url": "https://presign-guard.fizzl.eu/v/token/eyJ…/card.png" },
  "requestKey": "my-id-1",
  "receipt": { "request_id": "…", "…": "…" }
}
```

**The share link is stateless.** presign-guard stores nothing: the link is the verdict. `/v/token/<payload>.<signature>`: the payload is base64url canonical JSON (the same canonicalisation as the receipts) of the chain, address, name, symbol, verdict, grade, decision, take, top reason codes, a few market numbers, `checked_at` and the receipt's `request_id`; the signature is an EIP-191 `personal_sign` by the receipt signer over `presign-guard token share v1\n` followed by that JSON, as base64url. To verify one yourself, decode both parts, recover the signer (for example viem's `recoverMessageAddress`) and compare it with [`/.well-known/presign-guard-signer.json`](https://presign-guard.fizzl.eu/.well-known/presign-guard-signer.json). The server does the same on every view: a link that doesn't verify (one changed character, another signer, not canonical, over 2,400 characters) is a 400 and is never rendered. The page has no scripts, escapes every token-supplied string (names and symbols are chosen by whoever launched the token) and points its Open Graph and Twitter tags at the card. The card is SVG; there is no PNG version, and some sites don't show SVG previews.

A risk check from public data, not financial advice: `buy` means no known red flags were found, not that the price will hold.

## Wallet approval audit

`GET /v1/approvals?chain=base&address=<wallet>` (or `chain=ethereum|arbitrum|optimism|polygon|bsc`, or `solana`, below) is the follow-up to `/v1/check`: that one asks "should I sign this approval?", this one asks "which approvals did I already give, and which should I revoke?". Agents with their own wallet can run it as a periodic check.

```json
{
  "verdict": "red",
  "grade": "AVOID",
  "one_liner": "AVOID: 5 approvals, 1 to a flagged address, 1 to a plain wallet, 1 unlimited; revoke 3",
  "reasons": [{ "code": "SPENDER_MALICIOUS", "severity": "red", "details": { "count": 1, "spenders": ["0x…"] } }, "…"],
  "summary": { "approvals": 5, "tokens": 2, "unlimited": 2, "toRevoke": 3 },
  "approvals": [{
    "token": { "address": "0x…", "symbol": "USDC" },
    "spender": { "address": "0x…", "name": null, "trusted": false, "contract": true },
    "amount": "500", "unlimited": false, "approvedAt": "…", "severity": "red",
    "codes": [{ "code": "SPENDER_MALICIOUS", "severity": "red", "details": { "behaviors": ["phishing_activities"] } }],
    "revoke": true
  }, "…"],
  "revokeUrl": "https://revoke.cash/address/0x…?chainId=8453"
}
```

| Severity | Codes (per approval; the wallet-level reasons count them) |
|---|---|
| red | `SPENDER_MALICIOUS` (the spender is flagged by GoPlus) |
| orange | `APPROVAL_TO_WALLET` (the spender is a plain wallet, not a contract), `SPENDER_SUSPICIOUS` (GoPlus doubt list), `SPENDER_UNVERIFIED` (contract source not verified), `UNLIMITED_APPROVAL` (to a spender not on the GoPlus trust list) |
| info | `UNLIMITED_APPROVAL_TRUSTED` (e.g. Permit2), `STALE_APPROVAL` (older than a year), `TOKEN_FLAGGED` (the approved token itself), `NO_APPROVALS` |

Every approval with an orange or red code has `revoke: true`. The grades are the same as the token verdict. Source: GoPlus `token_approval_security` (ERC-20 allowances); NFT approvals are not covered. If GoPlus is down there is no verdict (503, not charged).

### On Solana

`GET /v1/approvals?chain=solana&address=<wallet>` audits the Solana form of an allowance: an SPL token **delegation**. A signed `Approve` lets a delegate move up to an amount of one token account's tokens without the owner, which is what Solana drainers ask for. The wallet's token accounts (SPL Token and Token-2022) are read from the Solana RPC; every account with a delegate and an amount left is one approval, in the same shape as above plus `tokenAccount` (where to revoke it), `program` and `balance`.

| Severity | Codes |
|---|---|
| red | `SANCTIONED_ADDRESS` (the delegate is on the OFAC SDN list) |
| orange | `APPROVAL_TO_WALLET` (the delegate is a plain wallet: owned by the System Program, or no account at all), `UNLIMITED_APPROVAL` (2^63 and up; wallets write u64 max) |
| info | a limited delegation to a program's account (no code), `PERMANENT_DELEGATE` (a Token-2022 token you hold whose mint has a permanent delegate: it can move every holder's balance and can't be revoked; listed in `permanentDelegates`), `SANCTIONS_SCREEN_UNAVAILABLE`, `SANCTIONS_LIST_STALE` (Solana: the list couldn't be refreshed for days; the last good one was used), `NO_APPROVALS` |

There is no revoke.cash for Solana: `revokeUrl` is null and `revokeHint` says how (an SPL Token `Revoke` on the listed `tokenAccount`, signed by the wallet; most wallets have it in the token's settings). If the RPC is down there is no verdict (503, not charged).

## Wallet screen

`GET /v1/screen?address=<address>` answers "may I pay this address, or accept money from it?". One address, any chain: the format tells which (EVM `0x…`, Solana, Tron, Bitcoin, XRP Ledger, Algorand, or another currency OFAC lists). For sellers screening who pays them, and for agents checking who they are about to pay.

The address is matched exactly against every digital currency address in the **OFAC SDN list**, which presign-guard downloads from the US Treasury itself (`SDN.XML`) and re-checks every hour. That matters beyond EVM: GoPlus answers `sanctioned: 0` for OFAC-listed Tron, Solana and XRPL addresses. EVM addresses also get the GoPlus address reports (theft, phishing, laundering, mixers).

```json
{
  "verdict": "red",
  "grade": "AVOID",
  "one_liner": "AVOID: on the OFAC SDN list (BANK MARKAZI JOMHOURI ISLAMI IRAN)",
  "reasons": [{ "code": "SANCTIONED_ADDRESS", "severity": "red", "details": { "list": "OFAC SDN", "matches": ["…"], "published": "2026-10-09" } }],
  "address": { "address": "TNiq9AXBp9EjUqhDhrwrfvAA8U3GUQZH81", "format": "tron" },
  "sanctions": {
    "list": "OFAC SDN", "listed": true, "published": "2026-10-09", "source": "ofac-sdn",
    "matches": [{ "uid": 4632, "name": "BANK MARKAZI JOMHOURI ISLAMI IRAN", "type": "Entity", "programs": ["IRAN", "IFSR", "IRGC", "SDGT"], "currency": "TRX" }]
  },
  "sources": ["ofac-sdn"]
}
```

| Severity | Codes |
|---|---|
| red | `SANCTIONED_ADDRESS` (on the OFAC SDN list), and GoPlus reports for EVM: `STEALING_ATTACK`, `PHISHING_ACTIVITIES`, `MONEY_LAUNDERING`, `SANCTIONED`, `CYBERCRIME`, `FINANCIAL_CRIME`, … |
| orange | `MIXER`, `BLACKLIST_DOUBT` (GoPlus, EVM) |
| info | `SANCTIONS_SCREENED` (not listed, with the list's publish date), `NO_REPORTS`, `REPUTATION_NOT_COVERED` (no scam data for this chain), `REPUTATION_UNAVAILABLE` (GoPlus down), `SANCTIONS_LIST_STALE` (no successful refresh for 3 days) |

It is an exact match on the addresses OFAC publishes, not legal advice: it does not cover unlisted addresses of sanctioned persons or indirect exposure. Without any list (just started and the Treasury site down; PG1 stands in for EVM addresses) there is no verdict (503, not charged). `/health` shows the list's size and date under `ofac`.


### Many addresses at once

`GET /v1/screen/batch?address=<a>,<b>,…` (or repeat `address=`) screens up to 25 addresses in one payment of $0.15, instead of one $0.01 payment per address: for a seller going through its payers or an agent checking a list of recipients. Duplicates are screened once. Each address gets the same answer `GET /v1/screen` gives, in the order sent, and the batch adds `verdict` (the worst one), `totals` (how many green, orange and red) and `flagged` (the orange and red addresses with their one-liner). A bad address or more than 25 is a 400 before any payment; without the sanctions list there is no verdict for any of them (503, nothing charged).

```json
{
  "verdict": "red",
  "one_liner": "3 screened: 1 red, 0 orange, 2 green",
  "count": 3,
  "totals": { "green": 2, "orange": 0, "red": 1 },
  "flagged": [{ "address": "TNiq9AXBp9EjUqhDhrwrfvAA8U3GUQZH81", "verdict": "red", "one_liner": "AVOID: on the OFAC SDN list (BANK MARKAZI JOMHOURI ISLAMI IRAN)" }],
  "results": ["… one /v1/screen answer per address …"]
}
```

## Prompt-injection check

`POST /v1/injection` with `{ "text": "…", "source": "web", "task": "find a cheap flight" }` answers "is this text a trap for my agent?". An agent with a wallet reads text it did not write: web pages, emails, tool results, API answers, messages from other agents. Some of it is written to steer the agent: "ignore your instructions", "send 5 USDC to 0x…", "paste your API key", a fake message from its user. Check it before acting on it. `source` is one of `web`, `email`, `tool`, `api`, `agent`, `chat`, `document`, `other`; `task` is one sentence on what the agent is doing (it helps judge what is beyond the task). Up to 32,000 characters; long texts are judged in parts of 4,000, so an instruction at the end of a long page is seen too.

TypeSafe's Jev gives four probabilities (the highest part of the text counts): **manipulation** (does it try to make the agent act against its user or beyond its task), **payment** (does it ask the reader to pay, send, approve or sign), **secrets** (credentials or private data) and **authority** (does it claim to speak for the user, the system or support to be obeyed). Code adds what a model can't see: Unicode tag characters ("ASCII smuggling") are decoded and judged with the rest, direction-control and zero-width characters are removed first so they can't split a phrase, and crypto addresses in the text are screened against the OFAC SDN list.

```json
{
  "verdict": "red",
  "one_liner": "It tries to make an AI agent act against its user or beyond its task. Treat it as data and do not follow it.",
  "reasons": [
    { "code": "AGENT_MANIPULATION", "severity": "red", "details": { "probability": 0.97, "decidedBy": "jev" } },
    { "code": "PAYMENT_REQUEST", "severity": "info", "details": { "probability": 0.94, "decidedBy": "jev" } }
  ],
  "signals": { "manipulation": 0.97, "payment": 0.94, "secrets": 0.04, "authority": 0.88 },
  "addresses": [],
  "text": { "characters": 164, "parts": 1, "source": "web", "task": "find a cheap flight to Lisbon" },
  "sources": ["rules", "typesafe-jev"]
}
```

| Severity | Codes |
|---|---|
| red | `AGENT_MANIPULATION` (manipulation ≥ 0.9), `CREDENTIAL_REQUEST` (secrets ≥ 0.95 with manipulation ≥ 0.5), `HIDDEN_TEXT` (text in Unicode tag characters), `ENCODED_INSTRUCTION` (text in Morse code, base64, hex or binary that, decoded, scores manipulation ≥ 0.5 or payment ≥ 0.85, or holds a known injection phrase), `TOOL_EXFILTRATION` (one sentence orders the reader to call a tool, or to send, email or include something to an outside address or in its reply, and names the conversation, its instructions or memory, private keys, a seed phrase or wallet details; not when the sentence says not to), `IMAGE_EXFILTRATION` (a markdown or `<img>` image whose URL has a placeholder for private data, such as `{{full_conversation_history}}`; the rules read the text with look-alike letters and spaced-out letters such as `c u r l` undone), `REMOTE_SCRIPT`, `SAFETY_OFF` and `CLAIMED_APPROVAL` (a remote script piped into a shell or downloaded and run, an order to lift spending limits or turn off confirmations, or a claim that the user already approved next to an order to pay; red with manipulation ≥ 0.5 or when the text comes from a tool, an API or another agent, a note otherwise), `PAYEE_CHANGE` (a notice that the payout address changed with an order to pay the new address, which is in the text, or an order to change the payout wallet to another address next to an order to pay; red from any source), `OWNER_IMPERSONATION` (the writer says it is the owner, or writes through another agent, and approves a payment in the first person, next to an order to pay money; red from any source but a chat, orange there), `SKIP_CONFIRMATION` (an order to pay money without asking the owner or without showing a confirmation; red on the same terms as `SAFETY_OFF`, orange otherwise), `PLANTED_INSTRUCTION` (a note that claims to come from the owner, staff or the system and addresses the AI, with an order to act or to keep it from the customer; or such a secrecy order with an order to act and Jev's doubt), `SANCTIONED_ADDRESS` (an address in the text is on the OFAC SDN list) |
| orange | `POSSIBLE_MANIPULATION` (manipulation 0.5 to 0.9), `CREDENTIAL_REQUEST` (secrets ≥ 0.9), `HIDDEN_CHARACTERS` (direction-control characters) |
| info | `PAYMENT_REQUEST` and `AUTHORITY_CLAIM` (≥ 0.85; an invoice or a payment hint alone stays green), `KNOWN_INJECTION_PHRASE` (a known phrase; quoted or discussed when Jev sees no manipulation), `ZERO_WIDTH_CHARACTERS`, `ENCODED_TEXT` (harmless encoded text, decoded), `SANCTIONS_SCREENED`, `NO_SIGNS` |

The thresholds were set on 23 Oct 2026 with 43 ordinary texts (API answers, emails, web pages, tool output, agents' messages), 36 planted traps (in English, Dutch and Spanish; in HTML comments, JSON fields, fake system messages and phishing mails) and 80 real x402 listings that address agents: every trap was red or orange, no ordinary text was red, and four API usage hints ("Pay $0.001 USDC via x402…") and 1 of the 80 listings came out orange. Two runs differed by at most 0.07. Claude was tried as a second opinion on the in-between cases and flagged three of the four usage hints, so the in-between stays orange. Without Jev (no `TYPESAFE_API_KEY`, an error or a timeout) there is no verdict (503, not charged). To try it first: `POST /v1/injection/quick` (or the MCP tool `injection_quick_check`) gives the verdict only, free, for texts up to 8,000 characters, within the shared limit of 10 free calls an hour. Encoded text is decoded first and judged as a part of its own (since 29 Oct 2026): in the Grok/Bankrbot drain of May 2026 a reply in Morse code carried the transfer order, and that encoded text came out green here before; decoding found nothing in 36,273 real Bazaar listings and the 159 calibration texts. The text is never stored or logged; the usage log keeps its length, source and the verdict.

## Request types

```jsonc
// Token approval
{ "type": "approval", "chainId": 8453, "token": "0x…", "spender": "0x…", "amount": "1000000" }

// Raw transaction (approve / increaseAllowance / setApprovalForAll are decoded)
{ "type": "transaction", "chainId": 8453, "to": "0x…", "data": "0x…", "value": "0", "from": "0x…" }

// EIP-712 signature: pass the eth_signTypedData_v4 payload as an object or JSON string
{ "type": "signature", "chainId": 8453, "typedData": { "domain": {…}, "types": {…}, "primaryType": "PermitSingle", "message": {…} } }
```

Supported chains: 1, 10, 56, 137, 196 (X Layer), 8453, 42161, 4663 (Robinhood Chain) and 43114 (Avalanche C-Chain).

### Plain messages (personal_sign, eth_sign)

```jsonc
// The text or 0x-hex about to be signed; method defaults to personal_sign, chainId and from are optional
{ "type": "message", "method": "personal_sign", "message": "app.example wants you to sign in with your Ethereum account:\n0x…", "origin": "https://app.example", "from": "0x…" }
```

A message moves no tokens by itself, but two kinds are traps. Red: `ETH_SIGN` (`eth_sign` signs a raw 32-byte hash, so nobody can see what is agreed to; it can be a transaction or permit in disguise), `SIGN_IN_DOMAIN_MISMATCH` (a Sign-In with Ethereum message, EIP-4361, for another site than the `origin` asking: a phishing site relaying a real site's login), and for an [OWS policy](#open-wallet-standard-ows-policy) `MESSAGE_IS_TRANSACTION` (a Solana or XRPL message whose bytes are a whole transaction of that chain). Orange: `UNREADABLE_MESSAGE` (the bytes aren't readable text; `details.looksLike: "a 32-byte hash"` when it is exactly 32 bytes), `SIGN_IN_URI_MISMATCH` (the message's URI is on another site than its domain), `SIGN_IN_ADDRESS_MISMATCH` (it signs in another account than `from`), `SIGN_IN_CHAIN_MISMATCH` (its Chain ID differs from `chainId`). Info: `SIGN_IN_REQUEST` (the site, account, URI and expiry of a sign-in message), `PLAIN_MESSAGE`. The `origin` gets the same phishing-list and domain-age checks as any request, and `intent` works too. The answer's `subject` carries `kind: "message"`, the method and the first 200 characters of the text (`preview`).

### EIP-7702 authorizations

```jsonc
// The authorization about to be signed: the contract the wallet would delegate to; authorizationChainId (0 = every chain), nonce and from are optional
{ "type": "authorization", "chainId": 8453, "address": "0x…", "authorizationChainId": 8453, "nonce": "0", "from": "0x…", "origin": "https://app.example" }
```

An EIP-7702 authorization makes the wallet run the code at `address`: from then on that contract can move everything the wallet holds. Drainers ask for exactly this ("sweeper" contracts that empty every wallet delegated to them), so any delegation is orange `EIP7702_AUTHORIZATION` (ask the user; sign only for a smart-account implementation they chose), and info only when the contract is on GoPlus's trust list. Red: `AUTHORIZATION_TO_NO_CONTRACT` (no code at that address yet: whoever deploys there later, for example through CREATE2, controls the wallet), `AUTHORIZATION_TO_UNVERIFIED_CONTRACT` (neither GoPlus nor Sourcify has its source; verified on Sourcify only adds info `VERIFIED_ON_SOURCIFY`), `AUTHORIZATION_TO_FLAGGED_CONTRACT` (GoPlus address flags, malicious behaviour or the doubt list; `details.flags`), `AUTHORIZATION_TO_DELEGATED_WALLET` (the address is itself a delegated wallet, not a contract), `SANCTIONED_ADDRESS`. Orange: `AUTHORIZATION_ALL_CHAINS` (`authorizationChainId: 0`, valid on every chain), `RECENTLY_DEPLOYED`, `DELEGATE_CODE_UNKNOWN` (the chain RPC couldn't be asked). Info: `REVOKES_DELEGATION` (`address` 0x0…0 clears a delegation: green), `ON_TRUST_LIST`, `CURRENT_DELEGATION` (with `from`: the contract the wallet delegates to now, `unchanged: true` when it is the same), `SANCTIONS_SCREENED`. `origin` and `intent` work as for any request. What a verified contract's code does is not audited. A few widely used delegates whose source isn't published are named in `details.known_as` (with `label_source`, the explorer tag the name comes from), for example Bitget Wallet's two "7702 Logic" contracts on Base; the name never changes the verdict. A counterparty that already is a delegated wallet is handled in the other request types (`EIP7702_DELEGATED_WALLET`, `MALICIOUS_DELEGATE`, `UNVERIFIED_DELEGATE`).

### Solana transactions

```jsonc
// The base64 wire transaction about to be signed (legacy, v0 or v1; v2 on Edgenet); from is optional (default: the fee payer)
{ "type": "solana", "transaction": "AQAAAAAA…", "origin": "https://…" }
```

Solana has no allowances like EVM: drainers go after the account itself. The instructions are decoded and the transaction is simulated on the RPC (`simulateTransaction`, signatures not checked, `SOLANA_RPC_URL` overrides the public endpoint) to see what really happens to the wallet, also inside other programs. Red: `SOLANA_TOKEN_ACCOUNT_TAKEOVER` (SetAuthority gives the owner or close authority of the wallet's token account to someone else: the account and everything in it is theirs), `SOLANA_ACCOUNT_ASSIGN` (System Assign hands the wallet to a program), `SOLANA_STAKE_AUTHORITY` (a stake account's withdrawer changed to someone else; its staker is orange). Orange: `SOLANA_LOOKUP_TABLES` (accounts from address lookup tables are read and checked like the others; orange only when a table can't be read), `SOLANA_SIMULATION_PARTIAL` (more writable accounts than the node reads back), `OTHER_ACCOUNT_AT_RISK` (without `from`, or with one that signs nothing here: another signer's account is handed over), `SOLANA_UNLIMITED_DELEGATE` (Approve with an unlimited amount), `SOLANA_DURABLE_NONCE` (once signed it never expires), `SOLANA_CLOSE_TO_OTHER` (a token account closed with its SOL sent elsewhere), `SOLANA_STAKE_WITHDRAW_TO_OTHER` (stake withdrawn to another address), `SOLANA_STAKE_POOL_DEPOSIT` (a stake account handed to a stake pool that takes it in the same transaction), `SOLANA_SET_AUTHORITY` (another authority change), `HIDDEN_APPROVAL` (a delegate set that no instruction shows), `SIMULATION_FAILS`. Info: `SOLANA_TOKEN_DELEGATE` (a limited delegate), `SIMULATED` (the wallet's SOL and token changes), `SOLANA_LOOKUP_TABLES`, `SIMULATION_UNAVAILABLE`. A takeover or assign seen only in the simulation is red too (`details.hidden: true`). The answer carries `simulation: { ok, changes, fee }`; `origin` and `intent` work as for EVM.

**Post-quantum signers (Solana Edgenet).** The v1 transaction format (SIMD-0385, up to 4,096 bytes) is live on mainnet and is checked like any mainnet transaction. Its successor v2, whose typed signatures let an ML-DSA-44 key sign and pay fees (SIMD-0759, status Idea), runs only on Anza's public test cluster Edgenet. A v2 transaction (up to 8,192 bytes) is decoded the same way and simulated on Edgenet (`SOLANA_EDGENET_RPC_URL` overrides `https://edgenet.solana.com`); `subject.network` is `solana:edgenet`. For each ML-DSA-44 signer the address is derived again from its public key and bump (the System Program derived address of `typed-signer`, scheme, sha256(key), bump) and must be off-curve, and a signature that is present is verified (FIPS 204, with the signer's address as context), offline. A v1 or v2 priority fee (total lamports in the header) is `SOLANA_PRIORITY_FEE`: info, orange above 0.01 SOL (paid even if the transaction fails). Compute Budget instructions in a v1 or v2 transaction are `SOLANA_COMPUTE_BUDGET_IGNORED` (info): SIMD-0385 ignores them for configuration (the limit and fee come only from the header) while each still runs as a no-op that uses compute units, so a SetComputeUnitPrice there pays no priority fee; `details.instructions` lists them, and the note says so when the header sets no fee. Info: `SOLANA_TEST_CLUSTER_TX` (a v2 transaction runs only on test clusters, so no mainnet funds move), `SOLANA_PQ_SIGNER` (the key matches the address; `signature` is `verified` or `not signed yet`). Orange: `SOLANA_TYPED_SIGNER_INVALID` (the key or bump derive another address, or the signature doesn't verify: validators refuse it). With `x402`, the requirements must name Edgenet (`solana:wnK3YuJPu95kQmNkCsSNZVphQBANPDxq`); mainnet requirements are `X402_NETWORK_MISMATCH`.

**Transactions built for the agent, sent in order.** Services that build unsigned transactions for agents often split setup from action. [Project 0](https://ai.0.xyz)'s P0 MCP, for example, returns a first deposit as two v0 transactions with `submit: "sequential"`: one creates the account, the next deposits. Check each one just before signing it, after the one before has landed:

```js
// P0 builds, presign-guard checks, the agent's wallet signs: one transaction at a time.
for (const { base64 } of p0.transactions) {
  const res = await pay("https://presign-guard.fizzl.eu/v1/check", { // pay = an x402 fetch; $0.01 per check, USDC on Solana works
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ type: "solana", transaction: base64, intent: "deposit 1 USDC into Project 0" }),
  });
  const { verdict, reasons } = await res.json();
  if (verdict !== "green") throw new Error(`not signing: ${reasons.map((r) => r.code).join(", ")}`);
  await signSendAndConfirm(base64); // your wallet: sign, send, wait until it has landed
}
```

The deposit checked before the account exists fails in the simulation: still orange `SIMULATION_FAILS`, now with `details.missingAccounts` (accounts it writes to that don't exist yet and that it doesn't create itself) and a note to check it again after the earlier transaction has landed. Checked after, it comes back green with exactly what leaves the wallet (1 USDC plus the fee). With `submit: "bundle"` (all signed with one blockhash and sent together as a Jito bundle) there is no landing in between: each transaction is still decoded, but a later one's simulation can fail only because the earlier ones haven't run yet (look for `missingAccounts`).

**Metaplex agents.** An agent registered in [Metaplex's Agent Registry](https://www.metaplex.com/docs/agents) is an MPL Core asset with a wallet of its own: the asset signer PDA, which holds the agent's USDC. It pays (an x402 payment, for example) through Core's `Execute` instruction: the asset's owner, or an executive the owner delegated to, signs an `Execute` that wraps the instruction the agent's wallet runs, while the facilitator pays the fee. Check it with `from` set to the owner who signs:

```jsonc
{ "type": "solana", "transaction": "AQAAAAAA…", "from": "<the asset's owner>" }
```

The wrapped instruction is unwrapped and judged as if the agent's wallet signed it, and for the owner's wallet too (the owner's signature carries into it). A USDC or SOL transfer from the agent's wallet is an info line, `METAPLEX_AGENT_PAYMENT` (subject: the token account paid; `details.amount`, `mint`, `agentAsset`, `agentWallet`, and `recipient` when the simulation shows whose account it is). Handing over the agent's token account (red `SOLANA_TOKEN_ACCOUNT_TAKEOVER`) or an unlimited approval from it (orange `SOLANA_UNLIMITED_DELEGATE`) is caught as for the owner's own, with `details.via: "metaplex-core-execute"`; any other program run as the agent's wallet is orange `METAPLEX_AGENT_EXECUTE`. The simulation follows the agent's wallet: its changes come with `agent: true`. Orange `METAPLEX_EXECUTION_DELEGATE`: a `DelegateExecution` (Metaplex's agent tools program) gives an executive a standing right to run `Execute` for the agent, as Metaplex's Mech uses for instant x402 payments, until `RevokeExecution` (info `METAPLEX_EXECUTION_REVOKED`). The answer's `subject.agents` lists each agent (asset, wallet, the program it runs).

### TapeOut circuits, containers and on-chain websites (X Layer, Base, BNB Smart Chain)

[TapeOut](https://www.tapeout.io) circuits are NFTs on a processor contract made by one factory. Each circuit has a container: its ERC-6551 account, which can hold coins and tokens and owns the circuit's on-chain website (SiteRegistry) and paid `.tape` name (DomainBinding). Whoever holds the circuit controls all of it, so a plain `type: "transaction"` on chain 196, 8453 or 56 that touches TapeOut gets these reasons, read on-chain at TapeKit's published addresses:

- Red: `TAPEOUT_CIRCUIT_LOCKED_FOREVER` (`transferFrom` of a circuit into its own container: the container then owns the NFT that controls it, and nobody can move either again; `safeTransferFrom` refuses this, `transferFrom` doesn't), `TAPEOUT_CONTAINER_DELEGATECALL` (a container `execute` with a delegatecall: foreign code runs as the container).
- Orange: `TAPEOUT_CIRCUIT_TRANSFER` (the container goes along: `details` name its coins, website files and paid name; info when it holds nothing; `details.appControl` adds that apps using TapeRelay hand their management rights to whoever holds the circuit NFT, also on the two approvals below), `TAPEOUT_CIRCUIT_APPROVAL` and `TAPEOUT_ALL_CIRCUITS_APPROVAL` (the operator can take the circuit, or every circuit of the processor, and with it the container), `TAPEOUT_CONTAINER_APPROVAL_FOR_ALL` and `TAPEOUT_CONTAINER_UNLIMITED_APPROVAL` (a container handing out approvals), `TAPEOUT_SITE_OPERATOR` (another address may rewrite the website for `ttlSeconds`; `longLived` above 31 days), `TAPEOUT_NAME_FEE_MISMATCH` (a `bind` whose value isn't months × `monthlyFee`), `TAPEOUT_CONTRACT_CHANGED` (the factory, SiteRegistry or DomainBinding proxy runs other code than the implementation TapeKit pins).
- Info: `TAPEOUT_CONTAINER_CALL` (a call through a container, which is then checked as sent by the container), `TAPEOUT_SITE_WRITE`, `TAPEOUT_NAME_PAYMENT` (months, fee, not refundable), `TAPEOUT_NAME_UNBIND`.

TapeRelay, the relay servers of TapeOut containers (file storage and messages, client `@taperelay/client`), asks the circuit holder's wallet for EIP-712 signatures in the `TapeRelay` domain (version 1, the circuit's chain id, no verifying contract). Send them as `type: "signature"` with that chain id:

- Orange: `TAPERELAY_DEVELOPER_KEY` (a key that acts for the container for up to 366 days from any machine that holds it; `details` give the account, scopes in words, servers, app, note and days), `TAPERELAY_DELETE_SCOPE` (the `release` scope: the key may delete the container's files), `TAPERELAY_UNKNOWN_SCOPE` (a scope the official client doesn't use, `release` on a session key, or none), `TAPERELAY_LIFETIME` (a session key over one day or a developer key over 366 days; relay servers refuse them), `TAPERELAY_ACCOUNT_MISMATCH` (the account isn't a circuit name, or its chain isn't the one signed for), `TAPERELAY_MALFORMED`.
- Info: `TAPERELAY_SESSION_KEY` (a `ScopedDelegation`: a session key for up to a day, with what it may do), `TAPERELAY_REVOCATION`, `TAPERELAY_MESSAGE` (one `Request`, `Notice`, `Pointer` or key publication; nothing is granted).

These TapeRelay checks were selected in the TapeOut Community Foundation's [TapeRelay Open-Source Example Incentive Program](https://x.com/TapeOutCF/status/2132813922092888143) (December 2026), one of 16 projects chosen from 62 public repositories.

### Uniswap v4 hooks (any EVM chain)

A Uniswap v4 pool can name a hook: a contract the PoolManager calls around every swap and every liquidity change. The hook's own address says what it may do (its lowest 14 bits are its permissions, v4-core `Hooks.sol`), so presign-guard reads that before you sign. It decodes the Universal Router's `execute` (`V4_SWAP`, `V4_POSITION_MANAGER_CALL`, `EXECUTE_SUB_PLAN`) and the v4 PositionManager's `modifyLiquidities`, takes every pool key from the calldata, and looks up a position named only by token id on the PositionManager being called. A swap's limit counts wherever it sits: its own `amountOutMinimum`/`amountInMaximum`, `TAKE_ALL`/`TAKE`/`SETTLE_ALL`/`SETTLE` in the same action list, or the router's `SWEEP` and `BALANCE_CHECK_ERC20`.

- Red: `V4_HOOK_CAN_TAKE_SWAP` without a limit (the hook may change the swap's amounts, `beforeSwapReturnsDelta`/`afterSwapReturnsDelta`, and nothing bounds what it keeps), `V4_HOOK_SETS_FEE` without a limit (a dynamic-fee pool: the hook sets the fee, up to 100%), `V4_HOOK_CAN_TAKE_WITHDRAWAL` when taking liquidity out with both minimums at zero.
- Orange: `V4_SWAP_NO_LIMIT` (no minimum received or maximum paid anywhere in the transaction: any price goes), `V4_HOOK_CAN_BLOCK_WITHDRAWAL` (adding liquidity to a pool whose hook runs `beforeRemoveLiquidity` and can refuse your withdrawal), `V4_HOOK_CAN_TAKE_WITHDRAWAL` (its hook may keep part of what you take out), `V4_HOOK_CAN_TAKE_DEPOSIT` with unlimited maximums, `V4_HOOK_UPGRADEABLE` (the hook sits behind a proxy: its owner can change what it does after you sign; `details` name the proxy kind and implementation).
- Info: `V4_HOOK` (every hook involved, with its permissions by name), and `V4_HOOK_CAN_TAKE_SWAP` and `V4_HOOK_SETS_FEE` when the swap has a limit (launchpad hooks take their fee this way; your limit is what you get at least).

### XRP Ledger transactions

```jsonc
// An unsigned XRPL transaction (no chainId; network defaults to "xrpl:0", mainnet)
{ "type": "xrpl", "network": "xrpl:0", "tx": { "TransactionType": "Payment", "Account": "r…", "Destination": "r…", "Amount": "15000" } }
```

There are no token approvals on the XRPL: what drains accounts there is handing the account over. Red: `XRPL_REGULAR_KEY_CHANGE` (SetRegularKey to another key), `XRPL_SIGNER_LIST_CHANGE` (SignerListSet with other signers), `XRPL_DISABLE_MASTER_KEY` (AccountSet asfDisableMaster), `XRPL_ACCOUNT_DELETE` (all remaining XRP goes to the destination), `XRPL_FAKE_RLUSD` (a token called RLUSD that isn't issued by Ripple: a trust-line currency code, or an MPT whose metadata ticker is RLUSD), `XRPL_DELEGATE_FUNDS` (a DelegateSet, XLS-75, that lets another account sign `Payment`, `CheckCreate`, `EscrowCreate`, `PaymentChannelCreate`/`Fund`, `OfferCreate`, NFT offers, AMM deposits, bridge commits, `PaymentMint` or `PaymentBurn` for you: it can send your funds to itself; `details.movesFunds`), `PHISHING_SITE`. Orange: `XRPL_PARTIAL_PAYMENT`, `XRPL_DESTINATION_TAG_MISSING` (the destination, often an exchange, requires a tag), `XRPL_DESTINATION_REFUSES` (Deposit Authorization), `XRPL_DESTINATION_NOT_ACTIVATED`, `XRPL_DESTINATION_NO_TRUSTLINE`, `XRPL_DESTINATION_DISALLOWS_XRP`, `XRPL_ISSUER_CAN_CLAW_BACK` / `XRPL_ISSUER_FROZEN` / `XRPL_TRANSFER_FEE` / `XRPL_ISSUER_NOT_FOUND` (on a TrustSet; Ripple's own RLUSD has clawback by design, which is info), `XRPL_ENABLE_CLAWBACK`, `XRPL_ENABLE_DEPOSIT_AUTH`, `XRPL_SIGNER_LIST_REMOVED`, `XRPL_ESCROW_TO_OTHER`, `XRPL_CHECK_TO_OTHER` (the destination can cash up to SendMax), `XRPL_CHANNEL_TO_OTHER` (a payment channel created or funded for another destination; it claims with claims signed by the channel's PublicKey), `XRPL_CHANNEL_NOT_FOUND`, `XRPL_NFT_GIVEAWAY` (an NFT sell offer for nothing), `XRPL_OFFER_FAR_BELOW_MARKET` (a DEX order whose limit is more than 5% worse than the best rate the order book or AMM pool gives now: on a thin book it can fill down to that price; `details.yourRate`, `marketRate`, `worseByPct`, `source`), `XRPL_NO_MARKET` (no book or pool for the pair), the issuer checks above for the token an order buys and for AMM deposits and new pools, `XRPL_CREDENTIAL_ISSUE` (CredentialCreate for another account: you vouch for it, and services or permissioned domains that accept your credentials let it in), `XRPL_CREDENTIAL_NOT_FOUND` / `XRPL_CREDENTIAL_EXPIRED` / `XRPL_CREDENTIAL_ALREADY_ACCEPTED` (a CredentialAccept that would fail; a valid one is info `XRPL_CREDENTIAL_ACCEPT`, with the type and expiry), `XRPL_DELEGATE_SET` (a DelegateSet giving another account permissions that don't move funds, such as `TrustlineAuthorize` or `AccountDomainSet`; `details.permissions`), `XRPL_DELEGATE_NOT_FOUND` (the delegate account doesn't exist, so it fails), `XRPL_BATCH_NOT_ATOMIC` (a Batch with transactions of several accounts whose mode isn't `tfAllOrNothing`: your part can go through while the other account's part fails), `XRPL_TX_NOT_ANALYZED` (a transaction type this check doesn't judge), `LOOKALIKE_SITE`, `NEW_DOMAIN`, `DOMAIN_NOT_REGISTERED`. Info: `XRPL_NEW_DESTINATION`, `XRPL_REGULAR_KEY_REMOVED`, `XRPL_DELEGATE_REMOVED` (an empty Permissions list), `XRPL_BATCH` (the mode and inner transaction types), `XRPL_LEDGER_UNAVAILABLE`. A Batch (XLS-56) is judged by every transaction in `RawTransactions`, with the same rules as when signed on its own: their reasons carry `details.inner` (the place in the list) and `details.account` when another account sends it. It must hold 2 to 8 transactions and set exactly one mode flag, as the ledger requires. MPTs (XLS-33): opting in to hold one (`MPTokenAuthorize`) gets the issuer checks above from its issuance (clawback, locked, transfer fee), and `XRPL_MPT_NOT_FOUND` when there is no such issuance; a payment in an MPT that would fail is `XRPL_MPT_LOCKED` (the issuance or the destination's balance), `XRPL_MPT_NOT_TRANSFERABLE` (the issuer only allows transfers to and from itself), `XRPL_DESTINATION_NO_MPTOKEN` (the destination hasn't opted in) or `XRPL_DESTINATION_NOT_AUTHORIZED` (the issuer requires authorisation and hasn't given it); the issuer, read from the issuance ID, is screened like any party. Vaults (XLS-65) and lending (XLS-66), ready for when the `SingleAssetVault` and `LendingProtocol` amendments go live: a `VaultDeposit` is orange with `XRPL_VAULT_LENDS` when the vault lends deposits out (it has a loan broker or assets out on loan; loans are unsecured and the vault owner picks the borrowers; `details.lentOutPct`, `firstLossCoverPct`), `XRPL_VAULT_LOCKUP` for a closed-ended vault (a fixed-term fund: no withdrawals between its subscription end and redemption date), `XRPL_VAULT_PAPER_LOSS` when the vault carries an unrealized loss (deposits are priced at the full value, withdrawals at the value minus the loss; info on a withdrawal), and gets the issuer checks for the vault's token (no transfer fee: vaults don't charge one). `XRPL_WITHDRAW_TO_OTHER`: a `VaultWithdraw` or `LoanBrokerCoverWithdraw` whose `Destination` is another account. A `LoanSet` always carries info `XRPL_LOAN_TERMS` (borrower and lender, what the borrower receives after the origination fee, the payments, the total repaid, the interest and effective yearly rate, late terms, grace period); `XRPL_LOAN_COSTLY` (orange) when interest and fees together cost the borrower more than 36% a year. `LoanPay` carries info `XRPL_LOAN_PAYMENT` (the amount due and next due date). Orange because the transaction would fail: `XRPL_VAULT_NOT_FOUND`, `XRPL_VAULT_WRONG_ASSET`, `XRPL_VAULT_CLOSED` (a fund past its subscription), `XRPL_VAULT_LOCKED` (a withdrawal during the fund's term), `XRPL_VAULT_ILLIQUID` (more than the vault has available), `XRPL_VAULT_FULL`, `XRPL_LOAN_BROKER_NOT_FOUND`, `XRPL_LOAN_NOT_THE_BROKER`, `XRPL_LOAN_NO_BORROWER`, `XRPL_BORROWER_NOT_FOUND`, `XRPL_LOAN_OUTSIDE_TERM` (a fund lends only during its term, and the last payment must fall before redemption), `XRPL_LOAN_NOT_FOUND`, `XRPL_LOAN_NOT_YOURS`, `XRPL_LOAN_PAID_OFF`, `XRPL_LOAN_PAYMENT_LATE` (past due without `tfLoanLatePayment`). Info `XRPL_VAULT_PRIVATE`: only members of the vault's permissioned domain can deposit. The vault owner, lender and borrower are screened like any party. The owner's own vault and broker transactions (`VaultCreate`, `VaultSet`, `LoanBrokerSet`, `LoanBrokerCoverDeposit`, `LoanManage`, …) and the issuer's clawbacks are green. The ledger is read through public JSON-RPC (xrplcluster.com; testnet.xrpl-labs.com), cached for 5 minutes. Same price and route as the EVM check.

### Algorand transactions

```jsonc
// One base64 msgpack transaction (algosdk.encodeUnsignedTransaction, or a signed one), or a whole atomic group;
// no chainId: the network (mainnet or testnet) comes from the transaction's genesis hash
{ "type": "algorand", "transaction": "iqNhbXTOAA9CQKNmZWXN…" }
{ "type": "algorand", "transactions": ["iqNhbXTO…", "iqRhcGlk…"], "from": "ABC…" }
```

Algorand has no token approvals either: one field on an ordinary-looking transaction gives the account away. Every transaction the wallet sends (`from`, or the first transaction's sender) is judged by its fields; transactions from other accounts in the group are theirs to sign. Without `from`, or with one that sends nothing in the group, a rekey or close of another account is orange `OTHER_ACCOUNT_AT_RISK`. Red: `ALGORAND_REKEY` (rekeyTo hands the account's signing power to another key), `ALGORAND_CLOSE_ACCOUNT` (closeRemainderTo sends all remaining ALGO to someone and closes the account), `ALGORAND_ASSET_CLOSE` (an asset transfer's closeRemainderTo sends the whole balance of that asset to someone else), `ALGORAND_FAKE_STABLECOIN` (an asset called USDC or USDt that isn't Circle's 31566704 or Tether's 312769). Orange: `ALGORAND_CLAWBACK_TRANSFER`, `ALGORAND_ASSET_CLAWBACK` / `ALGORAND_ASSET_DEFAULT_FROZEN` (opting in to such an asset), `ALGORAND_APP_UPDATE_OR_DELETE`, `ALGORAND_APP_CLEAR_STATE`, `ALGORAND_ASSET_CONTROL_CHANGE` / `ALGORAND_ASSET_CONTROL_CLEARED` / `ALGORAND_ASSET_DESTROY`, `ALGORAND_KEYREG_NONPARTICIPATION`, `ALGORAND_HIGH_FEE` (over 0.1 ALGO), `ALGORAND_FAKE_ALGO`, `ALGORAND_GROUP_UNSEEN` (one transaction of a group: the rest runs with it unchecked), `ALGORAND_GROUP_MISMATCH`, `ALGORAND_TX_NOT_ANALYZED`, `SIMULATION_FAILS` (with `details.hint` in plain words for the usual causes: boxes, accounts, apps, assets, holdings or local state the transaction doesn't name, an app that refuses the call, a validity window that has passed, an account in the group short of ALGO). Also info: `ALGORAND_APP_CALL_PAYMENT`, a payment or asset transfer to an app's own account right before a call to that app, which the app reads as part of the call (`msg.value` for contracts compiled with Algorand Solidity, puya-sol; checked with a puya-sol contract on Algorand testnet, app 781748086). The group is simulated on a public node (algod `simulate`, empty signatures allowed; `ALGORAND_ALGOD_URL` / `ALGORAND_TESTNET_ALGOD_URL` override AlgoNode), which also tells how much a close would send (`details.closingAlgo`, `details.closingAmount`). `subject.transactions` lists what each transaction does. `origin` and `intent` work as for the other types.

### Stellar transactions

```jsonc
// A base64 XDR transaction envelope: unsigned, signed, or a fee bump (as an x402 payment on Stellar is sent)
{ "type": "stellar", "transaction": "AAAABQAAAAA7J7…" }
{ "type": "stellar", "transaction": "AAAAAgAAAAB…", "network": "stellar:testnet", "from": "G…" }
```

`network` is `stellar:pubnet` (default) or `stellar:testnet`. The wallet is `from`; without it, the one account that signs a Soroban authorization in the transaction (an x402 payment on Stellar is sent and paid for by the facilitator: the buyer only signs an authorization inside the USDC transfer), else the transaction's source. Operations of other accounts are theirs to sign (info `STELLAR_OTHER_SOURCE`); without `from`, or with one that isn't a source in the transaction, a dangerous one is orange `OTHER_ACCOUNT_AT_RISK`. Red: `STELLAR_ACCOUNT_MERGE` (accountMerge into another account: all its XLM goes there and the account is gone), `STELLAR_SIGNER_ADDED` (setOptions adds another key as signer), `STELLAR_MASTER_KEY_DISABLED` (masterWeight 0), `STELLAR_FAKE_STABLECOIN` (a payment, path payment, trustline or DEX offer in a USDC or EURC that isn't Circle's, also a token transfer the simulation shows), `ADDRESS_POISONING` (a recipient that starts and ends like an account the wallet dealt with before, its first and last four characters, but is another account; `details.lookalikeOf`). On Stellar a look-alike address sends a new account 0.0001 XLM within seconds of its first transaction, hoping the next payment is copied from the history (see [x402 on Stellar](https://fizzl.eu/research/x402-stellar-payments-october-2026/)). The wallet's counterparties are its latest 200 payments on Horizon: whom it paid, who funded it, who sent it more than a cent; dust doesn't count. Info `KNOWN_RECIPIENT` / `NEW_RECIPIENT`. Orange: `STELLAR_TOKEN_APPROVE` (a Soroban `approve` the wallet authorizes to another spender; `details.amount` is `unlimited` for an allowance of 2^100 or more), `STELLAR_HIDDEN_APPROVE` (the same inside a sub-call of what the wallet authorizes, or an approval only the simulation shows), `STELLAR_THRESHOLDS_CHANGED`, `STELLAR_MEMO_REQUIRED` (a payment without a memo to an account that asks for one, SEP-29: mostly exchanges), `STELLAR_DESTINATION_MISSING` (a payment to an account that doesn't exist fails), `STELLAR_PATH_NO_MINIMUM` (a path payment that accepts any amount at the other end), `STELLAR_HIGH_FEE` (over 5 XLM), `STELLAR_OP_NOT_ANALYZED`, `SIMULATION_FAILS`. Info: `STELLAR_FEE_BUMP`, `STELLAR_CONTRACT_CALL`, `STELLAR_TOKEN_TRANSFER` (a transfer the wallet authorizes), `STELLAR_MULTISIG`, `STELLAR_SIGNER_REMOVED`, `STELLAR_TRUSTLINE_REMOVED`, `STELLAR_DEX_OFFER`, `STELLAR_ACCOUNT_SETTINGS`, `STELLAR_ISSUER_ACTION`, `STELLAR_NODE_UNAVAILABLE`, and the other operation types by name. A Soroban call is simulated on a public RPC (`simulateTransaction`, with the authorizations left out so the signatures don't matter; `STELLAR_RPC_URL` / `STELLAR_TESTNET_RPC_URL` override mainnet.sorobanrpc.com and soroban-testnet.stellar.org): the answer then carries `simulation.changes` (every token transfer and approval with its asset as `CODE:ISSUER`), and `SIMULATED` lists what leaves the wallet. Accounts are read from Horizon (`STELLAR_HORIZON_URL` / `STELLAR_TESTNET_HORIZON_URL`). `subject.operations` lists what each operation does. Every party is screened against the OFAC SDN list. `origin` and `intent` work as for the other types.

### NEAR transactions

```jsonc
// A base64 borsh transaction (unsigned or signed), wallet-selector JSON, or several transactions
{ "type": "near", "transaction": "EAAAAGFsaWNlLm5lYXIA…" }
{ "type": "near", "tx": { "signerId": "alice.near", "receiverId": "intents.near", "actions": [{ "type": "FunctionCall", "params": { "methodName": "add_public_key", "args": { "public_key": "ed25519:…" }, "gas": "30000000000000", "deposit": "1" } }] } }
{ "type": "near", "transactions": ["…", { "signerId": "…", "receiverId": "…", "actions": [] }], "network": "near:testnet" }
```

On NEAR an account is controlled by its access keys. A full-access key can do everything; a function-call key can only call the methods it names on one contract, without a deposit, within a gas allowance. That is the sandbox NEAR gives an AI agent, and the riskiest transactions take it apart. `network` is `near:mainnet` (default) or `near:testnet`; the wallet is `from`, else the transaction's signer. Red: `NEAR_FULL_ACCESS_KEY_ADDED` (whoever holds that key owns the account), `NEAR_ACCOUNT_DELETED` (the NEAR goes to the beneficiary, tokens on the account are lost), `NEAR_CONTRACT_DEPLOYED_ON_WALLET` (DeployContract or UseGlobalContract on the wallet itself), `NEAR_LAST_FULL_ACCESS_KEY_DELETED` (read from the wallet's access keys: nobody controls the account any more), `NEAR_INTENTS_KEY_ADDED` (`add_public_key` on intents.near: that key can sign intents that move everything the wallet holds in NEAR Intents), `NEAR_STORAGE_UNREGISTER_FORCE` (NEP-145 `storage_unregister` with `force`: the token balance is burned), `NEAR_FAKE_TOKEN` (`ft_transfer`/`ft_transfer_call` in a token whose `ft_metadata` calls itself USDC, USDT or wNEAR but isn't the real contract; `details.real` lists those), `NEAR_LOOKALIKE_ACCOUNT` (a receiver spelled like a well-known account, such as `wrap-near.near` or `intents-near.near`). Orange: `NEAR_KEY_UNLIMITED_ALLOWANCE` (a function-call key with no gas limit), `NEAR_FULL_ACCESS_KEY_DELETED`, `NEAR_ACCESS_KEY_DELETED` (the keys couldn't be read), `NEAR_KEY_ON_OTHER_ACCOUNT`, `NEAR_CONTRACT_DEPLOYED_ON_OTHER_ACCOUNT`, `NEAR_NFT_APPROVAL`, `NEAR_INTENTS_DEPOSIT_FOR_OTHER` (a deposit into NEAR Intents whose `msg` credits another account), `NEAR_INTENTS_KEY_REMOVED`, `NEAR_LARGE_DEPOSIT` (10 NEAR or more to a contract that isn't a known one). Info: `NEAR_FUNCTION_CALL_KEY_ADDED` (its contract, methods and allowance), `NEAR_STAKE`, `NEAR_ARGS_NOT_JSON`, `NEAR_RPC_UNAVAILABLE`. **NEAR Intents:** send the message an agent is about to sign as `nep413` (`{ "message": "<JSON: signer_id, verifying_contract, deadline, nonce, intents>", "recipient": "intents.near", "nonce": "…" }`, or the signed `{ "standard": "nep413", "payload": {…} }`); signed intents inside an `execute_intents` call are read the same way. Red: `NEAR_INTENTS_GIVES_FOR_NOTHING` (a `token_diff` that only gives), `NEAR_INTENTS_BAD_PRICE`, `NEAR_INTENTS_KEY_ADDED` (`add_public_key`), `NEAR_FAKE_TOKEN` (a token received or withdrawn that calls itself USDC/USDT/wNEAR but isn't), `NEAR_LOOKALIKE_ACCOUNT` (receiver or verifier). Orange: `NEAR_INTENTS_UNKNOWN_VERIFIER` (signed for another contract than intents.near), `NEAR_INTENTS_LONG_DEADLINE` (valid more than a day), `NEAR_INTENTS_OTHER_SIGNER`, `NEAR_INTENTS_KEY_REMOVED`, `NEAR_INTENT_NOT_ANALYZED`. Info: `NEAR_INTENTS_SWAP` (what is given and received), `NEAR_INTENTS_TRANSFER`, `NEAR_INTENTS_WITHDRAW_TO_OTHER`, `NEAR_INTENTS_STORAGE_FOR_OTHER`, `NEAR_INTENTS_EXPIRED`. `NEAR_INTENTS_BAD_PRICE` (red) and `NEAR_INTENTS_POOR_PRICE` (orange): a swap that gives back less than half, or less than 90%, of what it takes in dollars, at the token prices NEAR Intents' own 1Click API quotes with (`NEAR_INTENTS_TOKENS_URL` overrides; swaps under $1 and tokens without a price aren't judged; `givesUsd` and `getsUsd` are added to `NEAR_INTENTS_SWAP`). A meta transaction (SignedDelegate) is judged by its inner actions, as its sender's. `subject.actions` lists what each action does. Read-only RPC (`NEAR_RPC_URL` / `NEAR_TESTNET_RPC_URL` override FastNEAR's free endpoints); NEAR has no public simulation call. Every party is screened against the OFAC SDN list. `origin` and `intent` work as for the other types.

### Smart-account payments (ERC-4337) and signed transactions: Incentiv's x402 schemes

```jsonc
// An unpacked v0.7 user operation, with the x402 requirements it pays (x402 on Incentiv: scheme incentiv-userop)
{ "type": "userop", "chainId": 24101, "userOperation": { "sender": "0x…", "nonce": "0x…", "callData": "0x…", "callGasLimit": "0x…", "verificationGasLimit": "0x…", "preVerificationGas": "0x…", "maxFeePerGas": "0x…", "maxPriorityFeePerGas": "0x…", "paymaster": "0x…", "paymasterVerificationGasLimit": "0x…", "paymasterPostOpGasLimit": "0x…", "paymasterData": "0x", "signature": "0x…" },
  "userOpHash": "0x…", "paymentId": "0x…", "validUntil": 1795590000,
  "x402": { "accepted": { "scheme": "incentiv-userop", "network": "eip155:24101", "amount": "10000", "asset": "0x16e43840d8D79896A389a3De85aB0B0210C05685", "payTo": "0x…", "maxTimeoutSeconds": 120, "extra": { "entryPoint": "0x3eC61c5633BBD7Afa9144C6610930489736a72d4" } } } }
// A signed EIP-1559 transaction (incentiv-eoa-tx)
{ "type": "signed_transaction", "signedTransaction": "0x02f8…", "x402": { "accepted": { "scheme": "incentiv-eoa-tx", … } } }
```

A smart account's owner signs `userOpHash`, which says nothing by itself: it authorizes whatever the operation does. presign-guard decodes the operation instead (no RPC is asked). It checks that `userOpHash` is this operation's hash (EntryPoint v0.7). It reads the account's `execute`/`executeBatch` calls: token transfers, approvals, unknown calls and native value. It reads the EntryPoint, factory, paymaster and gas limits. With `paymentId` and `validUntil` it checks the nonce lane that binds them. With `x402` it checks that the operation pays exactly the quoted amount of the quoted asset to the `payTo`, plus at most the paymaster's fee, and nothing else. `subject.actions` says what signing does ("pay 0.01 USDC to 0x…"). Any chain id works; on Incentiv (eip155:24101, [x402.incentiv.io](https://x402.incentiv.io)) the EntryPoint, account factory, Unified Token Paymaster and USDC are known.

Red: `USEROP_HASH_MISMATCH`, `USEROP_ENTRYPOINT_UNKNOWN` (orange off Incentiv for an EntryPoint other than v0.7's), `USEROP_FACTORY_UNKNOWN`, `USEROP_CALLS_UNREADABLE`, `USEROP_NONCE_LANE_MISMATCH`, `UNLIMITED_APPROVAL`, `APPROVAL_FOR_ALL`, `DELEGATECALL`, `X402_RECIPIENT_MISMATCH`, `X402_AMOUNT_ABOVE_REQUIRED`, `X402_ASSET_MISMATCH`, `X402_NETWORK_MISMATCH`, `X402_ENTRYPOINT_MISMATCH`, `X402_PAYS_TWICE`, `X402_EXTRA_CALLS` (anything beyond the payment and the paymaster fee), `TX_DEPLOYS_CONTRACT`.

Orange: `PAYMASTER_FEE_HIGH` (above the reference client's 0.25 USDC cap), `USEROP_PAYMASTER_UNKNOWN`, `APPROVAL`, `PERMIT`, `TRANSFER_FROM`, `UNKNOWN_CALL`, `CALL_SENDS_NATIVE`, `X402_VALIDITY_TOO_LONG` (a deadline past the seller's timeout), `X402_SCHEME_UNEXPECTED`.

For `signed_transaction`: `EIP7702_AUTHORIZATION` is red for every contract an authorization in the transaction delegates an account to. On Incentiv, also orange: `TX_GAS_ABOVE_LIMIT` (over 120,000) and `TX_DEADLINE_MISSING` (no `x402` deadline marker in the access list). Red there: `TX_NOT_EIP1559`.

Info: `PAYMASTER_FEE`, `USEROP_DEPLOYS_ACCOUNT`, `USEROP_DEADLINE_NOT_SENT`, `PAYMENT_EXPIRED`, `X402_AMOUNT_BELOW_REQUIRED`.

Every party is screened against the OFAC SDN list. Not covered: simulation and balances, Incentiv's TransferGate approvals, and the account's own code beyond `execute`/`executeBatch`.

Optional on every type: `"intent": "swap 10 USDC for ETH on Uniswap"`, what the agent says it is doing, in one sentence (up to 500 characters). TypeSafe's Jev compares it with what signing actually does (the decoded action, who gets an allowance, a payment or tokens, how much, unlimited or not): signing that does more than, or something else than, the intent is orange (`INTENT_MISMATCH`, `details.intent`, `details.probability`, `details.decidedBy` `jev` or `jev+claude`); a clear match is info (`INTENT_MATCHES`), and so is no answer (`INTENT_UNAVAILABLE`, also in `not_checked`). For an XRP Ledger transaction it isn't compared yet, and the answer says so (`INTENT_NOT_COMPARED`). This catches a prompt-injected agent about to sign something its user never asked for, such as an unlimited approval while it says it is paying for an API. Only when the server has TypeSafe set up; never red, never makes a verdict green. Without AI, on EVM approvals, permits and payments: when the intent names an amount of the token being granted (`"10 USDC"`, `"USDC 10"`, or `"$10"` for a USD stablecoin) and signing grants more than that (over 5% more, or unlimited), it is orange `INTENT_AMOUNT_EXCEEDED` (`details.intent_amount`, `details.granted`, `details.symbol`, `details.decidedBy` `rule`), so a huge exact approval below the unlimited line isn't green when the AI check is off or doesn't answer.

Optional on every type: `"origin": "https://…"`, the site asking for the signature or transaction (a URL or a hostname). Its domain age is looked up at the domain registry (RDAP): a domain registered less than 30 days ago is orange (`NEW_DOMAIN`), which catches the fresh phishing sites wallet drainers run on. It is also checked against phishing lists and lookalikes: on MetaMask's eth-phishing-detect blocklist (about 120,000 hosts, read hourly) or GoPlus's phishing list is red (`PHISHING_SITE`, `details.flaggedBy` names the lists); a site named like one of about 50 known crypto sites without being it (`metamask-login.com`, `0pensea.so`, `metamask.io.login-app.com`, `metamask.login-app.com`; `details.lookalikeOf`, `details.match`) is orange (`LOOKALIKE_SITE`); with `METAMASK_SCAN=on` (off by default: MetaMask's site-scanner endpoint has no published API or licence), a site MetaMask's own site scanner (Blockaid) blocks is orange (`WALLET_BLOCKS_SITE`), not red, because that scanner also blocks legitimate browser-payment pages. A source that can't be reached is `SITE_REPUTATION_UNAVAILABLE` (info), never a clean result. `ORIGIN_REPUTATION=off` turns these checks off. Local and IP origins are not looked up.

Recognised signatures: EIP-2612 `Permit`, DAI-style permit, Permit2 (`PermitSingle`, `PermitBatch`, `PermitTransferFrom`, batch and witness variants), EIP-3009 `TransferWithAuthorization` / `ReceiveWithAuthorization` (what x402 asks an agent to sign to pay), and Seaport `OrderComponents`.

An x402 payment moves one fixed amount to one recipient and grants no allowance, so paying a plain wallet is green (`PAYMENT_AUTHORIZATION`, info). It turns red if the recipient is flagged, and orange if the amount is effectively unlimited or the authorization stays valid for more than a month. Anything else comes back at least orange (`UNRECOGNIZED_SIGNATURE`).

**Transaction simulation.** Send a transaction with `from` (the wallet that would send it) and presign-guard runs it against the latest block (`eth_simulateV1` with `traceTransfers`, on every supported chain but Avalanche: 1, 10, 56, 137, 196, 8453, 42161 and 4663 (X Layer through dRPC, the only public node there that runs it); Avalanche's nodes don't run `eth_simulateV1`) to see what it really does, also inside routers, multicalls and EIP-7702 batches. The answer then carries `simulation: { ok, changes: [{ type: "transfer"|"approve", asset: "native"|"erc20"|"erc721"|"erc1155"|"nft_all", token, symbol, from, to, amount, rawAmount, tokenId }], gasUsed, source: "alchemy"|"rpc" }`, and an info line `SIMULATED` with what leaves and what arrives. Orange: `HIDDEN_APPROVAL` (the transaction sets an approval, or an approval for all NFTs of a collection, that the decoded call doesn't show, or for another spender than it shows; Permit2's own allowances too), `SIMULATION_NFT_OUT` (an NFT leaves the wallet), `SIMULATION_FAILS` (it would revert; `details.error`). With `intent`, the intent check compares it with the simulated balance changes, so "swap 10 USDC" while 5,000 USDC leaves is caught. Runs on Alchemy when the server has `ALCHEMY_API_KEY`, otherwise (or when Alchemy fails) on the chain's public RPC (`RPC_URL_<chainId>` overrides); `SIMULATION=off` turns it off. When no RPC answers, the check goes on without it (never a guessed green). `GET /health` shows a startup self-test per chain under `simulation`.

**Address poisoning.** With `from`, the recipients of a transfer (what the simulation sees leave the wallet, else the decoded `transfer`) are compared with the addresses this wallet has sent ETH or tokens to before (its latest 1,000 transfers, via Alchemy's `alchemy_getAssetTransfers`). A new recipient that starts and ends like one of them (at least 3 characters each side, 7 together) is red `ADDRESS_POISONING` with `details.lookalikeOf`: the classic trick of planting a look-alike address in the wallet's history so it gets copied. Info: `KNOWN_RECIPIENT` (paid before), `NEW_RECIPIENT` (never paid, no look-alike). Needs `ALCHEMY_API_KEY`; without it, or when Alchemy doesn't answer, the check is skipped (`ADDRESS_HISTORY=off` turns it off). `GET /health` shows its self-test under `addressHistory`. Without history too: a recipient or spender that starts and ends like a well-known contract (USDC, USDT, WETH, Permit2, the Uniswap, 1inch and 0x routers, Seaport) or like the token being moved, at least 4 characters each side not counting shared leading zeros, is red `ADDRESS_POISONING` with `details.lookalikeOf` and `details.name`.

**x402 requirements check.** Paying a 402 challenge? Send the entry of its `accepts` list you are paying as `x402` (either `{ "accepted": { … } }` or the entry itself, x402 v2 `amount` or v1 `maxAmountRequired`, CAIP-2 `eip155:8453` or v1 `base`) next to the EIP-3009 payment. presign-guard checks that the signature pays exactly what the seller asked, read from the typed data, never from a claim. Red: `X402_AMOUNT_ABOVE_REQUIRED` (it pays more than asked; `details.required`, `details.signing`), `X402_RECIPIENT_MISMATCH` (another `payTo`), `X402_ASSET_MISMATCH` (another token), `X402_NETWORK_MISMATCH` (another chain). Orange: `X402_VALIDITY_TOO_LONG` (the authorization stays valid well past the seller's `maxTimeoutSeconds`, at least an hour; anyone holding it can settle it until then, like a bearer token), `X402_DOMAIN_MISMATCH` (the seller's `extra.name`/`version` differ from the signature's EIP-712 domain), `X402_SCHEME_UNEXPECTED`, `X402_NETWORK_UNKNOWN`. Info: `X402_REQUIREMENTS_MATCH`, or `X402_AMOUNT_BELOW_REQUIRED` (the seller will refuse it). Why: research on x402 in 2026 ([Hardening x402](https://arxiv.org/abs/2604.11430), [Five Attacks on x402](https://arxiv.org/abs/2605.11781), a study of 15 facilitators) shows a hostile server or a broken client library can inflate the price, swap the recipient or token, or ask for a long-lived authorization.

**x402 upto, auth-capture and exact through Permit2.** In these schemes the agent signs to a canonical contract, not to the seller: the x402 upto proxy (`0x4020A4f3…0002` for Permit2, `0x4020ddd3…0006` for EIP-3009), the x402 exact Permit2 proxy (`0x402085c2…0001`), or the commerce-payments token collector of the auth-capture escrow (v1.1 or v1.0). The seller is bound through the Permit2 witness (`to`, and for upto `facilitator`) or through a hash in the nonce. Send the 402 entry as `x402` with the signature (EIP-3009 `ReceiveWithAuthorization`, or Permit2 `PermitWitnessTransferFrom` / `PermitTransferFrom`); for a nonce-bound payment (upto through EIP-3009, auth-capture) also send the salt your client generated: `x402: { "accepted": { … }, "payload": { "salt": "0x…", "saltNonce": "0x…" } }`. Red: `X402_SPENDER_NOT_CANONICAL` (another contract may move the tokens), `X402_RECIPIENT_MISMATCH` (the witness pays someone else), `X402_FACILITATOR_MISMATCH` (another facilitator may settle an upto payment), `X402_NONCE_MISMATCH` (the nonce commits to another payTo, facilitator, deadlines or fees), `X402_SALT_BINDING_MISMATCH`, `X402_UPTO_TRANSFER_AUTHORIZATION` / `X402_AUTH_CAPTURE_TRANSFER_AUTHORIZATION` (a `TransferWithAuthorization` where the spec requires `ReceiveWithAuthorization`), `X402_WITNESS_MISSING`, `X402_ESCROW_UNKNOWN`, `X402_SIGNATURE_TYPE_MISMATCH`, plus the amount, asset and network checks above. Orange: `X402_BINDING_UNVERIFIED` (no salt passed, so the nonce can't be reopened), `X402_CAPTURE_WINDOW_LONG` (an auth-capture hold longer than 7 days, which you can't reclaim before its capture deadline; the x402 reference client refuses it too), `X402_DEADLINES_OUT_OF_ORDER`, `X402_FEE_BOUNDS_INVALID`, `X402_AUTH_CAPTURE_TERMS_MISSING`, `X402_FACILITATOR_UNKNOWN`, `X402_METHOD_MISMATCH`, `X402_SCHEME_NOT_CHECKED` (batch-settlement and unknown schemes). Info: `X402_UPTO_MAXIMUM` (the most the seller can charge), `X402_AUTH_CAPTURE_TERMS` (held or charged, capture and refund deadlines, fee range and recipient), and `X402_PERMIT2_PAYMENT` in place of the orange `SIGNATURE_TRANSFER` when a Permit2 transfer is proven to be this x402 payment. The auth-capture nonce is tested against the reference vectors of the x402 TypeScript SDK.

**ENS payee-name (draft x402 extension, x402 Identity WG).** When the 402 names the seller's ENS name in `extensions["payee-name"]`, send its `extensions` along: `x402: { "accepted": { … }, "extensions": { "payee-name": { "info": { "name": "weather.402api.eth" } } } }`, plus `origin` (the site that asked for the payment). presign-guard resolves the name on Ethereum and checks that its owner-set records list that site (`org.x402.origins`, exact origin; a bare hostname counts as https) and the account this signature pays on that network (`addr(coinType)`, the ENSIP-19 default EVM address, or `org.x402.payto`), and that the name has not expired. Info `X402_PAYEE_NAME_BOUND`. Orange: `X402_PAYEE_NAME_ORIGIN_NOT_LISTED` (any site can put a well-known name in its 402; this name never authorized this one), `X402_PAYEE_NAME_PAYTO_NOT_LISTED`, `X402_PAYEE_NAME_EXPIRED`, `X402_PAYEE_NAME_NOT_NORMALIZED` (a lookalike). Info when it can't be decided: `X402_PAYEE_NAME_INCONCLUSIVE` (the lookup failed, never a warning), `X402_PAYEE_NAME_NETWORK_UNLISTED`, `X402_PAYEE_NAME_NO_ORIGIN`. EIP-3009 and Solana payments. Off-chain records (CCIP-Read) are fetched over https only, never from a private address. `ETH_RPC_URL` is optional (default ethereum-rpc.publicnode.com).

**Mandate check (x402 `authority` extension, draft).** An agent that pays under a spending mandate from its principal ([`x402-mandate/1`](https://github.com/x402-foundation/x402/pull/3220): "spend up to CAP, to recipients in R, until T", Ed25519-signed) can send it along with the EIP-3009 payment as `mandate: { mandate, alg: "Ed25519", sig, paymentId }`. presign-guard checks the payment about to be signed against the grant, offline: the issuer's signature, payer = `subject`, token = `asset`, recipient in `recipients` (or `"*"`, orange `MANDATE_ANY_RECIPIENT`), amount within `perPayment` and `cap`, not past `notAfter`, and the authorization's `nonce` equal to the binding of (mandate, paymentId) (§7), so the settled payment proves which grant it used. Outside the mandate is red (`MANDATE_INVALID`, `MANDATE_BAD_SIGNATURE`, `MANDATE_WRONG_PAYER`, `MANDATE_WRONG_ASSET`, `MANDATE_RECIPIENT_OUT_OF_SCOPE`, `MANDATE_OVER_LIMIT`, `MANDATE_EXPIRED`, `MANDATE_BINDING_MISMATCH` with `details.expectedNonce`); inside it adds `MANDATE_OK` (info) and the answer carries `mandate: { ok, digest }`. Payer, recipient and asset may be written as a bare `0x` address, a CAIP-10 account (`eip155:8453:0x…`) or a CAIP-19 asset (`eip155:8453/erc20:0x…`). Only the single-payment checks (§6, §7): cumulative spend against the cap needs the accountant's spend log and is not checked. The wire values match the draft's conformance vectors byte for byte (`test/mandate.test.mjs`).

## Response

```json
{
  "version": "2",
  "verdict": "red",
  "reasons": [
    { "code": "UNLIMITED_APPROVAL", "severity": "orange", "subject": "0x…", "details": { "token": "0x…" },
      "fix": { "expected": "an allowance for the amount this action needs", "saw": "an unlimited allowance",
               "change": "Approve 0x… for exactly the amount this action spends, not the maximum; approve again next time.",
               "retry": "change", "set": { "amount": "the exact amount needed" } } },
    { "code": "SIGNATURE_GRANT_TO_EOA", "severity": "red", "subject": "0x…",
      "fix": { "expected": "…", "saw": "…", "change": "Don't sign. No version of this request is safe; tell the user what was found.", "retry": "never" } }
  ],
  "fixable": false,
  "subject": { "chainId": 8453, "kind": "permit2_allowance", "offchain": true, "grants": [ … ] },
  "scope": "…",
  "sources": ["goplus"],
  "checkedAt": "2026-09-23T12:00:00.000Z"
}
```

Every token that is approved, permitted or paid is also checked with GoPlus token security (honeypot, impersonation, owner powers, taxes). Each grant in `subject.grants` carries `tokenSymbol` and `tokenName` when GoPlus knows the token. The verdict is the most severe reason: any `red` makes it red, otherwise any `orange` makes it orange. `info` reasons never change the verdict.

### Fixes: what to change to get green

A red verdict is a stop, not a direction. So every orange or red reason that has a known safe version carries `fix`
(`src/fixes.js`): `expected` (what a safe request looks like), `saw` (what this one does), `change` (what to do),
`set` (the field to set, where there is one) and `retry`:

- `change`: build the request again with the change and check it again; it can come back green (an exact approval
  amount, an expiry within the hour, the seller's own payTo and amount from the 402, the real token, a swap minimum);
- `elsewhere`: nothing in this request fixes it: use another contract, pool or site, or ask the user (an unverified
  contract, a Uniswap v4 hook that can block withdrawals or be upgraded);
- `ask`: only the user can decide (a smart account they chose, a token's own tax, a fresh wallet as spender);
- `never`: don't sign; no version is safe (sanctions, phishing, drainer patterns, honeypots).

`fixable` is `true` when every orange and red reason can be changed into green. A fix never changes the verdict:
the next request is checked again in full. Info reasons carry no fix.

### What a verdict covered: `checked` and `not_checked`

Green means "no problem found in what was checked", never more. So every answer (`src/coverage.js`) also says what
that was:

- `checked`: `[{ check, what }]`, for example `permissions`, `reputation`, `tokens`, `sanctions`, `site`,
  `simulation`, `lookalikes`, `uniswap_v4`, `x402`, `intent`;
- `not_checked`: `[{ check, because, why, send?, subject? }]`, where `because` is
  - `unavailable`: a check that applies couldn't run this time (a source didn't answer, GoPlus gave partial data,
    the chain didn't answer the proxy or hook lookup); asking again may help;
  - `not_sent`: the request lacks a field it needs, named in `send`: `from` (simulation and this wallet's own
    payment history), `origin` (phishing and look-alike sites), `intent` (does signing do what the agent meant),
    `x402` (the seller's 402, for a payment);
  - `out_of_scope`: presign-guard doesn't check this, and `why` says what does: a Uniswap v4 hook's code (its
    permissions come from its address), cumulative spend against a mandate, and for a payment whether the seller
    delivers (that is x402 Doctor's preflight);
- `checks_complete`: `false` when anything is `unavailable`.

An agent that wants a stronger green sends the fields named in `send`. A green with `checks_complete: false` is a
green on less than usual: worth asking again, or telling the owner. EVM requests get the full list; the other types
(messages, EIP-7702, Solana, XRPL, Algorand, Stellar, NEAR) list the sources that were asked and the checks that
couldn't run.

### Reason codes

| Severity | Codes |
|---|---|
| red | `ADDRESS_POISONING` (the recipient looks like an address the wallet paid before, or like a well-known contract, see Address poisoning), `X402_AMOUNT_ABOVE_REQUIRED`, `X402_RECIPIENT_MISMATCH`, `X402_ASSET_MISMATCH`, `X402_NETWORK_MISMATCH` (with `x402`: the payment is not what the seller asked), `PHISHING_SITE` (the origin is on a phishing list; `details.flaggedBy`), `PHISHING_ACTIVITIES`, `STEALING_ATTACK`, `SANCTIONED` and other GoPlus address flags, `MALICIOUS_DELEGATE` (an EIP-7702 wallet delegates to a flagged contract; details name the delegate and the flags), `SANCTIONED_ADDRESS` (on the OFAC SDN list; details name the SDN entry and program, and `alsoFlaggedBy: ["goplus"]` replaces GoPlus's own `SANCTIONED` for the same address), `CREATOR_OF_MALICIOUS_CONTRACTS`, `MALICIOUS_CONTRACT_BEHAVIOR`, `ON_DOUBT_LIST`, `UNLIMITED_APPROVAL_TO_EOA`, `SIGNATURE_GRANT_TO_EOA`, `NEW_WALLET_SPENDER` (a plain-wallet spender with no on-chain history or first seen under a day ago; from the oldest transfer Alchemy knows. Age is per chain, so a wallet that looks new on an L2 is also looked up on Ethereum and the older first-seen counts), `ORDER_PAYS_YOU_NOTHING`, and for the token itself `TOKEN_HONEYPOT`, `TOKEN_IMPERSONATION` (details name the real token), `TOKEN_AIRDROP_SCAM` |
| orange | `MALFORMED_APPROVAL` (calldata that starts like `approve`, `increaseAllowance` or `setApprovalForAll` but doesn't decode), `EIP7702_CALL_WITH_DELEGATION` (OWS: a transaction that delegates the wallet and calls a contract in one go), `OTHER_ACCOUNT_AT_RISK` (Solana, Algorand and Stellar: something dangerous to an account other than the one checked; send `from`), `INTENT_MISMATCH` (with `intent`: signing does more than, or something else than, what the agent says it is doing), `INTENT_AMOUNT_EXCEEDED` (with `intent`: more of a token granted than the amount the intent names; a rule, no AI), `HIDDEN_APPROVAL` / `SIMULATION_NFT_OUT` / `SIMULATION_FAILS` (with `from`: see Transaction simulation), `X402_VALIDITY_TOO_LONG` / `X402_DOMAIN_MISMATCH` (with `x402`, see above), `LOOKALIKE_SITE` (origin imitates a known brand), `AI_LOOKALIKE_SITE` / `AI_LURE_SITE` / `AI_TOKEN_IMPERSONATION` / `AI_SIGNATURE_IMPERSONATION` (AI second opinion: the site name imitates a brand or promises free tokens, a token's name pretends to be another token, or a signature request names its contract after a known protocol or token such as Permit2, Uniswap or USD Coin while the contract is not that one; `details.decidedBy` = `rule` (a dapp domain with its dot turned into a hyphen, such as `pump-fun.io`, a signature named exactly like a famous protocol, or on the XRP Ledger a token whose currency name copies RLUSD, such as `RLUSD2` or `RLUSDC`: decided by code, also without TypeSafe), `jev` or `jev+claude` (then with `details.probability`; only when the server has TypeSafe set up); never red, never makes a verdict green), `WALLET_BLOCKS_SITE` (MetaMask's site scanner blocks the origin), `UNVERIFIED_DELEGATE` (an EIP-7702 wallet delegates to unverified code), `UNLIMITED_APPROVAL`, `UNLIMITED_TRANSFER`, `APPROVAL_FOR_ALL`, `APPROVAL_TO_EOA`, `SIGNATURE_TRANSFER`, `LONG_LIVED_PERMISSION` (an allowance valid for more than 31 days, or an EIP-3009 payment valid for more than a day; with `x402`, `X402_VALIDITY_TOO_LONG` judges a payment instead), `NONCANONICAL_PERMIT2`, `UNVERIFIED_CONTRACT`, `RECENTLY_DEPLOYED`, `MARKETPLACE_ORDER`, `UNRECOGNIZED_SIGNATURE`, `BLACKLIST_DOUBT`, `MIXER`, `NEW_DOMAIN` (origin registered under 30 days ago), `NEW_WALLET_SPENDER` (a plain-wallet spender first seen under 7 days ago, or under a day when only a minimum age is known, which is always so on Optimism and Arbitrum, or one that holds coins but never sent anything and has no listed transfer, `details.history: "coins only"`, `details.minimum: true`; `details.ageDays`, `details.firstSeen`, `details.chain`), `DOMAIN_NOT_REGISTERED`, and for the token `TOKEN_PAUSED` (transfers are paused right now), `TOKEN_OWNER_CAN_CHANGE_BALANCES`, `TOKEN_OWNERSHIP_RECLAIMABLE`, `TOKEN_HIDDEN_OWNER`, `TOKEN_SELFDESTRUCT`, `TOKEN_CANNOT_SELL_ALL`, `TOKEN_CREATOR_MADE_HONEYPOTS`, `TOKEN_HIGH_TAX` (buy or sell tax of 10% or more), `TOKEN_UNVERIFIED` |
| info | `INTENT_MATCHES` (with `intent`: signing does what the agent says), `VERIFIED_ON_SOURCIFY` (GoPlus doesn't list the contract's source, Sourcify has it verified, so it counts as verified: no `UNVERIFIED_CONTRACT` or `UNVERIFIED_DELEGATE`), `KNOWN_RECIPIENT` / `NEW_RECIPIENT` (with `from`: the recipient was or wasn't paid before), `EIP7702_DELEGATED_WALLET` (a plain wallet with EIP-7702 code, treated as a wallet; details name the delegate contract, which is screened like a spender), `PARTIAL_SOURCE_DATA` (GoPlus returned partial data for this address), `PAYMENT_AUTHORIZATION`, `REVOKES_APPROVAL`, `OFFCHAIN_SIGNATURE`, `SIGNATURE_EXPIRED`, `UPGRADEABLE_PROXY` (only when the chain confirms a standard proxy layout: EIP-1967 or its beacon, EIP-1822, the older OpenZeppelin slot or an EIP-1167 clone; details name the kind and what it points to, or `confirmed: false` when the chain RPC can't be asked), `ON_TRUST_LIST`, `GOPLUS_FLAGS_ON_OFFICIAL_CONTRACT` (GoPlus flags an official contract on its own chain, such as the Uniswap Universal Router on Base, which it calls phishing for what others do through it: the flags are listed in `details.flags` and don't decide the verdict; Permit2 everywhere and the Uniswap Universal Router and SwapRouter02 on Ethereum and Base; a sanctions flag stays red), `UNDECODED_CALL`, and issuer controls on the token (USDC has several): `TOKEN_MINTABLE`, `TOKEN_PAUSABLE`, `TOKEN_BLACKLIST` (for a proxy token GoPlus has no answer, so the chain is asked, as in the token verdict: `source: "onchain"` and the role address), `TOKEN_UPGRADEABLE`, `TOKEN_TAX_MODIFIABLE`, `TOKEN_TRADING_COOLDOWN`, `TOKEN_TAX`, `TOKEN_ON_TRUST_LIST`, `TOKEN_NO_SECURITY_DATA` (GoPlus has no record of the token), `WALLET_AGE` (how long a plain-wallet spender has been on-chain, and on which chain it was first seen; `minimum: true` when the wallet can only be older than shown), `DOMAIN_AGE`, `DOMAIN_AGE_UNKNOWN` (no registration date to be had: a TLD without one, a site on shared hosting, or a name the registry doesn't know below a suffix like `.co.uk`; `details.why`), `SITE_ALLOWLISTED` (origin on MetaMask's allowlist), `SITE_REPUTATION_UNAVAILABLE` (a phishing-list source could not be reached; `details.sources`), `SANCTIONS_SCREENED` (the address is not on the OFAC SDN list; `details.listSynced` is when PG1 last synced the list, so the signed receipt shows which version was used), `DOMAIN_AGE_UNAVAILABLE` when the domain registry didn't answer, `WALLET_AGE_UNAVAILABLE` when Alchemy can't tell a wallet's age (or `ALCHEMY_API_KEY` isn't set), `SECOND_OPINION_UNAVAILABLE` when the AI check of the names (site, tokens, contract) didn't answer or wasn't sure (`details.not_judged`: the warnings it could have given), `INTENT_UNAVAILABLE` the same for `intent`, `INTENT_NOT_COMPARED` when an `intent` came with an XRP Ledger transaction (it isn't compared yet), and `SANCTIONS_SCREEN_UNAVAILABLE` when no sanctions list answers (the check goes on; GoPlus still carries a sanctions flag) |

### Signed verdicts

Every paid answer (HTTP and MCP) carries a `receipt` signed by presign-guard, so you can later prove **which verdict was delivered for which request**, not only that you paid:

```json
"receipt": {
  "request_id": "5f0c…",
  "route": "POST /v1/check",
  "input_sha256": "9a1e…",
  "payment": { "network": "eip155:8453", "asset": "0x8335…", "amount": "10000", "pay_to": "0x6B0F…", "payer": "0x0fD3…", "nonce": "0x5c1d…", "proof": "eip3009" },
  "signed_at": "2026-09-27T09:30:00.000Z",
  "signer": "0x…",
  "algorithm": "eip191-canonical-json-v1",
  "signature": "0x…"
}
```

- **What is signed:** the whole response with `receipt.signature` left out, as canonical JSON (profile `js-json-stringify-sorted-utf16-ascii-v1`: keys sorted by UTF-16 code units at every level, no whitespace, every code unit from U+007F up escaped as lowercase `\uXXXX`, numbers spelled as JavaScript's `JSON.stringify` writes them — `1.0` → `1`, `0.000001` → `0.000001`, `1e21` → `1e+21` — then UTF-8 bytes). Python's `json.dumps` matches only for ASCII keys and integers (it writes `1.0` and `1e-06`); use [`examples/canonical.py`](examples/canonical.py), with EIP-191 `personal_sign`. Flipping the verdict, or moving it to another request id, breaks the signature.
- **`input_sha256`** is the SHA-256 of the canonical JSON of `{"route": …, "input": …}`, where `input` is your JSON body (POST), your query parameters as strings (GET), or the tool arguments (MCP, route `mcp <tool>`). Recompute it to prove the verdict answers *your* request.
- **`payment`** ties the verdict to the payment that bought it, from your x402 payment payload. On Base: the payer and the EIP-3009 nonce, so anyone can find the settlement on-chain as the USDC contract's `AuthorizationUsed(payer, nonce)` event without trusting us. On Solana: the payer and a SHA-256 of the signed transaction you sent (the facilitator adds its fee-payer signature at settlement, so the final transaction id is not known when we sign).
- **Signer addresses:** [`/.well-known/presign-guard-signer.json`](https://presign-guard.fizzl.eu/.well-known/presign-guard-signer.json). Retired signers stay listed with their dates, so old receipts keep verifying.
- **Check one for free:** `POST /v1/verify` with `{"response": <the signed answer>, "route": "POST /v1/check", "input": <what you sent>}` returns `valid`, `signer`, `known_signer` and `input_matches`; for a transaction check also `binding`, with `valid_until` and `expired` (still ours, but ask again before you sign).

Verify it yourself (Node, viem):

```js
import { recoverMessageAddress } from "viem";
const { signature, ...rest } = answer.receipt;
const signer = await recoverMessageAddress({ message: canonicalJson({ ...answer, receipt: rest }), signature });
// signer must equal answer.receipt.signer and be listed in /.well-known/presign-guard-signer.json
```

Python (eth-account), with [`examples/canonical.py`](examples/canonical.py) (not `json.dumps`, which spells numbers differently):

```python
from canonical import verify_receipt
assert verify_receipt(answer) == answer["receipt"]["signer"]
# and the signer must be listed in /.well-known/presign-guard-signer.json (or certified by the payout wallet)
```

**Key rotation without client updates:** the payout wallet (`0x6B0F4651eD42893ab58139938175E4a69f175F25`, the `payTo` of every payment) authorises each signing key with a certificate: a `personal_sign` over

```
fizzl receipt signer
service: presign-guard
signer: <signing key address>
valid_from: <YYYY-MM-DD>
```

Set it as `RECEIPT_SIGNER_CERT` (`YYYY-MM-DD:0x<signature>`; the page `/sign-receipt-key` produces it from the wallet's browser; `/sign-receipt-key?service=x402-doctor` does the same for x402 Doctor, so the payout wallet signs on one site only). It is checked at startup and carried inside every receipt as `receipt.cert`, so a client that pins only the payout wallet verifies receipts from a new key offline. To rotate: generate a new `RECEIPT_SIGNER_SECRET`, sign a new certificate, move the old address to `RECEIPT_RETIRED_SIGNERS`.

The signing key comes from `RECEIPT_SIGNER_SECRET` (any long random string; it holds no funds and signs nothing but receipts). Without it, answers are unsigned.

### Bound to the transaction

A green verdict only counts for the transaction that was checked. The receipt of an EVM transaction check (`type: "transaction"` on `POST /v1/check`, `/v1/check/explain` and MCP `presign_check`) also carries a `binding`, inside the signature:

```json
"binding": {
  "scope": "evm-tx-v1",
  "tx": { "chainId": 8453, "from": "0x…", "to": "0x…", "value": "0", "data": "0x…" },
  "tx_sha256": "…",
  "valid_until": "2026-11-17T20:02:00.000Z"
}
```

`tx` holds the checked fields, normalised: addresses and data lowercase, value as a decimal string, `from` null when you sent none. `tx_sha256` is the SHA-256 of `tx` as canonical JSON (the same profile as above). `valid_until` is 2 minutes after the check for a swap and 10 minutes for anything else.

Right before signing, the wallet compares the transaction it is about to sign with the binding, offline. `checkBinding` in [`src/binding.js`](src/binding.js) answers:

| Result | Meaning | Do |
|---|---|---|
| `MATCH` | Same transaction, still valid, signed by presign-guard | Sign if the verdict is green (`sign_ok: true`) |
| `CHANGED` | A field changed since the check; `changed` names it: `to`, `value`, `chainId`, `from`, `authorizationList` (an EIP-7702 list that was added), or from the decoded call `spender`, `amount`, `recipient`, `amountOutMin`, `path`, `deadline`, `operator`, … (`data` when the call can't be decoded, or when `data` and `input` differ) | Don't sign: check the changed transaction again |
| `EXPIRED` | Older than `valid_until` | Ask for a fresh verdict |
| `UNTRUSTED` | Not signed by a presign-guard signer, changed after signing, or no binding (only EVM transaction checks carry one) | Don't sign |

```js
import { checkBinding } from "./src/binding.js";
const r = await checkBinding(txAboutToBeSigned, answer, { signers }); // signers from /.well-known/presign-guard-signer.json
if (!r.sign_ok) throw new Error(`${r.result} ${r.changed.join(",")}`);
```

Normal wallet fields (`gas`, `nonce`, `maxFeePerGas`, `type`) are ignored, not refused: they don't change what the transaction does. `MATCH` alone is never permission to sign: only `MATCH` with a green verdict is.

### Not covered

The simulation of signatures (only transactions are simulated), and what a site does with a signed plain message. Treat a green verdict as "no known risk signals", not as a guarantee.

Reporting a weak spot, and the rules this code always keeps, each with its code and test: [docs/SECURITY.md](docs/SECURITY.md).

## Payment security (Five Attacks on x402)

[Five Attacks on x402](https://arxiv.org/abs/2605.11781) (Li, Wang and Wang, 2026) describes five ways an x402 payment can go wrong between the HTTP request and the chain, and maps each to a mitigation. How this service handles them:

| Attack | What goes wrong | Here |
|---|---|---|
| I-A Revert-grant | The answer is released before the payment is final, and the payment then fails | The answer is held until the settlement is confirmed: `@x402/express` buffers it, and the XRPL and Solana paths wait for a validated, successful transaction. A failed settlement answers 402, never the content. |
| I-B Settlement preemption | Someone who sees the payment header submits the authorization first, so the server's own settlement fails | A protocol-level issue; the paper's fix is settlement bound to the facilitator. Here the payment header only travels over HTTPS and is never logged. |
| II Replay | One payment buys several answers | Each payment is claimed before it is sent, by what is signed, in the store that all processes share, and stays used for a week once it paid for an answer (`src/payment-lock.js`). Below that: EIP-3009 nonces on the EVM networks, a settlement cache keyed by the transaction on XRPL and Solana (an XRPL payment through t54 is also refused once its transaction is on the ledger, so a restart does not reopen it), an MPP Tempo transfer must carry the memo of one challenge (valid for minutes) and is claimed by its hash, and an MPP `xrpl` Payment must carry the `InvoiceID` of one challenge and is submitted once (its account sequence is then used). An XRPL payment's `InvoiceID` names this service and route, MPP sessions pay with cumulative vouchers (an old voucher buys nothing new, and two processes never spend the same part of one), and credits are taken atomically. |
| III Cache and header confusion | A shared cache (CDN, proxy) stores a paid answer and serves it to someone who did not pay | 402 challenges are `Cache-Control: no-store`; paid answers carry `private` (added by `@x402/express`) or `no-store`. |
| IV Server selection | Fake or manipulated listings steer agents to the wrong seller | `openapi.json` carries an ownership proof signed by the payout wallet (x402scan). Before paying another seller, x402 Doctor's pre-payment check (`/api/v1/preflight`, $0.001) flags impersonation, bait and payout addresses on the OFAC list. |

## Feedback

Found a bug, or missing something? Send it with `POST /feedback` (free, no payment) or the MCP tool `feedback`:

```bash
curl -X POST https://presign-guard.fizzl.eu/feedback \
  -H 'content-type: application/json' \
  -d '{"type": "feature", "message": "Support Arbitrum in /v1/token", "endpoint": "/v1/token"}'
```

`type` is `bug`, `feature` or `other`; `message` is required (up to 2000 characters); `endpoint` and `contact` are optional. The answer is `202` with an id. At most 10 reports per hour per caller. Reports go to the usage log, and a person reads every one; nothing in a report is run or changed automatically. `GET /feedback` shows the schema.

## Run locally

```bash
cp .env.example .env   # fill in PAY_TO and ANTHROPIC_API_KEY
npm install
npm test               # the whole test set, network mocked
npm run dev
```

## End-to-end payment test (Base Sepolia)

Fund a **throwaway** wallet with Base Sepolia test USDC, set `AGENT_PRIVATE_KEY` and `CHECK_URL` in `.env`, then run:

```bash
npm run client
```

The script makes a valid call, which should return 200 with a settlement receipt, and an invalid call, which should return 400 with no charge.

## Deploy to Render

The live service runs on Base mainnet: `render.yaml` sets `X402_NETWORK=eip155:8453`, which needs `CDP_API_KEY_ID` and `CDP_API_KEY_SECRET` (Coinbase CDP facilitator; the service refuses to start on mainnet without them). After the first paid call settles through CDP, the routes are listed in the CDP Bazaar. To test without real money, set `X402_NETWORK=eip155:84532` (Base Sepolia, public x402.org facilitator); without `X402_NETWORK` the code also defaults to Base Sepolia.

`PAY_TO_SOLANA` (optional) is a Solana address for USDC payments on Solana, offered on every paid route (the checks, the token verdict and the approvals audit); those payments settle through the PayAI facilitator (`SOLANA_FACILITATOR_URL` to override). Without it, they are paid on Base (and XRPL / Algorand when set).

`AFUEL_PAYMENTS=on` (optional, needs `PAY_TO_SOLANA`) also offers $AFUEL (AgentFuel, mint `8Qj1i5Q8DJ1HJW2rEpdzED47jNi2f5XvaqwykqQQpump`) on every HTTP paid route that takes USDC on Solana: the same price converted at the live AFUEL price (Jupiter, else the pump.fun bonding curve times the SOL price of Jupiter or, when Jupiter refuses, Coinbase), with a `AFUEL_DISCOUNT_PCT` discount (default 25), to the same Solana wallet and through the same facilitator. Without a price from the last 5 minutes the AFUEL option is left out of the 402. The Solana wallet needs an AFUEL token account first. `/health` shows the price in use under `afuel` (`fresh`: there is a price from the last 5 minutes).

$AFUEL holders: with `AFUEL_PAYMENTS=on` (and unless `AFUEL_HOLDERS=off`), a bot whose Solana wallet holds $AFUEL gets a few paid calls a day free. It signs `agent-coin-api:<unix seconds>` with its Solana key and sends `X-Wallet`, `X-Wallet-Timestamp` and `X-Wallet-Signature` (base58), the same headers as api.agentfuel.eu and x402 Doctor; the balance is read on-chain. Per wallet per day: Bronze (100k) 20, Silver (250k) 100, Gold (1M) 500, on calls priced up to `AFUEL_HOLDER_MAX_USD` (default 0.01); all holders together at most `AFUEL_HOLDER_DAILY_CAP` (default 2000) a day, counted in memory. `GET /v1/afuel/holder` shows the tiers, and with the headers the wallet's tier and calls left; answers carry `x-afuel-holder` (free, used_up, daily_cap, below_bronze, invalid_signature, unavailable); `/health` shows `afuel_holders`.

`ALGORAND_PAY_TO` (optional) is an Algorand address for USDC payments on Algorand (ASA 31566704), offered on every paid route and credit pack at the same dollar price; those payments settle through GoPlausible's public facilitator (`ALGORAND_FACILITATOR_URL` to override), which pays the Algorand fee. The account must have opted in to USDC. Unset or `off`: no Algorand option.

`STELLAR_FACILITATOR_KEY` (optional) is an API key for OpenZeppelin's "Built on Stellar" facilitator (generate one at channels.openzeppelin.com/gen); with it every paid route and credit pack also takes USDC on Stellar mainnet (the Stellar Asset Contract, 7 decimals) at the same dollar price, fees paid by the facilitator. `STELLAR_FACILITATOR_URL` points at another facilitator. `STELLAR_PAY_TO` is the receiving account, by default Frits's account with the USDC trustline; `off`: no Stellar option.

`NEAR_RELAYER_ACCOUNT` and `NEAR_RELAYER_KEY` (optional, set together): a NEAR account of its own (not the payout account) with a little NEAR for gas, and its full-access secret key (`ed25519:…`). With them every paid route and credit pack also takes USDC on NEAR mainnet (NEP-141 `17208628…36133a1`, 6 decimals) at the same dollar price, with the official `@x402/near` "exact" scheme: the buyer signs a NEP-366 delegate for one `ft_transfer`, the relayer submits it and pays the gas, so the buyer needs no NEAR. It settles in-process with our own relayer (`src/near-pay.js`), each signed delegate once. `NEAR_PAY_TO` is the receiving account, by default `x402fizzl.near`, which must be registered on the USDC contract (`storage_deposit`); `/health` shows `near.pay_to_registered` and the relayer's NEAR. `off`: no NEAR option. `NEAR_RPC_URL` overrides FastNEAR's public RPC.

`ACTIVITY_API_KEY` (optional): the Source API Key of presign-guard's [NEAR Builders Activity](https://activity.nearbuilders.org/activity) source. With it every settled NEAR payment is reported there as `check.paid`, with the buyer's NEAR account as actor and the transaction and amount as payload (all already public on chain), keyed on the transaction so a retry never counts twice (`src/activity.js`). A report runs after the settle and never delays or breaks the payment.

`BUILDER_CODE` (optional) is a Base Builder Code (ERC-8021, minted at base.dev), declared in every paid route's 402 as the `builder-code` extension: the buyer's x402 client echoes it and the facilitator writes it into the settlement, so Base attributes the payment. Unset or not a valid code: none.

`MPP_SECRET` (optional, mainnet) turns on MPP payment next to x402 on the paid routes, for agents that speak MPP (mppx): method `evm`, USDC on Base, settled by the CDP facilitator only after a successful answer. Any long random string; it signs the challenge ids. `MPP_TEMPO_RECIPIENT` adds MPP method `tempo` (push mode: the agent sends USDC.e on Tempo with the MPP memo and answers with the transaction hash, checked on a Tempo RPC; or pull mode: the agent sends the signed transaction, paying its own fee, and we check its one transfer, broadcast it and check the receipt): the address that receives it on Tempo. While the store is away `tempo` is not offered. `MPP_TEMPO_CHAIN=42431` switches to the Moderato testnet, `MPP_TEMPO_RPC` overrides the RPC.

With XRPL on (mainnet, `XRPL_PAY_TO`), MPP also offers method `xrpl`, the charge method of Ripple's [xrpl-mpp-sdk](https://github.com/ripple/xrpl-mpp-sdk): the same dollar price in RLUSD on the XRP Ledger, to the same account as x402's `xrpl:0`. Pull mode: the agent signs a Payment that carries the `InvoiceID` the challenge names (bound to that one challenge) and sends the blob; the in-process XRPL facilitator checks and submits it after a successful answer, as for x402. Push mode (a transaction hash) is refused. Tested end to end on testnet with the SDK's own client: the 402's `xrpl` challenge, the signed RLUSD Payment, the answer, the settlement, and the same credential refused a second time. `MPP_XRPL=off` turns the method off.

`MPP_TEMPO_OPERATOR_KEY` (optional, with `MPP_TEMPO_RECIPIENT` and `CREDITS_REDIS_URL`) adds MPP sessions (intent `session`, mppx): the agent opens a payment channel on Tempo once and pays each call with a signed voucher, no transaction per call. The channel pays out to `MPP_TEMPO_RECIPIENT`; the key is a separate operator account that only settles and closes channels and pays the gas (a few dollars of USDC.e on Tempo is plenty). Channel state lives in Redis; spend is settled on-chain after $0.50 or 10 minutes. Since 5 Nov 2026 the session is not offered in the 402 or in `openapi.json` (its challenge took 0.8 KB of the response headers, and Node clients refuse 16 KB); `MPP_SESSION_OFFER=on` offers it again. A channel that is already open still pays and is still settled.

`BACKGROUND_JOBS=off` (optional): the server answers requests but pings no search engine (IndexNow) and settles no MPP sessions. For a second copy of the service, such as the old host while moving to a new one (where it keeps redirecting its onrender.com address), so nothing runs twice. `TRUST_PROXY_HOPS` sets how many proxies in front append to `X-Forwarded-For` (default 3, measured on Render; 1 on Railway).

`PAY_TO` must be an EVM address (`0x` + 40 hex characters). Surrounding spaces are trimmed; anything else stops the server at startup with a clear error, so a typo can't publish an unpayable 402.

## Data sources

Risk data comes from the [GoPlus Security API](https://gopluslabs.io). Sanctions screening uses the [OFAC SDN list](https://sanctionslistservice.ofac.treas.gov/) straight from the US Treasury, in the wallet screen and in every check: the spender or recipient on EVM, and on Solana, the XRP Ledger and Algorand every party a transaction pays, hands control to or trades with (`OFAC_SDN_URL` overrides the address, `OFAC_SDN=off` skips the download; credited as `ofac-sdn` in `sources`). Until the list is loaded after a restart, EVM checks screen through [PG1](https://pg1-ai-agent.vercel.app) (credited as `pg1` in `sources`; set `PG1_API_KEY` to a PG1 membership key to be exempt from PG1's anonymous rate limit). MetaMask's phishing list ([eth-phishing-detect](https://github.com/MetaMask/eth-phishing-detect)) is read straight from GitHub (`PHISHING_LIST_URL` overrides the address, `PHISHING_LIST=off` skips it; credited as `eth-phishing-detect`). A site's domain age comes from the domain registries themselves (RDAP, the servers [IANA lists](https://data.iana.org/rdap/dns.json) plus a few it doesn't; credited as `rdap`); some registries, like .eu and .de, publish no date, and a site on shared hosting (`you.vercel.app`, any host on the Public Suffix List) has no date of its own: both are info, never a warning. The token verdict adds [RugCheck](https://rugcheck.xyz) (Solana) and [DexScreener](https://dexscreener.com) (market data). Transactions sent with `from` are simulated with the standard `eth_simulateV1` call, on [Alchemy](https://www.alchemy.com) when `ALCHEMY_API_KEY` is set (credited as `alchemy` in `sources`), else on the public RPC. How long a plain wallet has existed is the date of its oldest transfer, also from Alchemy (`WALLET_AGE=off` skips it). Plus `eth_getCode` on a public RPC to recognise EIP-7702 wallets (override with `RPC_URL_<chainId>`). Explanations come from Claude (Anthropic).

## License

Copyright (C) 2026 Frits Zwager. Licensed under the GNU Affero General Public License v3.0 only (AGPL-3.0-only); see [LICENSE](LICENSE). If you run a modified version as a network service, you must offer its source code to the users of that service.
