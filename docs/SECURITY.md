# Security

For Presign Guard (`server.js`, https://presign-guard.fizzl.eu).

## Reporting a problem

Mail frits@fizzl.eu, in English or Dutch (the same address as in `/.well-known/security.txt`). Please don't put a weak spot
that is still open in a public issue: a request that gets a green verdict and shouldn't, a way to an answer that wasn't paid
for, a way to charge a buyer twice. Send the request; that is all it takes. Don't pay with other people's money or read other
people's answers to prove it.

## What this is for

The rest is for whoever changes or reviews this code, a person or an agent: what is protected, from whom, and the rules that
always hold. A change that breaks a rule is wrong, also when every test passes. A change to a rule itself changes this file in
the same pull request, and says so in its description.

## What is protected

1. **The verdict**: an agent signs because of it. It is decided here, not by whoever made the request.
2. **The buyer's money**: charged once, for an answer that was given.
3. **The buyer's answer**: only for who paid for it.
4. **Prepaid credit, vault balances and keys** in the shared Redis (`CREDITS_REDIS_URL`), which x402-doctor and
   ichimoku-signal use too.
5. **What people send in**: transactions, addresses and texts that may be private.
6. **The server**: what it can reach that the internet can't, and its memory.

Presign Guard never holds a user's key, never asks for one, and never signs or sends the transaction it checks.

## Who is on the other side

| Who | What they control |
|---|---|
| whoever made the transaction or text being checked | every byte of it, the token's name and symbol, the contract's code, the site's name, text written to steer an AI |
| a buyer | every header and byte of a request, how many are sent at once, when to hang up |
| anyone who saw a signed payment | sending it to the chain first, or to another route |
| the sources (GoPlus, chain nodes, lists, Jev, Claude) | may be down, slow, incomplete or wrong |
| the facilitator | may be slow, wrong, silent, or say no after the money moved |
| the chain and its public nodes | can take back the last blocks; a node can be behind or down |
| this service itself | stops at any line (a deploy, a crash), and runs twice for a while when a new version goes live |

## Rules that always hold

Each one with the code that keeps it and the test files that try it. The words count: what a rule doesn't say isn't promised.

### The verdict

| Rule | Code | Test |
|---|---|---|
| The most severe reason decides: any red is red, any orange is orange. Information never changes a verdict. | `src/presign-guard.js` | `presign-guard` |
| Green means "no problem found in what was checked", never "safe". A `/v1/check` answer also says what couldn't be checked (`not_checked`, `checks_complete`), an AI opinion that didn't come included (on a server that asks for one), and names a source only when it said something. | `src/coverage.js`, `src/answered.js`, `src/jev.js` | `coverage`, `check-sanctions`, `jev`, `presign-guard` |
| A model's judgement can only add. In a transaction check it adds orange or information; it never makes a verdict green and never makes one red by itself. | `src/jev.js` | `jev` |
| Text that is checked is data. This code never carries it out, and a model gets it as data, next to a question of ours. | `src/injection.js`, `src/jev.js` | `injection`, `jev` |
| No verdict without the check it is about: the injection check without Jev, and a wallet screen without a sanctions list, are a 503 that costs nothing. | `src/injection.js`, `src/screen.js` | `injection`, `screen` |
| A real token, site or contract is known by its address or exact name, never by what it calls itself. | `src/jev.js`, `src/phishing-list.js`, `src/token-verdict.js` | `jev`, `phishing-list`, `token-verdict` |
| Both lists are asked for every hour, and the sanctions file is read whole once a day. A download that failed, was cut off or holds far too few entries never replaces the last good sanctions or phishing list. One with less than 80% of what we have, or a sanctions file published earlier than ours, only does a day after the first such answer, when no answer in between said that ours is still right. When a list wasn't checked for three days it is still used, and the paid answer says so (`/v1/screen` and Solana approvals: `SANCTIONS_LIST_STALE`; `/v1/check`: `not_checked`; the injection check: `stale` in its reason). | `src/ofac.js`, `src/phishing-list.js`, `src/screen.js`, `src/approvals.js`, `src/coverage.js` | `screen`, `phishing-list`, `presign-guard`, `check-sanctions`, `solana-approvals` |
| A signed verdict can't be changed without its signature failing. It carries a hash of its request, so whoever checks it together with the request sees when it was made for another one. For an EVM transaction (type `transaction`) `checkBinding` also refuses another chain, recipient, value or data, an EIP-7702 authorization that was added, another sender when both name one, and a verdict that is past its time. | `src/receipt.js`, `src/binding.js` | `receipt`, `binding` |
| A fix never says a request is safe: what it changes is checked again in full. A red reason without a fix stays red; it only means that no fix is known. | `src/fixes.js` | `fixes` |

### Charging

| Rule | Code | Test |
|---|---|---|
| Over x402 and MPP's `evm` and `xrpl` methods only an answer that succeeded is settled: a 4xx or 5xx costs the buyer nothing. Credits and vault credit are given back. (Over Tempo the payment comes first, see below.) | `@x402/express`, `src/mpp-pay.cjs`, `src/credits.js`, `src/fizzl-vault.js` | `presign-guard`, `mpp-pay`, `credits`, `fizzl-vault` |
| The answer leaves after the settlement is confirmed. If the settlement fails, or nobody can say how it ended, the buyer gets no answer. | `@x402/express`, `src/mpp-pay.cjs` | `payment-id`, `mpp-pay` |
| One signed payment pays one answer or one credit pack: with a payment id or without, over x402 (HTTP or MCP) or MPP, in every process on the same store. It is claimed before it is sent, and stays claimed while the work on it goes on, for 15 minutes at most; meanwhile it isn't sent again. Once it paid for an answer it isn't either, until a week after that and a week after it ran out, whichever is later. One that gave no answer is free again. Over x402 one that paid already, or that is being sent, is refused before any work is done for it, or, when the store can't say that in time, right before it would be sent. So is one that another request in the same process is worked for (two processes can both do the work; one of the two is sent). A payment is known by what is signed, never by what a sender can write around it or by the form it is written in (one that can't be read is refused). An MPP session pays many calls from one channel: what each call takes from its balance is written only when the balance is still what it was when it was read, so no two processes spend the same part. | `src/payment-lock.js`, `src/answer-store.js` (`claim`, `replace`), `src/payment-retry.js`, `src/mpp-pay.cjs`, `src/mpp-session.js` (`redisAtomic`) | `payment-lock`, `payment-id`, `mpp-pay`, `mpp-session`, `credit-packs-server` |
| A payment that may have paid already is never answered with a new one to sign, over HTTP, MCP or MPP: not one that is used or in use, not one that the facilitator says the chain has, not one that was sent and of which nobody says how it ended, neither right after it was sent nor when it comes again and is refused then, not a Tempo payment that doesn't fit the request, and not one that is too old to know. The refusal has the reason as a code. | `src/payment-retry.js` (`noNewPayment`, `refusedAs`, `refusalOf`, `overMcp`), `src/mpp-pay.cjs` | `payment-id`, `payment-id-server`, `mpp-pay` |
| A payment without an id that was sent while nobody said how that ended keeps its request and its answer. It gives that answer only for the same request on the same terms, and only when the chain shows that it landed, that this service sent it, and that it was sent for nothing else, here or at another service on this store. When two processes each made an answer, because one of them couldn't look, both give the one that is in the store (what can go wrong while the store fails: see "What is not promised"). When it settles later it pays that one request. Nothing is kept for a payment that settled, or that was refused with a clear reason, and nothing for a credit pack: its answer is a key worth money, given once. | `src/payment-retry.js` (`handleBare`, `startBare`) | `payment-id`, `payment-id-server` |
| "Used" and "not known any more" are two answers. How long is remembered goes along with each answer to a payment. A payment that ran out longer ago than that is refused as one nobody can tell anything about, whether it was used or not, before it is sent. | `src/payment-lock.js` (`endOf`, `usedUntil`), `src/payment-retry.js` (`standing`) | `payment-lock`, `payment-id`, `mpp-pay` |
| A Tempo payment was made before the request, so nothing is given for it without the store's word: it is claimed first, and written down as used before the answer goes out. It pays the one 402 that its memo names, and no two 402s are the same. While the store is away, or doesn't take what is written to it, `tempo` isn't offered (the second is asked at a 402, once in five minutes: who gets a 402 while it is being asked may still see it). | `src/mpp-pay.cjs`, `src/payment-lock.js` (`strict`) | `mpp-pay`, `payment-lock` |
| A payment id belongs to one buyer and one request on one set of payment terms (scheme, network, asset, amount, payTo; not the amount in a coin whose price moves); with another request it is a 409, and so it is on other terms once it paid or while its request runs, also when the answer is still there. (A payer can only be read on EVM networks: the same id on Base and then on Solana belongs to two buyers.) It becomes free only when its payment was never sent, or when the chain shows that it didn't land and can't any more, for more than 60 seconds in the chain's own time. An id whose payment has an unknown end stays held for a week, and for one more week a purchase with it says that (`expired_unknown`). | `src/payment-retry.js`, `src/payment-rail.js` | `payment-id`, `payment-rail` |
| An answer that was given while the chain could still take its payment back is looked at again after the margin. What comes of it is written down once, next to the first word, which never changes, and at the latest an hour after the margin it is no longer `pending`. A look that was cut short decides nothing. | `src/payment-retry.js` (`recheck`) | `payment-id` |
| Each verdict says how often it was found before, for that word and not for the service as a whole. One signed payment counts once for a word, whatever ids it comes with (after a restart: when it is one of the last 30). A count that isn't known is `unknown`, never 0. When the meaning of a word changes, its version goes up and its count starts again. No answer waits for these counts, they decide nothing, and a store that is late with them holds up no purchase. | `src/verdict-evidence.js`, `src/answer-store.js` (`aside`) | `verdict-evidence`, `payment-id` |
| In a browser the pay button signs a new payment at each click. A payment whose answer got lost, or broke off halfway, goes again as it is. Until its end is known it is kept in the tab's own storage, and at the next click for the same request it goes first: a 402 for it lets the new one go. When the service can't tell how it ended (it can't read every chain), or says it was used, the new one only goes when the person says so after a look in the wallet, and not within ten minutes while it is unknown. The signed payment goes nowhere but to the request it was signed for. | `src/pay-again.js`, `public/index.html` | `pay-again` |
| Stored answers are encrypted with a key made from the buyer's id, and the id itself is not stored. A credit pack's answer (a key) is never handed out again. | `src/answer-store.js`, `src/payment-retry.js` | `answer-store`, `credit-packs-server` |
| A credit pack is only sold while the store answers: it is asked for each sale, and a pack that then can't be stored is an error answer, so nothing is settled. | `src/credits.js` (`packGate`) | `credits`, `credit-packs-server` |
| A credit pack earns no vault credit, in any spelling of its route. Vault credit is given only over a payment that settled, or an MPP session's voucher that was checked, and never over more dollars than the paywall compared with its own price. | `src/credits.js`, `src/fizzl-vault.js` | `credit-packs-server`, `fizzl-vault` |
| In an MPP session every answer is paid with a voucher that is checked first. A top-up or a close is not a payment for an answer. | `src/mpp-session.js` | `mpp-session` |

The payment files (`src/payment-lock.js`, `src/payment-retry.js`, `src/payment-rail.js`, `src/answer-store.js`) are copies from
[x402-doctor](https://github.com/Fizzl13/x402-doctor), where they are changed and reviewed. Its
[docs/SECURITY.md](https://github.com/Fizzl13/x402-doctor/blob/master/docs/SECURITY.md) has their rules one by one.

### Keys and access

| Rule | Code | Test |
|---|---|---|
| No key here can move the income: every payment goes to the payout wallets, whose keys are not on the server. The receipt key holds no money, the NEAR relayer only pays network fees, and the MPP session key can settle only to the payee. | `src/receipt.js`, `src/near-pay.js`, `src/mpp-session.js` | `receipt`, `near-payments`, `mpp-session` |
| The internal and partner keys are compared in constant time (to be read in the code: a test can't show it), and only a long one switches that access on. A wrong partner key is a 401, never a free answer. | `src/internal.js`, `src/partner-keys.js` | `internal`, `partner-keys` |
| Credit keys are stored as a hash. | `src/credits.js` | `credits` |

### The server and what people send in

| Rule | Code | Test |
|---|---|---|
| An address that someone else chooses is fetched through `src/guarded-fetch.js`: https only, no private address (checked at connect time), no redirects, at most 256 kB, and 8 seconds for the whole answer. Everything else starts at a host that this code, or IANA's registry list, names. | `src/guarded-fetch.js` | `guarded-fetch` |
| The usage log gets no copy of the text of an injection check, but where it came from, how long it was and the verdict. The error about a body that isn't JSON doesn't repeat it. | `src/usage.js`, `src/error-report.js` | `usage`, `injection-quick`, `error-report` |
| Logs and error reports never hold a payment header, a key or a visitor's IP address. The usage log has a code instead, made with a secret. | `src/usage.js`, `src/usage-log.cjs`, `src/error-report.js` | `usage`, `error-report` |
| What visitors send as feedback is untrusted. It is never carried out. | `src/feedback.cjs` | `feedback` |

## What is not promised

- A green verdict is not a guarantee. The README says what is not covered.
- A verdict is about that moment. Pools, prices and contracts move, so for an EVM transaction the receipt has an end time.
- The 60 seconds of the payment id are a margin, the same on every network, not proof that a block is final. Only EVM payments
  (EIP-3009) can be looked up. After a week an id is let go: this service's own limit, not proof that a payment failed.
- An answer given inside those 60 seconds stays the buyer's, also when the chain takes the payment back; that is written down
  (`settlement_vanished`), and that is all. The second look happens in the process that gave the answer. When it stops before
  that, the look comes with the next request for the answer; when nobody asks again within a day, it doesn't come.
- While the store is away, and when it answers late (after about two seconds) or fails twice in a row as a payment is claimed,
  each process decides from its own memory (except for Tempo; for a payment id only after a minute), and a restart forgets
  which ids and payments were used. A signed EIP-3009 payment is still taken only once: the chain sees to that. Without a store
  set up, that memory is all there is, for Tempo too. Sent again sooner than the ten seconds a buyer is told to wait, a payment
  without an id can also get two answers then, or none, when the store fails at just that moment; the chain still takes it once.
- An answer can be fetched again only over plain x402 with a payment id. Without one, and over MCP or MPP, a buyer whose
  connection breaks off after paying doesn't get it: that payment is used. (Over plain x402 there is one exception without an id: a
  payment that was sent while nobody said how that ended.)
- A payment is public once it is on the chain, and an id is not. So in that one exception whoever has the payment and knows the
  whole request it was sent with, body included, gets the same answer for a day. A buyer who minds that uses an id.
- A process that stops while it works on a payment leaves it claimed: another request with that payment is refused for up to
  2 minutes. One that stands still for longer than that loses its claim, and another process may take the payment.
- That a payment is used is written to the store as its answer goes out, and tried again for about an hour; only a Tempo payment
  waits for it. If the process stops in that same moment, or the store stays away longer, the other processes know that payment
  only by what the facilitator and the chain say.
- When a payment runs out is read on the EVM networks. On the others a used payment is known for a week after its use, and
  after that the facilitator and the chain have to refuse it. The same goes for a payment that is good for longer than a year,
  a year and a week after its use.
- That a payment was sent and nobody said how it ended is written down when that is known. When the process stops while a payment
  without an id is being settled, or the shared store can't be asked, one that comes again and is refused then gets an ordinary
  402. (With an id the chain is asked, where that can be done.)
- That a Tempo node took a transaction is remembered by the process that sent it, not in the store. At another process, or after a
  restart, a node that refuses that transaction while it isn't in a block yet leads to an ordinary 402, unless the node says that it
  has it already or that its nonce was used.
- That the chain has a payment already, while this service doesn't know it, is the facilitator's word, and so is that a settlement
  has no known end. One that doesn't say it in words that are known here (`CHAIN_HAS_IT`, `NO_WORD` and `TROUBLE` in
  `src/payment-retry.js`) leads to an ordinary 402.
- Over MPP's Tempo method the payment comes first and the answer after it. When the answer fails, the same credential works
  again until its challenge ends (five minutes). A challenge that was given out just before the store went away can still be
  paid; that payment is only of use when the store is back before the challenge ends. In an MPP session a voucher counts from the moment it is checked.
- An id proves that a retry is the buyer's, so an id that is easy to guess protects less. Clients should pick a random one.

## Changing this code

1. Read the rules above for the part you touch. Say in the pull request which ones it touches and why they still hold.
2. A verdict that is too green is worse than one that is too red. A new check, or a fix of one, comes with the attack as a
   test, and with the ordinary request next to it that must stay green.
3. A change in the payment files is made in x402-doctor first.
4. Run the `verify` skill (`.claude/skills/verify`).
