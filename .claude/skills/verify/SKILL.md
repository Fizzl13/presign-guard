---
name: verify
description: Check a change in Presign Guard before it is merged and after it is live. Use after changing code here, before opening or updating a pull request, and after a deploy. Covers the whole test set without network, starting the server without keys, the payment lock and payment-id code that come from x402-doctor, and live checks that never pay.
---

# Verify a change in Presign Guard

What must stay true about verdicts, money, answers and keys is in [docs/SECURITY.md](../../../docs/SECURITY.md); read it
before changing or reviewing a check or payment code.

**Nothing here pays, and nothing may.** No wallet key, no payment header that could settle, no `npm run client`.

Commands run from the root of the repository, with Node 24 (`node -v`), after `npm ci --ignore-scripts`.

```sh
OFF="--import=$PWD/.claude/skills/verify/scripts/no-network.mjs"   # for NODE_OPTIONS: Node can't connect to anything outside this machine
```

## Before the pull request

**The whole test set** (about a minute; the same files as `npm test`):

```sh
NODE_OPTIONS="$OFF" node --test --test-reporter=tap test/*.test.mjs > /tmp/presign-tests.txt; grep -E '^not ok|^# (tests|pass|fail)' /tmp/presign-tests.txt
git checkout -- examples/__pycache__   # a test runs Python, which writes its cache file again
```

A test that passes in CI and fails here reaches the real network: give it an answer of its own. A test that fails only
sometimes is a bug in the test or the code: find it, don't run it again until it passes.

**A change in what is checked**: a verdict that is too green is worse than one that is too red. Write the attack as a test
first, see it come out green, then fix it. Then the other way round: the ordinary request next to it (the real token, the
exact amount, the seller's own address) still comes out green. New reason codes go in the README's table, in `src/fixes.js`
and in `src/coverage.js`.

**The server, without network, keys or money** (the payout address is a burn address):

```sh
env -i PATH="$PATH" HOME="$HOME" PORT=4493 PAY_TO=0x000000000000000000000000000000000000dEaD BACKGROUND_JOBS=off NODE_OPTIONS="$OFF" node server.js
```

It starts on the test network Base Sepolia. `/health` answers 200 and says which lists and models it can't reach; the home page
shows; a paid route answers with an error instead of a 402, because no facilitator can be reached. (`ok` is true all the same:
it only means that the server runs.) Paid calls are for the tests, which bring a facilitator of their own. Stop the server by its
process id.

**The payment lock and the payment id** (`src/payment-lock.js`, `src/payment-retry.js`, `src/payment-rail.js`,
`src/answer-store.js`, `src/verdict-evidence.js`, and `src/pay-again.js` for the browser, with `payment-lock`, `payment-id`, `payment-rail`, `answer-store`, `verdict-evidence` and `pay-again` in `test`): these are copies. A change is made and reviewed in x402-doctor
(https://github.com/Fizzl13/x402-doctor), then copied; never change them here. With that repository next to this one:

```sh
node ../x402-doctor/.claude/skills/verify/scripts/copies.mjs . -     # says "same" twelve times
```

Its `verify` skill has the checks for that code (random buyers, a chain that takes back blocks, taking pieces out). Two of
them also run on the copy: `race.mjs` and `reorg.mjs` with `src` as the first argument. What Presign Guard itself does around
it is in `test/payment-id-server.test.mjs` and `test/credit-packs-server.test.mjs`. The same lock in `src/mpp-pay.cjs` (the
Doctor's `lib/mpp-pay.js` with XRPL added) is brought over by hand; its tests are `mpp-pay`,
`mpp-pay-evm-tempo` (Ichimoku Signal's set for the same file) and `mpp-tempo-pull`.

**Pages**: `node ../x402-doctor/.claude/skills/verify/scripts/pages.mjs /tmp/pages http://127.0.0.1:4493/` makes pictures on a
laptop and a phone and reports errors, sideways scrolling and missing files. Look at the pictures as well. A new or changed
file address (`?v=N`) is not opened live before its deploy is done: a cache would keep the old answer.

## After the deploy

A merge to `main` goes live on Render by itself in a few minutes. It is the new version only when `uptime_s` in `/health` is less
than the time since the merge. Then, without paying:

```sh
curl -s https://presign-guard.fizzl.eu/health     # uptime_s, and what it says about each source
curl -s -o /dev/null -w '%{http_code}\n' -X POST -H 'content-type: application/json' -d '{}' https://presign-guard.fizzl.eu/v1/check     # 402
curl -s "https://presign-guard.fizzl.eu/v1/token/quick?chain=base&address=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"     # the real USDC: green
```

The free quick routes allow ten calls an hour per address. What only a real payment would show is not tried live: say in the
report that it rests on the tests.

## The report

Say what ran and what came out, with the numbers, what was not checked and why. A weak spot that is still open is reported to
the owner, not written in this public repository.
