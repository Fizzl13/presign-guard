// What to change to get green: a `fix` on each orange or red reason, so a red verdict gives the agent a direction and
// not only a stop ("red is not feedback, it is a verdict"). Each fix says what a safe version looks like (`expected`),
// what this request does instead (`saw`), what to change (`change`), and `retry`:
// - "change": build the request again with the change and check it again; it can come back green;
// - "elsewhere": nothing in this request fixes it (the contract, the pool, the site is the problem): use another
//   one, or ask the user;
// - "ask": only the user can decide (a smart account they chose, a token's own tax);
// - "never": don't sign; no version of this is safe.
// Where a field can be set directly, `set` names it. A fix never changes the verdict: the verdict is the check's,
// the fix is advice for the next attempt, which is checked again in full.

const PERMIT2 = "0x000000000022d473030f116ddee9f6b43ac78ba3";
const NEVER = (saw) => ({ expected: "a counterparty with no record of theft, phishing or sanctions", saw, change: "Don't sign. No version of this request is safe; tell the user what was found.", retry: "never" });

function grantOf(req, spender) {
  return (req?.grants || []).find((g) => g.spender === spender) || req?.grants?.[0] || null;
}

const FIXES = {
  // Allowances and signatures
  UNLIMITED_APPROVAL: (r) => ({ expected: "an allowance for the amount this action needs", saw: "an unlimited allowance", change: `Approve ${r.subject} for exactly the amount this action spends, not the maximum; approve again next time.`, retry: "change", set: { amount: "the exact amount needed" } }),
  UNLIMITED_TRANSFER: (r) => ({ expected: "a transfer of a fixed amount", saw: "an unlimited amount", change: `Sign for exactly the amount ${r.subject} should receive.`, retry: "change", set: { amount: "the exact amount needed" } }),
  INTENT_AMOUNT_EXCEEDED: (r) => ({ expected: `at most the ${r.details?.intent_amount ?? "amount"} ${r.details?.symbol ?? ""} the intent names`.replace(/\s+/g, " "), saw: `${r.details?.granted === "unlimited" ? "an unlimited amount" : "more"} of ${r.details?.symbol ?? "the token"} granted to ${r.subject}`, change: "Grant only the amount the intent names, or ask the user before granting more.", retry: "change", set: { amount: "the amount the intent names" } }),
  UNLIMITED_APPROVAL_TO_EOA: (r) => ({ expected: "allowances only for contracts (a router, a marketplace)", saw: `an unlimited allowance for a plain wallet (${r.subject})`, change: "Don't approve a plain wallet. If the user means to pay this address, send a transfer of the exact amount instead, after the user confirms the full address.", retry: "ask" }),
  APPROVAL_TO_EOA: (r) => ({ expected: "allowances only for contracts (a router, a marketplace)", saw: `an allowance for a plain wallet (${r.subject})`, change: "If the user means to pay this address, send a transfer of the exact amount instead, after the user confirms the full address.", retry: "ask" }),
  SIGNATURE_GRANT_TO_EOA: (r) => NEVER(`an off-chain signature that lets a plain wallet (${r.subject}) take tokens: the common drainer pattern`),
  APPROVAL_FOR_ALL: (r) => ({ expected: "access to one NFT", saw: `${r.subject} gets every NFT of the collection`, change: "Approve only the NFT this action needs (approve(to, tokenId)), or use the marketplace's own listing flow; revoke afterwards.", retry: "change" }),
  SIGNATURE_TRANSFER: (r) => ({ expected: "a payment you send yourself, for a known amount", saw: `a signature that lets ${r.subject} move the tokens`, change: "Sign only if this is the payment the user asked for, to this exact recipient and amount; otherwise send a normal transfer.", retry: "ask" }),
  LONG_LIVED_PERMISSION: (r) => ({ expected: "a permission that ends within the hour", saw: `valid until ${r.details?.expiresAt > 0 && r.details.expiresAt < 253402300800 ? new Date(r.details.expiresAt * 1000).toISOString() : "far in the future"}`, change: "Set the expiry (deadline, expiration or validBefore) to at most one hour from now.", retry: "change", set: { expiresAt: "now + 3600 seconds or less" } }),
  NONCANONICAL_PERMIT2: (r) => ({ expected: `the Permit2 contract ${PERMIT2}`, saw: `a Permit2-style signature for ${r.subject}`, change: `Sign Permit2 messages only with verifyingContract ${PERMIT2}.`, retry: "change", set: { verifyingContract: PERMIT2 } }),
  NEW_WALLET_SPENDER: (r) => ({ expected: "a spender with history", saw: `a wallet with ${r.details?.ageDays == null ? (r.details?.history === "coins only" ? "coins but no visible history" : "no history") : `${r.details.ageDays} days of history`}`, change: "Confirm the full address with the user before granting it anything; a fresh wallet is how drainers start.", retry: "ask" }),
  // Tokens
  TOKEN_IMPERSONATION: (r) => (r.details?.realToken
    ? { expected: `the real token ${r.details.realToken}`, saw: `a copy at ${r.subject}`, change: `Use the real token contract ${r.details.realToken} instead.`, retry: "change", set: { token: r.details.realToken } }
    : { expected: "the real token", saw: `a copy at ${r.subject}`, change: "Find the official contract on the issuer's own site and use that one.", retry: "change" }),
  TOKEN_HONEYPOT: (r) => NEVER(`a token you can buy but not sell (${r.subject})`),
  TOKEN_AIRDROP_SCAM: (r) => NEVER(`a scam airdrop token (${r.subject})`),
  TOKEN_HIGH_TAX: (r) => ({ expected: "a token without a large transfer tax", saw: "a high buy or sell tax", change: "Tell the user how much the tax takes before going on; or pick another token.", retry: "ask" }),
  TOKEN_PAUSED: (r) => ({ expected: "a token that moves", saw: "transfers are paused", change: "Wait until the issuer resumes transfers; the transaction would fail or get stuck now.", retry: "elsewhere" }),
  // Recipients and sites
  ADDRESS_POISONING: (r) => ({ expected: r.details?.lookalikeOf ? `the address ${r.details.lookalikeOf}${r.details.name ? ` (${r.details.name})` : ""}` : "the address the user means", saw: `a look-alike: ${r.subject}`, change: r.details?.lookalikeOf ? `If the user meant ${r.details.lookalikeOf}, use that full address; never copy an address from transaction history.` : "Confirm the full address with the user.", retry: "change", ...(r.details?.lookalikeOf && { set: { to: r.details.lookalikeOf } }) }),
  SANCTIONED_ADDRESS: (r) => NEVER(`an address on the OFAC SDN list (${r.subject})`),
  PHISHING_SITE: (r) => NEVER(`a request from a known phishing site (${r.subject})`),
  LOOKALIKE_SITE: (r) => ({ expected: r.details?.lookalikeOf ? `the real site ${r.details.lookalikeOf}` : "the real site", saw: `a look-alike site (${r.subject})`, change: "Go to the real site yourself and do it there; don't sign for this one.", retry: "elsewhere" }),
  NEW_DOMAIN: (r) => ({ expected: "a site with a history", saw: `a domain registered days ago (${r.subject})`, change: "Ask the user whether they know this site; phishing sites are usually days old.", retry: "ask" }),
  WALLET_BLOCKS_SITE: (r) => ({ expected: "a site no wallet blocks", saw: `a wallet's blocklist names this site (${r.subject})`, change: "Don't sign for this site; do it on the protocol's real site instead.", retry: "elsewhere" }),
  // Contracts
  UNVERIFIED_CONTRACT: (r) => ({ expected: "a contract with published source", saw: `no verified source for ${r.subject}`, change: "Nothing in this request fixes that: use the verified contract for the same action (the protocol's official address), or ask the user.", retry: "elsewhere" }),
  RECENTLY_DEPLOYED: (r) => ({ expected: "a contract with a track record", saw: `${r.subject} was deployed very recently`, change: "Ask the user whether they expect a new contract here; drainers deploy fresh ones.", retry: "ask" }),
  MALICIOUS_CONTRACT_BEHAVIOR: (r) => NEVER(`a contract flagged for malicious behaviour (${r.subject})`),
  ON_DOUBT_LIST: (r) => NEVER(`a contract on GoPlus's doubt list (${r.subject})`),
  PHISHING_ACTIVITIES: (r) => NEVER(`an address reported for phishing (${r.subject})`),
  STEALING_ATTACK: (r) => NEVER(`an address reported for theft (${r.subject})`),
  CREATOR_OF_MALICIOUS_CONTRACTS: (r) => NEVER(`an address that created malicious contracts (${r.subject})`),
  MALICIOUS_DELEGATE: (r) => NEVER(`a wallet that delegates to a flagged contract (${r.subject})`),
  // Messages and EIP-7702
  ETH_SIGN: () => ({ expected: "personal_sign or eth_signTypedData_v4", saw: "eth_sign, which signs a raw hash that can be a transaction", change: "Ask for the same content as personal_sign or typed data; never use eth_sign.", retry: "change" }),
  MESSAGE_IS_TRANSACTION: () => NEVER("a 'message' that is really a transaction"),
  EIP7702_AUTHORIZATION: (r) => ({ expected: "a smart account the user chose by name", saw: `the whole wallet delegated to ${r.subject}`, change: "Sign only if the user asked for this smart account by name and address.", retry: "ask" }),
  EIP7702_CALL_WITH_DELEGATION: () => ({ expected: "the delegation and the call in separate transactions", saw: "one transaction that delegates the wallet and calls a contract", change: "Send the delegation first, if the user asked for it; check the call again once it has landed.", retry: "ask" }),
  MALFORMED_APPROVAL: (r) => ({ expected: `a complete ${r.details?.function ?? "approve"} call`, saw: "an approval whose arguments don't decode", change: "Build the calldata again with the contract's ABI (4-byte selector plus 32 bytes per argument).", retry: "change" }),
  OTHER_ACCOUNT_AT_RISK: (r) => ({ expected: "a check for the account you sign with", saw: `a dangerous instruction for ${r.subject}, while ${r.details?.checked ?? "another account"} was checked`, change: "Send from: the account you sign for, and check again.", retry: "change", set: { from: "the account you sign for" } }),
  // Solana
  SOLANA_STAKE_AUTHORITY: (r) => (r.severity === "red" ? NEVER(`a stake account handed to ${r.subject}`) : { expected: "stake you delegate yourself", saw: `${r.subject} becomes the staker`, change: "Sign only if the user asked to let this address manage the delegation.", retry: "ask" }),
  SOLANA_STAKE_POOL_DEPOSIT: (r) => ({ expected: "stake that stays in your own account", saw: `it goes into stake pool ${r.subject}`, change: "Sign only if the user asked to deposit this stake in this pool, and its pool tokens go to the user's own wallet.", retry: "ask" }),
  SOLANA_STAKE_WITHDRAW_TO_OTHER: (r) => ({ expected: "stake withdrawn to your own wallet", saw: `it goes to ${r.subject}`, change: "Set your own wallet as the recipient, unless the user asked to pay this address.", retry: "ask" }),
  SOLANA_SIMULATION_PARTIAL: () => ({ expected: "a transaction whose writable accounts can all be read", saw: "more writable accounts than the node reads", change: "Split it into smaller transactions, or ask the user.", retry: "ask" }),
  SOLANA_LOOKUP_TABLES: () => ({ expected: "accounts that can be read", saw: "address lookup tables that couldn't be read", change: "Check again in a moment, or build the transaction without lookup tables.", retry: "change" }),
  AUTHORIZATION_ALL_CHAINS: () => ({ expected: "a delegation for one chain", saw: "authorizationChainId 0: valid on every chain", change: "Set the authorization's chainId to the one chain it is for.", retry: "change", set: { authorizationChainId: "this chain's id" } }),
  AUTHORIZATION_TO_NO_CONTRACT: (r) => NEVER(`a delegation to an address with no code (${r.subject}): whoever deploys there later controls the wallet`),
  AUTHORIZATION_TO_FLAGGED_CONTRACT: (r) => NEVER(`a delegation to a flagged contract (${r.subject})`),
  AUTHORIZATION_TO_UNVERIFIED_CONTRACT: (r) => ({ expected: "a delegate with published source", saw: `no verified source for ${r.subject}`, change: "Delegate only to a verified smart-account implementation the user chose.", retry: "elsewhere" }),
  AUTHORIZATION_TO_DELEGATED_WALLET: (r) => NEVER(`a delegation to another wallet (${r.subject}), not a contract`),
  // x402 payments against the seller's 402
  // ERC-4337 user operations and signed transactions (src/userop.js; Incentiv's x402 schemes)
  USEROP_HASH_MISMATCH: () => NEVER("a userOpHash that isn't the hash of the operation shown: signing it authorizes something else"),
  USEROP_UNREADABLE: () => ({ expected: "a v0.7 user operation whose hash can be computed", saw: "fields that don't form one", change: "Send the unpacked v0.7 user operation exactly as it would be submitted, then check again.", retry: "change" }),
  USEROP_ENTRYPOINT_UNKNOWN: (r) => ({ expected: `the chain's EntryPoint${r.details?.expected ? ` ${r.details.expected}` : ""}`, saw: `EntryPoint ${r.subject}`, change: "Build the operation for the chain's own EntryPoint; don't sign one for an unknown contract.", retry: "change", ...(r.details?.expected && { set: { entryPoint: r.details.expected } }) }),
  USEROP_FACTORY_UNKNOWN: (r) => ({ expected: `the chain's account factory${r.details?.expected ? ` ${r.details.expected}` : ""}`, saw: `factory ${r.subject}`, change: "Deploy the account only through the chain's own factory.", retry: "change" }),
  USEROP_CALLS_UNREADABLE: () => ({ expected: "execute or executeBatch with readable calls", saw: "an account call that can't be decoded", change: "Don't sign what can't be read; build the payment as executeBatch of token transfers.", retry: "change" }),
  USEROP_NONCE_LANE_MISMATCH: () => ({ expected: "the nonce lane of keccak256(paymentId, validUntil)", saw: "another nonce key", change: "Build the nonce from this payment's paymentId and validUntil, so the signature binds the deadline.", retry: "change" }),
  USEROP_PAYMASTER_UNKNOWN: (r) => ({ expected: `the chain's paymaster${r.details?.expected ? ` ${r.details.expected}` : ""}`, saw: `paymaster ${r.subject}`, change: "Pay gas through the chain's own paymaster, or from the account.", retry: "change" }),
  PAYMASTER_FEE_HIGH: (r) => ({ expected: `a paymaster fee of at most ${r.details?.cap ?? "the cap"} base units`, saw: `${r.details?.fee ?? "a higher"} base units`, change: "Ask the paymaster again later or pay gas from the account; don't pay a fee above the cap.", retry: "change" }),
  X402_EXTRA_CALLS: () => ({ expected: "only the payment to the seller (and the paymaster's fee)", saw: "other calls in the same operation", change: "Sign an operation that only pays the seller what the 402 asks.", retry: "change" }),
  X402_PAYS_TWICE: () => ({ expected: "one transfer to the seller", saw: "several", change: "Pay the seller once, the quoted amount.", retry: "change" }),
  X402_ENTRYPOINT_MISMATCH: () => ({ expected: "the EntryPoint the seller's 402 names (extra.entryPoint)", saw: "another EntryPoint", change: "Build the operation for the EntryPoint in the 402.", retry: "change" }),
  TX_GAS_ABOVE_LIMIT: (r) => ({ expected: `gas of at most ${r.details?.limit ?? "the facilitator's limit"}`, saw: `gas ${r.details?.gas ?? "above it"}`, change: "Sign the transfer with a gas limit within the facilitator's limit.", retry: "change" }),
  TX_DEADLINE_MISSING: () => ({ expected: "the x402 deadline marker in the access list", saw: "none", change: "Add the deadline marker (\"x402\" + validUntil + 8 zero bytes) to the access list, so the signed transfer expires.", retry: "change" }),
  TX_NOT_EIP1559: () => ({ expected: "a type-2 (EIP-1559) transaction", saw: "another transaction type", change: "Sign a type-2 transaction.", retry: "change" }),
  TX_DEPLOYS_CONTRACT: () => NEVER("a payment that deploys a contract"),
  CALL_SENDS_NATIVE: (r) => ({ expected: "token payments with value 0", saw: `${r.details?.value ?? "some"} wei sent along to ${r.subject}`, change: "Send no native value with a token payment unless the user asked for it.", retry: "change" }),
  UNKNOWN_CALL: (r) => ({ expected: "calls whose effect can be read", saw: `a call to ${r.subject} (${r.details?.selector ?? "unknown function"})`, change: "Ask the user before signing a call nobody can read.", retry: "ask" }),
  DELEGATECALL: () => NEVER("a delegatecall: the account runs another contract's code as itself"),
  TRANSFER_FROM: (r) => ({ expected: "the account paying from its own balance", saw: `a transferFrom moving another wallet's tokens to ${r.subject}`, change: "Ask the user before moving tokens from another wallet.", retry: "ask" }),
  PERMIT: (r) => ({ expected: "a payment, not a permit", saw: `a permit for ${r.subject}`, change: "Sign a permit only for the exact amount the user agreed to.", retry: "ask" }),
  X402_RECIPIENT_MISMATCH: (r, req) => ({ expected: `payment to the seller's payTo${req?.x402?.payTo ? ` ${req.x402.payTo}` : ""}`, saw: `payment to ${r.subject}`, change: "Sign the payment to the payTo in the seller's 402, nothing else.", retry: "change", ...(req?.x402?.payTo && { set: { to: req.x402.payTo } }) }),
  X402_AMOUNT_ABOVE_REQUIRED: (r) => ({ expected: `${r.details?.required ?? "the amount asked"} (base units)`, saw: `${r.details?.signing ?? "more"} (base units)`, change: "Sign for exactly the amount in the seller's 402.", retry: "change", ...(r.details?.required && { set: { value: r.details.required } }) }),
  X402_ASSET_MISMATCH: (r, req) => ({ expected: `the token the seller asked for${req?.x402?.asset ? ` (${req.x402.asset})` : ""}`, saw: "another token", change: "Pay with the asset in the seller's 402.", retry: "change", ...(req?.x402?.asset && { set: { token: req.x402.asset } }) }),
  X402_NETWORK_MISMATCH: () => ({ expected: "the network the seller asked for", saw: "another network", change: "Sign on the network in the seller's 402 (its chainId).", retry: "change" }),
  X402_DOMAIN_MISMATCH: () => ({ expected: "the token's EIP-712 domain from the 402 (extra.name, extra.version)", saw: "another domain", change: "Use the name and version in the 402's extra; a signature with another domain is refused or signs for another contract.", retry: "change" }),
  X402_VALIDITY_TOO_LONG: (r, req) => ({ expected: `valid for at most the seller's timeout${req?.x402?.maxTimeoutSeconds ? ` (${req.x402.maxTimeoutSeconds} s)` : ""}`, saw: "a longer validity", change: "Set validBefore to now + maxTimeoutSeconds from the 402.", retry: "change", set: { validBefore: "now + maxTimeoutSeconds" } }),
  X402_SCHEME_UNEXPECTED: () => ({ expected: "the scheme the seller offered", saw: "another scheme", change: "Pay with the scheme in the seller's 402 (usually exact).", retry: "change" }),
  // Uniswap v4
  V4_SWAP_NO_LIMIT: (r) => swapLimit(r),
  V4_HOOK_CAN_TAKE_SWAP: (r) => (r.severity === "red" ? swapLimit(r) : null),
  V4_HOOK_SETS_FEE: (r) => (r.severity === "red" ? swapLimit(r) : null),
  V4_HOOK_CAN_TAKE_WITHDRAWAL: (r) => (r.details?.minima
    ? { expected: "minimum amounts back when taking liquidity out", saw: "amount0Min and amount1Min are 0", change: "Set amount0Min and amount1Min to what you expect back minus your slippage, so the hook can't keep more.", retry: "change", set: { amount0Min: "expected − slippage", amount1Min: "expected − slippage" } }
    : hookElsewhere(r, "a hook that can keep part of what you take out")),
  V4_HOOK_CAN_BLOCK_WITHDRAWAL: (r) => hookElsewhere(r, "a hook that can refuse your withdrawal (beforeRemoveLiquidity)"),
  V4_HOOK_UPGRADEABLE: (r) => hookElsewhere(r, "a hook its owner can change after you sign"),
  // TapeRelay keys (taperelay.js)
  TAPERELAY_DEVELOPER_KEY: (r) => ({ expected: "a session key for one day, or a developer key the user creates themselves", saw: `a developer key for ${r.details?.account || "a TapeOut container"}${r.details?.days ? `, valid ${r.details.days} days` : ""}, with: ${(r.details?.can || []).join(", ") || "no scopes"}`, change: "Ask the user before signing: a developer key acts for the container from any machine that holds it, until it expires or is revoked. For work in this session, sign a ScopedDelegation (at most one day) instead.", retry: "ask" }),
  TAPERELAY_DELETE_SCOPE: (r) => ({ expected: "keys without the release scope, unless the user asked to delete files", saw: `a key that may delete the files of ${r.details?.account || "the container"}`, change: "Leave \"release\" out of scopes; add it only when the user asked for files to be deleted.", retry: "change", set: { scopes: "without release" } }),
  TAPERELAY_UNKNOWN_SCOPE: (r) => ({ expected: "scopes from objects, send, inbox, pointers, admit (and release on a developer key)", saw: r.details?.scopes?.length ? `scopes the official client doesn't use: ${r.details.scopes.join(", ")}` : "no scopes", change: "Sign only the scopes the task needs, as the official client names them.", retry: "change" }),
  TAPERELAY_LIFETIME: (r) => ({ expected: `a key that lasts at most ${r.details?.maxSeconds === 86400 ? "one day" : "366 days"}`, saw: r.details?.seconds > 0 ? `${Math.round(r.details.seconds / 86400)} days` : "no valid validity window", change: "Set notBefore to now and expires within the limit; relay servers refuse longer keys.", retry: "change" }),
  TAPERELAY_ACCOUNT_MISMATCH: (r) => ({ expected: "the circuit the user means, on this chain", saw: r.details?.reason ? `${r.details.account}: ${r.details.reason}` : `${r.details?.account}, a circuit on chain ${r.details?.accountChainId}, signed for chain ${r.details?.chainId}`, change: "Check the circuit name (<id>.<area>.<processor>.tape) and sign on its own chain.", retry: "change" }),
  TAPERELAY_MALFORMED: () => ({ expected: "a complete TapeRelay delegation", saw: "a delegation without a valid session key address", change: "Don't sign; build the delegation again with the official client.", retry: "change" }),
};

function swapLimit(r) {
  const exactIn = r.details?.exactIn !== false;
  const field = exactIn ? "amountOutMinimum" : "amountInMaximum";
  return {
    expected: exactIn ? "a minimum you receive" : "a maximum you pay",
    saw: exactIn ? "amountOutMinimum 0 and no other check on what arrives" : "no maximum on what you pay",
    change: exactIn ? "Set amountOutMinimum to your quote minus your slippage (for example 0.5%); a TAKE_ALL minAmount or the router's SWEEP amountMin works too." : "Set amountInMaximum to your quote plus your slippage (or cap SETTLE_ALL's maxAmount).",
    retry: "change",
    set: { [field]: exactIn ? "quote × (1 − slippage)" : "quote × (1 + slippage)" },
  };
}
function hookElsewhere(r, what) {
  return { expected: "a pool whose hook can't do this", saw: what, change: "Nothing in this transaction changes the pool's hook: use a pool for the same tokens without this hook (or with no hook), or ask the user.", retry: "elsewhere" };
}

// The fix for one reason, or null when there is none to give (info reasons, or codes without a safe recipe).
export function fixFor(reason, req) {
  if (!reason || reason.severity === "info") return null;
  const f = FIXES[reason.code];
  return f ? f(reason, req) || null : null;
}

// Adds `fix` to every orange or red reason that has one, and `fixable` to the result: true when every orange and red
// reason can be fixed by changing the request (retry "change"), so building it again can come back green.
export function withFixes(result, req) {
  if (!result || !Array.isArray(result.reasons)) return result;
  let blocking = 0, changeable = 0;
  for (const r of result.reasons) {
    if (r.severity === "info") continue;
    blocking++;
    const fix = fixFor(r, req);
    if (fix) { r.fix = fix; if (fix.retry === "change") changeable++; }
  }
  if (blocking) result.fixable = changeable === blocking;
  return result;
}

export const FIX_CODES = Object.keys(FIXES);
