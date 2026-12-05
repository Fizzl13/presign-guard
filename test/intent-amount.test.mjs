import { test } from "node:test";
import assert from "node:assert/strict";
import { intentAmounts, toBaseUnits, intentAmountReasons } from "../src/intent-amount.js";

test("intent amounts: next to the token's symbol, or dollars for a USD stablecoin; nothing else", () => {
  assert.deepEqual(intentAmounts("swap 10 USDC for ETH", "USDC"), ["10"]);
  assert.deepEqual(intentAmounts("approve USDC 2.5 for the router", "USDC"), ["2.5"]);
  assert.deepEqual(intentAmounts("buy 1,000.5usdc of stuff", "USDC"), ["1000.5"]);
  assert.deepEqual(intentAmounts("pay $0.01 for a price API", "USDC"), ["0.01"]);
  assert.deepEqual(intentAmounts("pay 3 dollars", "USDT"), ["3"]);
  assert.deepEqual(intentAmounts("pay $5", "WETH"), [], "dollars only count for a USD stablecoin");
  assert.deepEqual(intentAmounts("swap 10 USDCX", "USDC"), [], "another symbol");
  assert.deepEqual(intentAmounts("swap ten USDC", "USDC"), [], "words aren't read");
  assert.deepEqual(intentAmounts("", "USDC"), []);
});

test("base units: decimals applied exactly; bad input is null", () => {
  assert.equal(toBaseUnits("10", 6), 10000000n);
  assert.equal(toBaseUnits("0.01", 6), 10000n);
  assert.equal(toBaseUnits("1.1234567", 6), 1123456n);
  assert.equal(toBaseUnits("1e5", 6), null);
  assert.equal(toBaseUnits("1", 40), null);
});

test("intent amount reasons: over the named amount by more than 5% or unlimited; the largest named amount counts", () => {
  const meta = new Map([["0xt", { symbol: "USDC", decimals: 6 }]]);
  const g = (amount, unlimited = false) => [{ token: "0xt", spender: "0xs", amount, unlimited, mode: "allowance" }];
  assert.equal(intentAmountReasons("swap 10 USDC", g(10_500_001n), meta)[0].code, "INTENT_AMOUNT_EXCEEDED");
  assert.deepEqual(intentAmountReasons("swap 10 USDC", g(10_500_000n), meta), []);
  assert.equal(intentAmountReasons("swap 10 USDC", g(null, true), meta)[0].details.granted, "unlimited");
  assert.deepEqual(intentAmountReasons("swap 10 USDC, then 50 USDC", g(40_000_000n), meta), []);
  // Unknown decimals or symbol: the rule says nothing.
  assert.deepEqual(intentAmountReasons("swap 10 USDC", g(10n ** 27n), new Map([["0xt", { symbol: "USDC", decimals: null }]])), []);
  assert.deepEqual(intentAmountReasons("swap 10 USDC", g(10n ** 27n), new Map()), []);
});
