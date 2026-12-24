// src/payee-name.js: the reads behind an ENS payee name (the verdicts are in presign-guard.test.mjs).
import { test } from "node:test";
import assert from "node:assert/strict";
import { ccipRequest, verifyPayeeName } from "../src/payee-name.js";

const PAY_TO = "0x1111111111111111111111111111111111111111";
const challenge = { accepts: [{ network: "eip155:8453", payTo: PAY_TO }], extensions: { "payee-name": { info: { name: "shop.eth" } } } };
const reader = (over = {}) => ({
  now: async () => 1_796_000_000n, text: async (_name, key) => (key === "org.x402.origins" ? "https://shop.example" : null), addr: async () => PAY_TO,
  registryOwner: async () => null, wrapperData: async () => null, secondLevel: async () => ({ expiry: 1_900_000_000n, grace: 0n }), extendedResolver: async () => true, ...over,
});
const turn = () => new Promise((r) => setImmediate(r));

test("a name that isn't read within 12 seconds is inconclusive, however many gateways it names", async (t) => {
  const started = t.mock.method(globalThis, "setTimeout"), stopped = t.mock.method(globalThis, "clearTimeout");
  assert.equal((await verifyPayeeName(challenge, "https://shop.example/buy", reader()))[0].reason, "payee-bound");
  assert.deepEqual([started.mock.callCount(), stopped.mock.calls.map((c) => c.arguments[0])], [1, [started.mock.calls[0].result]], "a name that is read leaves no timer");
  t.mock.restoreAll();
  t.mock.timers.enable({ apis: ["setTimeout"] });
  // Every gateway takes 8 seconds and then fails; the resolver names four of them.
  const asked = [];
  const gateways = ccipRequest((url) => { asked.push(url); return new Promise((_, reject) => setTimeout(() => reject(new Error("timed out after 8s")), 8000)); });
  const slow = () => gateways({ data: "0x00", sender: PAY_TO, urls: [1, 2, 3, 4].map((n) => `https://g${n}.example/{data}`) });
  let answer;
  verifyPayeeName(challenge, "https://shop.example/buy", reader({ text: slow })).then((v) => { answer = v; }, (err) => { answer = err; });
  for (let s = 0; s < 12; s++) { await turn(); assert.equal(answer, undefined, `after ${s} seconds`); t.mock.timers.tick(1000); }
  await turn();
  assert.deepEqual([answer[0].verdict, answer[0].reason, answer[0].detail.got], ["inconclusive", "resolution-failed", "no answer within 12 seconds"]);
  assert.equal(new Set(asked).size, 2);
});
