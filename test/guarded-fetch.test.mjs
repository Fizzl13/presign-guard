// src/guarded-fetch.js: the fetch for URLs someone else picks (CCIP-Read gateways of an ENS resolver).
import { test } from "node:test";
import assert from "node:assert/strict";
import { guardedFetch, guardedLookup, isPrivateIp } from "../src/guarded-fetch.js";

test("guarded fetch: https only, never a private, loopback or link-local address", async () => {
  await assert.rejects(guardedFetch("http://example.com/x"), /only https/);
  for (const u of ["https://127.0.0.1/x", "https://localhost/x", "https://[::1]/x", "https://169.254.169.254/latest", "https://10.0.0.8/x", "https://metadata.internal/x"]) {
    await assert.rejects(guardedFetch(u), /local or internal/, u);
  }
  for (const ip of ["127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "::1", "fd00::1", "fe80::1", "::ffff:127.0.0.1", "::ffff:7f00:1"]) assert.equal(isPrivateIp(ip), true, ip);
  for (const ip of ["8.8.8.8", "1.1.1.1", "2606:4700::1111"]) assert.equal(isPrivateIp(ip), false, ip);
  const err = await new Promise((resolve) => guardedLookup("localhost", {}, (e) => resolve(e)));
  assert.equal(err.code, "EBLOCKED", "a name that resolves inward is refused at connect time");
});
