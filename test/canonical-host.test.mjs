import { test } from "node:test";
import assert from "node:assert/strict";
import { canonicalHost } from "../src/canonical-host.js";

// What the middleware does with one request: { next: true } or the redirect it sends.
const run = (host, originalUrl, path = originalUrl.split("?")[0]) => {
  let out = null;
  const res = { redirect: (status, url) => { out = { status, url }; } };
  canonicalHost("https://presign-guard.fizzl.eu")({ headers: { host }, originalUrl, path }, res, () => { out = { next: true }; });
  return out;
};

test("canonical host: the Render address goes to presign-guard.fizzl.eu with 308, the health check and other hosts stay", () => {
  assert.deepEqual(run("presign-guard.onrender.com", "/v1/check"), { status: 308, url: "https://presign-guard.fizzl.eu/v1/check" });
  assert.deepEqual(run("Presign-Guard.onrender.com:443", "/v1/token?chain=base&address=0x83"), { status: 308, url: "https://presign-guard.fizzl.eu/v1/token?chain=base&address=0x83" });
  assert.deepEqual(run("presign-guard.onrender.com", "/health"), { next: true }, "Render's own probe");
  assert.deepEqual(run("presign-guard.fizzl.eu", "/v1/check"), { next: true });
  assert.deepEqual(run("localhost:3000", "/v1/check"), { next: true });
  assert.deepEqual(run("127.0.0.1:4021", "/"), { next: true });
});

// The Railway address (…up.railway.app): sent on by the live copy, answered by a copy under test (BACKGROUND_JOBS=off).
test("canonical host: the Railway address goes to presign-guard.fizzl.eu too, unless redirectRailway is off", () => {
  const runWith = (opts, host, originalUrl) => {
    let out = null;
    const res = { redirect: (status, url) => { out = { status, url }; } };
    canonicalHost("https://presign-guard.fizzl.eu", opts)({ headers: { host }, originalUrl, path: originalUrl.split("?")[0] }, res, () => { out = { next: true }; });
    return out;
  };
  assert.deepEqual(run("presign-guard-production.up.railway.app", "/v1/check"), { status: 308, url: "https://presign-guard.fizzl.eu/v1/check" });
  assert.deepEqual(run("presign-guard-production.up.railway.app", "/health"), { next: true }, "Railway's own probe");
  assert.deepEqual(runWith({ redirectRailway: false }, "presign-guard-production.up.railway.app", "/v1/check"), { next: true }, "a copy under test answers itself");
  assert.deepEqual(runWith({ redirectRailway: false }, "presign-guard.onrender.com", "/v1/check"), { status: 308, url: "https://presign-guard.fizzl.eu/v1/check" }, "the Render address always goes on");
  assert.deepEqual(run("up.railway.app.example.com", "/"), { next: true }, "a look-alike host stays");
});
