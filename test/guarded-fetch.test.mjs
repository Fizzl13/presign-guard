// src/guarded-fetch.js: the fetch for URLs someone else picks (CCIP-Read gateways of an ENS resolver).
import { test } from "node:test";
import assert from "node:assert/strict";
import dns from "node:dns";
import https from "node:https";
import { EventEmitter } from "node:events";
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

test("the lookup refuses a name when any of its addresses points inward", async (t) => {
  let list;
  t.mock.method(dns, "lookup", (_host, _options, cb) => cb(null, list));
  const look = (options) => new Promise((resolve) => guardedLookup("gateway.example", options, (err, ...found) => resolve(err ? err.code : found)));
  list = [{ address: "1.1.1.1", family: 4 }, { address: "127.0.0.1", family: 4 }];
  assert.equal(await look({}), "EBLOCKED");
  assert.equal(await look({ all: true }), "EBLOCKED");
  list = [{ address: "1.1.1.1", family: 4 }];
  assert.deepEqual(await look({}), ["1.1.1.1", 4]);
});

test("guarded fetch: 256 kB at most, 8 seconds of silence at most, a redirect is an answer and is not followed", async (t) => {
  const asked = [];
  let answer;
  t.mock.method(https, "request", (url, options, onResponse) => {
    const req = new EventEmitter();
    asked.push({ url: String(url), options });
    req.write = () => {};
    req.destroy = (err) => { req.gone = true; req.emit("error", err); };
    req.end = () => setImmediate(() => answer(req, onResponse));
    return req;
  });
  const reply = (status, chunks) => (req, onResponse) => {
    const res = Object.assign(new EventEmitter(), { statusCode: status, headers: { location: "http://127.0.0.1/" } });
    onResponse(res);
    for (const c of chunks) if (!req.gone) res.emit("data", c);
    if (!req.gone) res.emit("end");
  };
  const kb = Buffer.alloc(1024, "a");
  answer = reply(200, Array(256).fill(kb));
  assert.equal((await guardedFetch("https://gateway.example/")).text.length, 256 * 1024);
  answer = reply(200, [...Array(256).fill(kb), Buffer.from("b")]);
  await assert.rejects(guardedFetch("https://gateway.example/"), /too large/);
  answer = (req) => req.emit("timeout");
  await assert.rejects(guardedFetch("https://gateway.example/"), /timed out after 8s/);
  answer = reply(302, []);
  assert.equal((await guardedFetch("https://gateway.example/")).status, 302);
  assert.equal(asked.length, 4, "one request each");
  assert.ok(asked.every((a) => a.options.timeout === 8000 && a.options.lookup === guardedLookup), "every connection asks guardedLookup");
});
