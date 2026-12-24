// src/guarded-fetch.js: the fetch for URLs someone else picks (CCIP-Read gateways of an ENS resolver).
import { test } from "node:test";
import assert from "node:assert/strict";
import dns from "node:dns";
import net from "node:net";
import http from "node:http";
import https from "node:https";
import { EventEmitter } from "node:events";
import { guardedFetch, guardedLookup, isPrivateIp } from "../src/guarded-fetch.js";

test("guarded fetch: https only, never a private, loopback or link-local address", async () => {
  await assert.rejects(guardedFetch("http://example.com/x"), /only https/);
  for (const u of ["https://127.0.0.1/x", "https://localhost/x", "https://[::1]/x", "https://169.254.169.254/latest", "https://10.0.0.8/x", "https://metadata.internal/x"]) {
    await assert.rejects(guardedFetch(u), /local or internal/, u);
  }
  for (const ip of ["127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "::1", "fd00::1", "fe80::1", "::ffff:127.0.0.1", "::ffff:7f00:1", "0:0:0:0:0:ffff:7f00:1", "::127.0.0.1", "::ffff:0:127.0.0.1", "64:ff9b::7f00:1", "64:ff9b:1::1", "100::1", "2001::1", "2001:20::1", "2001:db8::1", "2002:7f00:1::1", "3fff::1", "5f00::1", "fec0::1", "fe80::1%eth0", "ff02::1", "192.88.99.1", "not an address"]) assert.equal(isPrivateIp(ip), true, ip);
  for (const ip of ["8.8.8.8", "1.1.1.1", "2606:4700::1111", "2a00:1450:4001::1", "2001:4860:4860::8888", "::ffff:8.8.8.8"]) assert.equal(isPrivateIp(ip), false, ip);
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

test("guarded fetch: 256 kB at most, 8 seconds in all, a redirect is an answer and is not followed", async (t) => {
  const asked = [];
  let answer;
  t.mock.method(https, "request", (url, options, onResponse) => {
    const req = new EventEmitter();
    asked.push({ url: String(url), options });
    req.write = () => {};
    const close = () => setImmediate(() => req.emit("close"));
    req.destroy = (err) => { req.gone = true; req.emit("error", err); close(); };
    req.end = () => setImmediate(() => answer(req, (res) => { res.on("end", close); onResponse(res); }));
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
  for (let i = 0; i < 2; i++) await new Promise((r) => setImmediate(r)); // those two are closed before the clock is ours
  // A byte now and then keeps no connection open.
  t.mock.timers.enable({ apis: ["setTimeout"] });
  let res, over = false;
  answer = (req, onResponse) => onResponse(res = new EventEmitter());
  const slow = assert.rejects(guardedFetch("https://gateway.example/"), /timed out after 8s/).then(() => { over = true; });
  while (!res) await new Promise((r) => setImmediate(r));
  for (let s = 1; s <= 8; s++) {
    assert.equal(over, false, `after ${s - 1} seconds`);
    res.emit("data", Buffer.from("a"));
    t.mock.timers.tick(1000);
    await new Promise((r) => setImmediate(r));
  }
  assert.equal(over, true);
  await slow;
  t.mock.timers.reset();
  answer = reply(302, []);
  assert.equal((await guardedFetch("https://gateway.example/")).status, 302);
  assert.equal(asked.length, 4, "one request each");
  assert.ok(asked.every((a) => a.options.lookup === guardedLookup), "every connection asks guardedLookup");
});

// Node's own HTTP client against a server here (the address check is in the tests above).
test("guarded fetch: every way a server ends it is an answer or an error, and leaves no timer behind", { timeout: 10_000 }, async (t) => {
  const says = {
    "/ok": (sock) => sock.end("HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nhi"),
    "/other-protocol": (sock) => sock.write("HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: other\r\n\r\n"),
    "/cut": (sock) => sock.write("HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\nhi", () => sock.destroy()),
    "/nothing": (sock) => sock.end(),
  };
  const server = net.createServer((sock) => sock.on("error", () => {}).once("data", (d) => says[String(d).split(" ")[1]](sock)));
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  t.after(() => server.close());
  t.mock.method(https, "request", (url, { method, headers }, onResponse) => http.request(`http://127.0.0.1:${server.address().port}${url.pathname}`, { method, headers, agent: false }, onResponse));
  const open = new Set(), set = globalThis.setTimeout, clear = globalThis.clearTimeout;
  t.mock.method(globalThis, "setTimeout", (f, ms, ...rest) => { const timer = set(f, ms, ...rest); if (ms === 8000) open.add(timer); return timer; });
  t.mock.method(globalThis, "clearTimeout", (timer) => { open.delete(timer); return clear(timer); });
  const start = Date.now();
  const ask = (path) => guardedFetch(`https://gateway.example${path}`).then((r) => r.text, (err) => err);
  assert.equal(await ask("/ok"), "hi");
  for (const path of ["/other-protocol", "/cut", "/nothing"]) assert.ok(await ask(path) instanceof Error, path);
  for (let i = 0; open.size && i < 100; i++) await new Promise((r) => set(r, 10)); // the connection closes a moment after its answer
  assert.equal(open.size, 0, "no timer left");
  assert.ok(Date.now() - start < 5000, "none of them waited for the time limit");
});
