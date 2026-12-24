// The real server.js, without Redis or network: the discovery list is the same, and free, under both names.
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { freePort } from "./fixtures/free-port.mjs";

const ROOT = fileURLToPath(new URL("..", import.meta.url));

test("/.well-known/x402.json gives the same list as /.well-known/x402, free", { timeout: 60_000 }, async () => {
  const network = "eip155:84532";
  const mock = http.createServer((_req, res) => res.setHeader("content-type", "application/json").end(JSON.stringify({ kinds: [{ x402Version: 2, scheme: "exact", network }], extensions: [], signers: {} })));
  await new Promise((ok) => mock.listen(0, "127.0.0.1", ok));
  const port = await freePort();
  const server = spawn(process.execPath, ["server.js"], { cwd: ROOT, stdio: "ignore", env: { PATH: process.env.PATH, HOME: process.env.HOME, PORT: String(port), PAY_TO: "0x2222222222222222222222222222222222222222", X402_NETWORK: network, FACILITATOR_URL: `http://127.0.0.1:${mock.address().port}`, BACKGROUND_JOBS: "off", PHISHING_LIST: "off", OFAC_SDN: "off", SIMULATION: "off", XRPL_PAY_TO: "off", PUBLIC_URL: `http://127.0.0.1:${port}` } });
  try {
    const base = `http://127.0.0.1:${port}`;
    const end = Date.now() + 40_000;
    let res;
    while (!res && Date.now() < end) res = await fetch(`${base}/.well-known/x402`).catch(() => new Promise((ok) => setTimeout(ok, 100)));
    assert.equal(res && res.status, 200);
    const list = await res.json();
    assert.ok(list.resources.length > 0);
    assert.equal(list.x402Version, 2);
    const asJson = await fetch(`${base}/.well-known/x402.json`);
    assert.equal(asJson.status, 200);
    assert.deepEqual(await asJson.json(), list);
  } finally {
    server.kill();
    mock.close();
  }
});
