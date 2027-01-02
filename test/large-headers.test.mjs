// The server as it really starts: a payment of 30 KB is looked at, not stopped at the door with 431. (A payment with
// post-quantum signatures can be larger than the 16 KB that Node takes for all headers of a request together.)
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { freePort } from "./fixtures/free-port.mjs";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const ask = (port, size) => new Promise((ok, no) => {
  const headers = size ? { "payment-signature": "A".repeat(size) } : {};
  http.get({ host: "127.0.0.1", port, path: "/health", headers }, (res) => { res.resume(); ok(res.statusCode); }).on("error", no);
});

test("server.js takes a payment header of 30 KB, and not one of 40 KB", { timeout: 60_000 }, async () => {
  const port = await freePort();
  const server = spawn(process.execPath, ["server.js"], { cwd: ROOT, stdio: "ignore", env: { PATH: process.env.PATH, HOME: process.env.HOME, PORT: String(port), PAY_TO: "0x2222222222222222222222222222222222222222", X402_NETWORK: "eip155:84532", FACILITATOR_URL: "http://127.0.0.1:9", BACKGROUND_JOBS: "off", PHISHING_LIST: "off", OFAC_SDN: "off", SIMULATION: "off", XRPL_PAY_TO: "off" } });
  try {
    const end = Date.now() + 40_000;
    let up;
    while (!up && Date.now() < end) up = await ask(port).catch(() => new Promise((ok) => setTimeout(ok, 100)));
    assert.equal(up, 200);
    assert.equal(await ask(port, 30_000), 200);
    assert.equal(await ask(port, 40_000), 431);
  } finally {
    server.kill("SIGKILL");
  }
});
