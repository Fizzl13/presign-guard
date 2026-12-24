// A small outbound fetch for URLs that someone else chooses (an ENS resolver's CCIP-Read gateways, src/payee-name.js):
// https only, every address the host resolves to is checked at connect time (no private, loopback, link-local or
// reserved range, so DNS rebinding can't slip past), no redirects, a time limit for the whole answer and a capped body.
// Returns { status, text } like x402 Doctor's safeFetch.
import https from "node:https";
import dns from "node:dns";
import net from "node:net";

const TIMEOUT_MS = 8000;
const MAX_BODY_BYTES = 256 * 1024;

// Not the public internet: private, loopback, link-local, multicast, documentation, benchmarks and what is reserved (IANA's
// special-purpose registries). In IPv6 only 2000::/3 is given out; tunnels inside it (Teredo, 6to4) carry any IPv4 address.
const RESERVED = new net.BlockList(), PUBLIC_V6 = new net.BlockList();
for (const [base, bits] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12],
  ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24],
  ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4],
]) RESERVED.addSubnet(base, bits, "ipv4");
for (const [base, bits] of [["2001::", 23], ["2001:db8::", 32], ["2002::", 16], ["3fff::", 20]]) RESERVED.addSubnet(base, bits, "ipv6");
PUBLIC_V6.addSubnet("2000::", 3, "ipv6");
const V4_IN_V6 = /^::ffff:(?:(\d+\.\d+\.\d+\.\d+)|([0-9a-f]{1,4}):([0-9a-f]{1,4}))$/i; // as Node writes such an address

export function isPrivateIp(ip) {
  if (net.isIPv4(ip)) return RESERVED.check(ip, "ipv4");
  if (!net.isIPv6(ip)) return true;
  const inside = V4_IN_V6.exec(ip);
  if (inside) return isPrivateIp(inside[1] ?? [inside[2], inside[3]].flatMap((h) => [parseInt(h, 16) >> 8, parseInt(h, 16) & 255]).join("."));
  return !PUBLIC_V6.check(ip, "ipv6") || RESERVED.check(ip, "ipv6");
}

function blocked(message) { return Object.assign(new Error(message), { code: "EBLOCKED" }); }

export function guardedLookup(hostname, options, callback) {
  dns.lookup(hostname, { ...options, all: true }, (err, addresses) => {
    if (err) return callback(err);
    const bad = addresses.find((a) => isPrivateIp(a.address));
    if (bad) return callback(blocked(`${hostname} resolves to a private or internal address`));
    if (options?.all) return callback(null, addresses);
    return callback(null, addresses[0].address, addresses[0].family);
  });
}

export function guardedFetch(rawUrl, { method = "GET", headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    let url;
    try { url = new URL(rawUrl); } catch { return reject(new Error("not a URL")); }
    if (url.protocol !== "https:") return reject(blocked("only https URLs are fetched"));
    const host = url.hostname.replace(/^\[|\]$/g, "");
    if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".internal") || (net.isIP(host) && isPrivateIp(host))) return reject(blocked("a local or internal address"));
    const req = https.request(url, { method, headers, lookup: guardedLookup }, (res) => {
      const chunks = [];
      let size = 0;
      res.on("data", (c) => {
        size += c.length;
        if (size > MAX_BODY_BYTES) { req.destroy(new Error("answer too large")); return; }
        chunks.push(c);
      });
      res.on("end", () => resolve({ status: res.statusCode, text: Buffer.concat(chunks).toString("utf8") }));
      res.on("error", reject);
      res.on("aborted", () => reject(new Error("connection closed")));
    });
    // From the start to the last byte: a server that sends a little now and then doesn't hold a check up either.
    const limit = setTimeout(() => req.destroy(new Error(`timed out after ${TIMEOUT_MS / 1000}s`)), TIMEOUT_MS);
    // Closed without an answer or an error (Node does that when a server switches to another protocol).
    req.on("close", () => { clearTimeout(limit); reject(new Error("closed without an answer")); });
    req.on("error", reject);
    // A reset after the answer started must never surface as an unhandled 'error' (it would stop the server).
    req.on("socket", (sock) => sock.on("error", () => {}));
    if (body !== undefined) req.write(body);
    req.end();
  });
}
