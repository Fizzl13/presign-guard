// A small outbound fetch for URLs that someone else chooses (an ENS resolver's CCIP-Read gateways, src/payee-name.js):
// https only, every address the host resolves to is checked at connect time (no private, loopback, link-local or
// reserved range, so DNS rebinding can't slip past), no redirects, a timeout and a capped body.
// Returns { status, text } like x402 Doctor's safeFetch.
import https from "node:https";
import dns from "node:dns";
import net from "node:net";

const TIMEOUT_MS = 8000;
const MAX_BODY_BYTES = 256 * 1024;

const v4 = (ip) => ip.split(".").reduce((acc, p) => (acc << 8) + Number(p), 0) >>> 0;
const BLOCKED_V4 = [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12],
  ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24],
  ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4],
].map(([base, bits]) => [v4(base), (~0 << (32 - bits)) >>> 0]);

export function isPrivateIp(ip) {
  if (net.isIPv4(ip)) { const n = v4(ip); return BLOCKED_V4.some(([b, m]) => (n & m) === (b & m)); }
  if (!net.isIPv6(ip)) return true;
  const l = ip.toLowerCase();
  const mapped = l.match(/^::(?:ffff:)?(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) return isPrivateIp(mapped[1]);
  const hex = l.match(/^::(?:ffff:)?([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (hex) { const hi = parseInt(hex[1], 16), lo = parseInt(hex[2], 16); return isPrivateIp(`${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`); }
  return l === "::" || l === "::1" || /^f[cd]/.test(l) || /^fe[89ab]/.test(l) || l.startsWith("ff") || l.startsWith("64:ff9b:") || l.startsWith("2001:db8");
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
    const req = https.request(url, { method, headers, lookup: guardedLookup, timeout: TIMEOUT_MS }, (res) => {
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
    req.on("timeout", () => req.destroy(new Error(`timed out after ${TIMEOUT_MS / 1000}s`)));
    req.on("error", reject);
    // A reset after the answer started must never surface as an unhandled 'error' (it would stop the server).
    req.on("socket", (sock) => sock.on("error", () => {}));
    if (body !== undefined) req.write(body);
    req.end();
  });
}
