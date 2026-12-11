// security.txt (RFC 9116): where to report a security problem. Served at /.well-known/security.txt (and the legacy
// /security.txt). Expires is required and must stay in the future, so it is computed: 180 days ahead, at midnight
// UTC, so the file never goes stale. Canonical names the public address, never the request's Host header.
// Kept identical in presign-guard, x402-doctor and ichimoku-signal.

export const CONTACT = "mailto:frits@fizzl.eu";
export const DAYS_VALID = 180;

export function securityTxt(publicUrl, now = new Date()) {
  const base = String(publicUrl).replace(/\/+$/, "");
  const expires = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + DAYS_VALID));
  return [
    `Contact: ${CONTACT}`,
    `Expires: ${expires.toISOString()}`,
    "Preferred-Languages: en, nl",
    `Canonical: ${base}/.well-known/security.txt`,
    "",
  ].join("\n");
}

export function securityTxtRoute(publicUrl) {
  return (_req, res) => res.type("text/plain; charset=utf-8").set("cache-control", "public, max-age=86400").send(securityTxt(publicUrl));
}
