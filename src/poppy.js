// Personal Agent Protocol ("Poppy", Sierra and Meta; 1.0 frozen 14 Nov 2026, https://personalagentprotocol.org/docs/1.0/spec)
// discovery at /.well-known/poppy.json. A personal agent (Muse checks every site it visits; PayAI's merchant portal
// speaks it since 2 Dec 2026) reads it to find a company's APIs. Ours is signed-out only: no accounts, so no auth
// section and no OAuth server. organization.domain must be the host that served the document (spec 3.1), so it is
// taken from the request; the API URLs point at the public address. The same as x402 Doctor's lib/poppy.js.

// The serving host as the spec wants it: lower case, the port only when it isn't 443; null when it isn't a hostname.
export function servingHost(hostHeader) {
  const h = String(hostHeader || "").trim().toLowerCase();
  if (!/^[a-z0-9.-]+(:\d{1,5})?$/.test(h)) return null;
  return h.replace(/:443$/, "");
}

export function poppyDocument({ host, name, logoUri, apis }) {
  return {
    protocol_version: "1.0",
    organization: { name, domain: host, ...(logoUri ? { logo_uri: logoUri } : {}) },
    apis: apis.map(({ type, url, description }) => ({ type, url, description })),
  };
}

// The presign-guard document for a request's Host header.
export function presignPoppy(hostHeader, publicUrl, iconUrl) {
  const base = String(publicUrl).replace(/\/$/, "");
  return poppyDocument({
    host: servingHost(hostHeader) || new URL(base).host,
    name: "Presign Guard",
    logoUri: iconUrl,
    apis: [
      { type: "openapi", url: `${base}/openapi.json`, description: "Check what an AI agent is about to sign before it signs: a transaction, approval, signature or token on EVM chains, Solana, NEAR and more (green, orange or red), and a text for prompt injection. Paid per call over x402." },
      { type: "mcp", url: `${base}/mcp`, description: "The same checks as MCP tools; the quick verdicts are free. /mcp/free has only the free tools." },
    ],
  });
}
