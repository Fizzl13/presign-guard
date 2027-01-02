// Usage log: one JSON line per call, appended to a private GitHub repo
// (events/<service>/<YYYY-MM-DD>/<HH>.jsonl, one file per UTC hour), read back by /admin/usage.
// Until 25 Oct 2026 it was one file per day (events/<service>/<YYYY-MM-DD>.jsonl), which every
// write sent again whole: 3 MB a day for presign-guard by then, re-sent every 10 minutes. Readers
// take both. A bot's unpaid 402s (a quote, no payment offered) are counted per hour, route and
// agent instead of one line each: one line with count and visitors (how many different callers);
// on 23 Oct 2026 those were over half of all lines (crawlers asking every paid route).
//
// The same file is copied into each Fizzl service. It needs two settings:
//   USAGE_LOG_TOKEN  fine-grained GitHub token, Contents read/write on the log repo only
//   USAGE_LOG_REPO   owner/name of the log repo (default Fizzl13/usage-log)
//   USAGE_LOG_SALT   optional secret for the visitor code (default: the token)
// Without a token it does nothing. Writing never delays or breaks a request:
// events are queued and flushed in the background, one commit per flush.

'use strict';

const crypto = require('node:crypto');

// Git's blob id of a file's bytes: what the contents API calls its sha.
const blobSha = (buf) => crypto.createHash('sha1').update(`blob ${buf.length}\0`).update(buf).digest('hex');
const MAX_QUEUE = 200;
// Tests pass their own fetch; only the real service exits on SIGTERM.
const fetchFnGiven = (fn) => fn !== globalThis.fetch;

const DEFAULT_REPO = 'Fizzl13/usage-log';
// A bot by its agent name (agentOf keeps the bot's own token): crawlers, scanners, monitors, probes.
const BOT_AGENT = /bot\b|bot\/|crawl|spider|scan|monitor|probe|uptime|pingdom|health-?check|verifier/i;
// The file an event goes to: its service, UTC day and hour.
const pathOf = (service, t) => `events/${service}/${t.slice(0, 10)}/${t.slice(11, 13)}.jsonl`;
const API = 'https://api.github.com';
const MAX_TEXT = 300;

// Keeps inputs readable and bounded: long strings are cut, objects are
// serialised and cut, nothing nested deeper than needed.
function clip(value, max = MAX_TEXT) {
  if (value === undefined || value === null) return value;
  if (typeof value === 'string') return value.length > max ? `${value.slice(0, max)}…` : value;
  if (typeof value === 'number' || typeof value === 'boolean') return value;
  let text;
  try {
    text = JSON.stringify(value);
  } catch {
    return '[unserialisable]';
  }
  return text.length > max ? `${text.slice(0, max)}…` : value;
}

function clipAll(obj) {
  if (!obj || typeof obj !== 'object') return obj;
  const out = {};
  for (const [k, v] of Object.entries(obj)) if (v !== undefined) out[k] = clip(v);
  return out;
}

const NETWORK_NAMES = {
  'eip155:8453': 'base',
  'eip155:84532': 'base-sepolia',
  'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp': 'solana',
  'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1': 'solana-devnet',
  'eip155:4217': 'Tempo',
  'xrpl:0': 'xrpl',
  'xrpl:1': 'xrpl-testnet',
  'algorand:wGHE2Pwdvd7S12BL5FaOP20EGYesN73k': 'algorand',
  'algorand:wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=': 'algorand',
  'algorand:SGO1GKSzyE7IEPItTxCByw9x8FmnrCDe': 'algorand-testnet',
  'algorand:SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI=': 'algorand-testnet',
  'stellar:pubnet': 'stellar',
  'stellar:testnet': 'stellar-testnet',
  'eip155:196': 'xlayer',
  'eip155:143': 'monad',
  'eip155:137': 'polygon',
  'eip155:42161': 'arbitrum',
  'eip155:43114': 'avalanche',
  'eip155:42220': 'celo',
};
const nameOf = (network) => (Object.hasOwn(NETWORK_NAMES, network) ? NETWORK_NAMES[network] : null);
const RLUSD_HEX = '524C555344000000000000000000000000000000';

// Tokens that are not dollars ($AFUEL): the service registers each with a live price (setTokenPrice), so a payment
// in it is logged at its dollar value, not as if its base units were USDC. Without a price its usd is null.
const TOKENS = new Map(); // asset -> { symbol, decimals, usdPerToken }
function setTokenPrice(asset, symbol, usdPerToken, decimals = 6) {
  TOKENS.set(String(asset), { symbol, decimals, usdPerToken });
}
function tokenOf(accepted) {
  const t = accepted && TOKENS.get(String(accepted.asset));
  const amount = accepted && (accepted.amount || accepted.maxAmountRequired);
  if (!t || !/^\d+$/.test(String(amount ?? ''))) return null;
  return { symbol: t.symbol, amount: Number(amount) / 10 ** t.decimals, t };
}

// USD value of a payment requirement: USDC in atomic units (6 decimals, 7 on Stellar), or RLUSD on the XRP Ledger,
// where amounts are decimal values ("0.02"). Null for anything else.
function usdOf(accepted) {
  const amount = accepted && (accepted.amount || accepted.maxAmountRequired);
  if (amount === undefined || amount === null) return null;
  const token = tokenOf(accepted);
  if (token) { const p = Number(token.t.usdPerToken()); return p > 0 ? token.amount * p : null; }
  if (accepted && TOKENS.has(String(accepted.asset))) return null;
  if (/^xrpl:/.test(String(accepted.network || ''))) {
    if (accepted.asset === 'XRP') return require('./xrp-rate.cjs').sharedXrpRate().usdOfDrops(amount); // drops, at the rate the price used
    return accepted.asset === RLUSD_HEX && /^\d+(\.\d+)?$/.test(String(amount)) ? Number(amount) : null;
  }
  return /^\d+$/.test(String(amount)) ? Number(amount) / (/^stellar:/.test(String(accepted.network || '')) ? 1e7 : 1e6) : null;
}

function decodeBase64Json(value) {
  if (!value) return null;
  try {
    return JSON.parse(Buffer.from(String(value), 'base64').toString('utf8'));
  } catch {
    return null;
  }
}

// What was paid, from the request's payment header (amount, network) and the
// response's settlement header (transaction, payer). Null when not paid.
function paymentOf(req, res) {
  if (res.locals && res.locals.mppPayment) return res.locals.mppPayment; // paid over MPP (mpp-pay.cjs)
  const settlement = decodeBase64Json(res.getHeader('PAYMENT-RESPONSE') || res.getHeader('X-PAYMENT-RESPONSE'));
  if (!settlement || settlement.success === false) return null;
  const payload = decodeBase64Json(req.headers['payment-signature'] || req.headers['x-payment']);
  const accepted = payload && (payload.accepted || payload.requirements);
  const network = settlement.network || (accepted && accepted.network) || null;
  const token = tokenOf(accepted);
  return {
    usd: usdOf(accepted),
    ...(token ? { token: token.symbol, token_amount: token.amount } : {}),
    network: nameOf(network) || network,
    payer: settlement.payer || null,
    tx: settlement.transaction || null,
  };
}

// The network a refused payment was tried on: the x402 payment header's network, or for an MPP
// credential (Authorization: Payment …) its method, "evm" (Base) or "tempo". Null when unreadable.
function attemptedNetwork(req) {
  const payload = decodeBase64Json(req.headers['payment-signature'] || req.headers['x-payment']);
  const accepted = payload && (payload.accepted || payload.requirements);
  const network = (accepted && accepted.network) || (payload && payload.network);
  if (network && typeof network === 'string') return nameOf(network) || clip(network, 60);
  const m = /(?:^|,)\s*Payment\s+([A-Za-z0-9_-]+)/i.exec(String(req.headers.authorization || ''));
  if (!m) return null;
  try {
    const cred = JSON.parse(Buffer.from(m[1].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
    const method = cred && cred.challenge && cred.challenge.method;
    return method === 'tempo' ? 'Tempo' : method === 'evm' ? 'base' : method ? clip(String(method), 30) : null;
  } catch {
    return null;
  }
}

// Who is calling, in a few words and without personal data: "browser" for a
// web browser, otherwise the first product token of the User-Agent (e.g.
// "SmitheryBot/1.0", "python-requests/2.32", "node"). No IP addresses.
function agentOf(userAgent) {
  const ua = String(userAgent || '').slice(0, 500).trim(); // the search below takes the square of its length
  if (!ua) return 'none';
  const bot = /([A-Za-z0-9._-]*(?:bot|crawler|spider|scan|monitor)[A-Za-z0-9._-]*)(?:\/[\w.-]+)?/i.exec(ua);
  if (bot) return clip(bot[0], 60);
  if (/^Mozilla\//.test(ua) && /(Chrome|Safari|Firefox|Edg)\//.test(ua)) return 'browser';
  return clip(ua.split(/[\s;(]/)[0] || ua, 60);
}

// A short, stable code per caller IP, so repeat visitors can be told apart
// without keeping their address: HMAC-SHA256 with a secret, cut to 12 hex
// characters. Without the secret the code can't be turned back into an IP.
function visitorOf(ip, secret) {
  if (!ip || !secret) return undefined;
  const address = String(ip).replace(/^::ffff:/, '');
  return crypto.createHmac('sha256', secret).update(address).digest('hex').slice(0, 12);
}

// Why an x402 payment was refused. The 402 that answers it says so: PAYMENT-RESPONSE carries
// errorReason when settlement failed, PAYMENT-REQUIRED carries error when verification failed.
// Only the first line is kept, with URLs blanked: an RPC error could name a URL with a key in it.
function x402Refusal(res) {
  for (const [header, field] of [['payment-response', 'errorReason'], ['payment-required', 'error']]) {
    const value = res.getHeader(header);
    if (!value) continue;
    try {
      const reason = JSON.parse(Buffer.from(String(value), 'base64').toString('utf8'))[field];
      if (reason) return String(reason).split('\n')[0].replace(/\b[a-z][a-z0-9+.-]*:\/\/\S+/gi, '<url>').slice(0, 160);
    } catch {
      // not an x402 header
    }
  }
  return null;
}

function createUsageLog({ service, env = process.env, fetchFn = globalThis.fetch, now = () => new Date(), log = console, flushDelayMs = 10 * 60 * 1000, exitOnSignal = !fetchFnGiven(fetchFn) } = {}) {
  const token = env.USAGE_LOG_TOKEN;
  const repo = env.USAGE_LOG_REPO || DEFAULT_REPO;
  const visitorSecret = env.USAGE_LOG_SALT || token;
  const queue = [];
  // Bots' unpaid 402s counted per hour, route and agent until the next flush: key -> line, with a Set of visitors.
  const tallies = new Map();
  let flushing = null;
  let timer = null;
  // Every write re-sends the whole day file to GitHub, so writes are batched: at most one per flushMs
  // (USAGE_LOG_FLUSH_MS, default 10 minutes). On shutdown (a deploy, or the free plan going to sleep) the queue is
  // written first.
  const flushMs = Number(env.USAGE_LOG_FLUSH_MS) || flushDelayMs;
  if (token && exitOnSignal) {
    process.once('SIGTERM', () => { flush().finally(() => process.exit(0)); });
  }
  let warned = false;

  const headers = {
    authorization: `Bearer ${token}`,
    accept: 'application/vnd.github+json',
    'x-github-api-version': '2022-11-28',
    'user-agent': `usage-log/${service}`,
  };

  // The day file as this service last wrote it. Only this service writes its own files, so the next append to
  // the same file skips the read (half the bandwidth of a write); if the file did change (a deploy's old and new
  // instance both writing), GitHub refuses the stale sha with a 409 and the file is read again.
  let last = null; // { path, sha, text }

  // Appends lines to one file: read (for the sha), write, retry on a race.
  async function append(path, lines) {
    for (let attempt = 0; attempt < 4; attempt++) {
      const url = `${API}/repos/${repo}/contents/${path}`;
      let sha;
      let text = '';
      if (attempt === 0 && last && last.path === path) {
        ({ sha, text } = last);
      } else {
        // The raw file: the JSON form leaves out the content of files over 1 MB, which would then be overwritten
        // with only the new lines. The sha GitHub wants back is the git blob sha of exactly these bytes.
        const current = await fetchFn(url, { headers: { ...headers, accept: 'application/vnd.github.raw+json' } });
        if (current.status === 200) {
          const raw = Buffer.from(await current.arrayBuffer());
          sha = blobSha(raw);
          text = raw.toString('utf8');
        } else if (current.status !== 404) {
          throw new Error(`read ${path}: HTTP ${current.status}`);
        }
      }
      const content = Buffer.from(text + lines.join('\n') + '\n');
      const body = {
        message: `${service}: ${lines.length} call${lines.length === 1 ? '' : 's'}`,
        content: content.toString('base64'),
        ...(sha ? { sha } : {}),
      };
      const put = await fetchFn(url, { method: 'PUT', headers: { ...headers, 'content-type': 'application/json' }, body: JSON.stringify(body) });
      if (put.status === 200 || put.status === 201) {
        last = { path, sha: blobSha(content), text: content.toString('utf8') };
        return;
      }
      last = null;
      if (put.status !== 409 && put.status !== 422) throw new Error(`write ${path}: HTTP ${put.status}`);
      await new Promise((r) => setTimeout(r, 250 * (attempt + 1)));
    }
    throw new Error(`write ${path}: gave up after retries`);
  }

  // The counted 402s as lines (one per hour, route and agent since the last flush), into the queue.
  function untally() {
    for (const { visitors, ...line } of tallies.values()) queue.push({ ...line, visitors: visitors.size });
    tallies.clear();
  }

  async function flush() {
    if (timer) { clearTimeout(timer); timer = null; }
    if (flushing) return flushing;
    flushing = (async () => {
      untally();
      while (queue.length) {
        const batch = queue.splice(0, queue.length);
        const byFile = new Map();
        for (const event of batch) {
          const path = pathOf(service, event.t);
          if (!byFile.has(path)) byFile.set(path, []);
          byFile.get(path).push(JSON.stringify(event));
        }
        for (const [path, lines] of byFile) {
          try {
            await append(path, lines);
          } catch (err) {
            log.error(`[usage-log] ${err.message}; ${lines.length} event(s) dropped`);
          }
        }
      }
    })().finally(() => {
      flushing = null;
    });
    return flushing;
  }

  function record(event) {
    if (!token) {
      if (!warned) log.warn('[usage-log] USAGE_LOG_TOKEN not set: calls are not logged');
      warned = true;
      return;
    }
    const t = now().toISOString();
    if (event.quote && !event.payment_failed && !event.paid && BOT_AGENT.test(String(event.agent || ''))) {
      const hour = `${t.slice(0, 13)}:00:00.000Z`;
      const key = [hour, event.route, event.agent, event.via, event.status].join('\u0000');
      if (!tallies.has(key)) tallies.set(key, { t: hour, service, route: event.route, via: event.via, status: event.status, quote: true, agent: event.agent, count: 0, visitors: new Set() });
      const tally = tallies.get(key);
      tally.count++;
      if (event.visitor) tally.visitors.add(event.visitor);
    } else queue.push({ t, service, ...event, input: clipAll(event.input), result: clipAll(event.result) });
    if (queue.length >= MAX_QUEUE) flush();
    else if (!timer) {
      timer = setTimeout(() => { timer = null; flush(); }, flushMs);
      timer.unref?.();
    }
  }

  // Express middleware. describe(req, res, body) returns { route, input, result, via, payment? }
  // for calls worth logging, or null to skip (static files, health, probes).
  // A 402 is logged as a quote (the caller saw the price), with payment_failed
  // when the request did carry a payment that was refused.
  function middleware(describe) {
    return (req, res, next) => {
      if (req.method === 'OPTIONS' || req.method === 'HEAD') return next();
      const started = Date.now();
      let body;
      const json = res.json.bind(res);
      res.json = (b) => {
        body = b;
        return json(b);
      };
      // Responses written without res.json (e.g. the MCP transport): keep the
      // first 64 kB so a JSON body can still be read.
      const chunks = [];
      let size = 0;
      const keep = (chunk, encoding) => {
        if (!chunk || size > 65536 || typeof chunk === 'function') return;
        // The MCP transport writes Uint8Arrays, not Buffers: String() on those gives "123,34,…".
        const buf = Buffer.isBuffer(chunk) ? chunk
          : chunk instanceof Uint8Array ? Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength)
          : Buffer.from(String(chunk), typeof encoding === 'string' ? encoding : 'utf8');
        size += buf.length;
        if (size <= 65536) chunks.push(buf);
      };
      const write = res.write.bind(res);
      const end = res.end.bind(res);
      res.write = (chunk, ...rest) => { keep(chunk, rest[0]); return write(chunk, ...rest); };
      res.end = (chunk, ...rest) => { keep(chunk, rest[0]); return end(chunk, ...rest); };
      // Nothing a caller sends may stop the service from here: this runs after the answer, where nobody catches.
      res.on('finish', () => { try { logCall(); } catch (err) { log.error?.(`[usage-log] a call was not logged: ${err.message}`); } });
      const logCall = () => {
        const quote = res.statusCode === 402;
        if (body === undefined && chunks.length) {
          try {
            body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          } catch {
            // not JSON
          }
        }
        let described;
        try {
          described = describe(req, res, body);
        } catch {
          described = null;
        }
        if (!described) return;
        // describe() may supply the payment itself (MCP carries it in _meta).
        const payment = quote ? null : described.payment !== undefined ? described.payment : paymentOf(req, res);
        // An MPP credential (Authorization: Payment …, mpp-pay.js) counts as an offered payment too.
        const mppOffered = /(?:^|,)\s*Payment\s/i.test(String(req.headers.authorization || ''));
        const offered = Boolean(req.headers['payment-signature'] || req.headers['x-payment']) || mppOffered;
        const refusal = quote && offered && !mppOffered ? x402Refusal(res) : null;
        // Not taken, and no new one asked for (src/payment-retry.js, src/mpp-pay.cjs): a 409, and no quote.
        const notSent = res.statusCode === 409 && res.locals && res.locals.notSent;
        record({
          route: described.route,
          via: described.via || 'http',
          status: res.statusCode,
          ms: Date.now() - started,
          paid: Boolean(payment),
          ...(payment || {}),
          ...(quote ? { quote: true, ...(offered ? { payment_failed: true, ...(mppOffered ? { protocol: 'mpp', ...(res.locals && res.locals.mppRefused ? { reason: res.locals.mppRefused } : {}) } : refusal ? { reason: refusal } : {}), ...(attemptedNetwork(req) ? { network: attemptedNetwork(req) } : {}) } : {}) } : {}),
          ...(notSent ? { payment_failed: true, ...(mppOffered ? { protocol: 'mpp' } : {}), reason: notSent, ...(attemptedNetwork(req) ? { network: attemptedNetwork(req) } : {}) } : {}),
          agent: agentOf(req.headers['user-agent']),
          visitor: visitorOf(req.ip || (req.socket && req.socket.remoteAddress), visitorSecret),
          input: described.input,
          result: quote ? undefined : described.result,
        });
      };
      next();
    };
  }

  return { enabled: Boolean(token), record, middleware, flush, repo };
}

// The JSON-RPC tools/call in an MCP request body, as { tool, args }, or null.
function mcpToolCall(body) {
  const calls = Array.isArray(body) ? body : [body];
  const call = calls.find((c) => c && c.method === 'tools/call');
  return call ? { tool: call.params && call.params.name, args: call.params && call.params.arguments } : null;
}

// An x402 payment made inside an MCP tool call: the amount from the request's
// _meta["x402/payment"], the settlement from the result's _meta["x402/payment-response"].
function mcpPayment(requestBody, responseBody) {
  const call = (Array.isArray(requestBody) ? requestBody : [requestBody]).find((c) => c && c.method === 'tools/call');
  const reply = (Array.isArray(responseBody) ? responseBody : [responseBody]).find((r) => r && r.result);
  const settlement = reply && reply.result && reply.result._meta && reply.result._meta['x402/payment-response'];
  if (!call || !settlement || settlement.success === false) return null;
  const paid = call.params && call.params._meta && call.params._meta['x402/payment'];
  const accepted = paid && paid.accepted;
  const network = settlement.network || (accepted && accepted.network) || null;
  const token = tokenOf(accepted);
  return {
    usd: usdOf(accepted),
    ...(token ? { token: token.symbol, token_amount: token.amount } : {}),
    network: nameOf(network) || network,
    payer: settlement.payer || null,
    tx: settlement.transaction || null,
  };
}

module.exports = { createUsageLog, paymentOf, attemptedNetwork, usdOf, setTokenPrice, mcpToolCall, mcpPayment, clip, agentOf, visitorOf, pathOf, BOT_AGENT };
