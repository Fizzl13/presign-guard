// x402 payee-name (draft extension, x402 Identity WG, wg-identity#36; spec
// https://github.com/RWA-ID/x402-Identity/blob/main/specs/extensions/payee-name.md): the seller names the operator
// behind its payTo with an ENS name in extensions["payee-name"].info.name. Only the name's owner can set its records,
// on Ethereum, so a client resolves the name and checks three things before it signs:
//   1. the origin it actually contacted is listed in the text record org.x402.origins (exact member, no wildcards),
//   2. each payTo is listed for its network: addr(coinType) (ENSIP-9/11; an eip155 chain without its own record falls
//      back to the ENSIP-19 default EVM address addr(0x80000000)), or network:payTo in the text record org.x402.payto,
//   3. the name has not expired (an expired name keeps resolving, so this is judged on chain time first).
// One verdict per payment option: true / false / "inconclusive", with the spec's closed reason set. A failed read is
// never "not listed": it is inconclusive (resolution-failed).
//
// Ported from the reference verifier @x402identity/payee 0.4.1 (MIT, RWA-ID): same contracts, same reasons, same
// expiry rules (ENSv2 registered: 28-day grace; unmigrated ENSv1: BaseRegistrar + 90 days; available: no grace;
// a wrapped subname's own expiry ends it only with PARENT_CANNOT_CONTROL burned). The same module as x402 Doctor's lib/payee-name.js
// (ESM here): CCIP-Read (EIP-3668, off-chain records such as demo.hoodfi.eth's) goes only through guardedFetch
// (src/guarded-fetch.js: https, no private addresses, no redirects), so a resolver can't point the server inward.

import {
  createPublicClient, http, getAddress, isAddress, isHex, hexToBytes, labelhash, namehash, zeroAddress,
  BaseError, ContractFunctionRevertedError, ContractFunctionZeroDataError,
} from 'viem';
import { mainnet } from 'viem/chains';
import { normalize, toCoinType } from 'viem/ens';
import { guardedFetch } from './guarded-fetch.js';

const EXTENSION_KEY = 'payee-name';
const ORIGINS_KEY = 'org.x402.origins';
const PAYTO_KEY = 'org.x402.payto';
const REASONS = ['payee-bound', 'name-not-normalized', 'origin-not-listed', 'payto-not-listed', 'name-expired', 'name-in-grace', 'no-records', 'resolution-failed', 'unsupported-name'];

const ENS_REGISTRY = '0x00000000000C2E074eC69A0dFb2997BA6C7d2e1e';
const NAME_WRAPPER = '0xD4416b13d2b3a9aBae7AcD5D6C2BbDBE25686401';
const BASE_REGISTRAR = '0x57f1887a8BF19b14fC0dF6Fd9B2acc9Af147eA85';
const ENSV2_ETH_REGISTRY = '0xf60aba43E1f7F3DAB1186Ff03B561401C9Df85E2'; // every .eth label: v2 names registered, v1 reserved
const V2_AVAILABLE = 0;
const V2_REGISTERED = 2;
const DAY = 24n * 60n * 60n;
const ENSV2_GRACE = 28n * DAY;
const ENSV1_GRACE = 90n * DAY;
const PARENT_CANNOT_CONTROL = 0x10000;
const SOLANA_MAINNET = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';
const SOLANA_COIN_TYPE = 501n;
const DEFAULT_EVM_COIN_TYPE = 0x80000000n;
const EXTENDED_RESOLVER_ID = '0x9061b923'; // ENSIP-10
const DEFAULT_ETH_RPC = 'https://ethereum-rpc.publicnode.com';
const LIMIT_MS = 12_000; // for a whole look-up: a resolver may name several slow gateways, asked one after the other

const fn = (name, inputs, outputs) => ({ type: 'function', name, stateMutability: 'view', inputs, outputs });
const ABI = {
  v2: [fn('getStatus', [{ name: 'anyId', type: 'uint256' }], [{ type: 'uint8' }]), fn('getExpiry', [{ name: 'anyId', type: 'uint256' }], [{ type: 'uint64' }]), fn('getResolver', [{ name: 'label', type: 'string' }], [{ type: 'address' }])],
  registry: [fn('owner', [{ name: 'node', type: 'bytes32' }], [{ type: 'address' }]), fn('resolver', [{ name: 'node', type: 'bytes32' }], [{ type: 'address' }])],
  wrapper: [fn('getData', [{ name: 'id', type: 'uint256' }], [{ name: 'owner', type: 'address' }, { name: 'fuses', type: 'uint32' }, { name: 'expiry', type: 'uint64' }])],
  registrar: [fn('nameExpires', [{ name: 'id', type: 'uint256' }], [{ type: 'uint256' }])],
  erc165: [fn('supportsInterface', [{ name: 'interfaceID', type: 'bytes4' }], [{ type: 'bool' }])],
};

// Universal Resolver errors that mean "this name has no such record". Everything else (a gateway that failed, a
// resolver that reverted, a throttled RPC) stays a failed read, never an unset record.
const UNSET_ERRORS = new Set(['ResolverNotFound', 'ResolverNotContract', 'UnsupportedResolverProfile']);
function nullIfUnset(err) {
  if (err instanceof BaseError) {
    const revert = err.walk((e) => e instanceof ContractFunctionRevertedError);
    if (revert instanceof ContractFunctionRevertedError && UNSET_ERRORS.has(revert.data?.errorName ?? '')) return null;
  }
  throw err;
}
const isRevert = (err) => err instanceof BaseError && err.walk((e) => e instanceof ContractFunctionRevertedError || e instanceof ContractFunctionZeroDataError) !== null;

// EIP-3668 gateway request through `safeFetch` (Doctor's SSRF guard): a URL with {data} is a GET with {sender} and
// {data} filled in, any other a POST of { data, sender }. The first gateway that answers { data: 0x… } wins.
function ccipRequest(safeFetch) {
  return async ({ data, sender, urls }) => {
    let last;
    for (const url of (urls || []).slice(0, 4)) {
      const get = url.includes('{data}');
      try {
        const res = await safeFetch(url.replace('{sender}', sender.toLowerCase()).replace('{data}', data), get
          ? { method: 'GET' }
          : { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ data, sender }) });
        if (res.status >= 200 && res.status < 300) {
          const out = JSON.parse(res.text)?.data;
          if (isHex(out)) return out;
          last = new Error('gateway answered without data');
        } else last = new Error(`gateway answered ${res.status}`);
      } catch (err) {
        last = err;
      }
    }
    throw last || new Error('no gateway');
  };
}

// The chain reads the verifier needs, over a viem client on Ethereum mainnet. A method returns null for a record that
// is unset and throws on a failed read.
function ensReader({ rpcUrl = process.env.ETH_RPC_URL || DEFAULT_ETH_RPC, safeFetch = guardedFetch, client } = {}) {
  const c = client || createPublicClient({
    chain: mainnet,
    transport: http(rpcUrl, { timeout: 8000, retryCount: 1 }),
    // Off-chain records only through the SSRF-safe fetch; without one, an off-chain name is a failed read.
    ccipRead: safeFetch ? { request: ccipRequest(safeFetch) } : false,
  });
  const read = (address, abi, functionName, args) => c.readContract({ address, abi, functionName, args });
  return {
    now: async () => (await c.getBlock({ blockTag: 'latest' })).timestamp,
    text: (name, key) => c.getEnsText({ name, key, strict: true }).catch(nullIfUnset),
    addr: (name, coinType) => c.getEnsAddress({ name, coinType, strict: true }).catch(nullIfUnset),
    registryOwner: (name) => read(ENS_REGISTRY, ABI.registry, 'owner', [namehash(name)]),
    wrapperData: async (name) => {
      const [owner, fuses, expiry] = await read(NAME_WRAPPER, ABI.wrapper, 'getData', [BigInt(namehash(name))]);
      return { owner, fuses, expiry };
    },
    secondLevel: async (label) => {
      const id = BigInt(labelhash(label));
      const status = Number(await read(ENSV2_ETH_REGISTRY, ABI.v2, 'getStatus', [id]));
      if (status === V2_REGISTERED) return { expiry: BigInt(await read(ENSV2_ETH_REGISTRY, ABI.v2, 'getExpiry', [id])), grace: ENSV2_GRACE };
      const expiry = await read(BASE_REGISTRAR, ABI.registrar, 'nameExpires', [id]);
      return { expiry, grace: status === V2_AVAILABLE ? 0n : ENSV1_GRACE };
    },
    extendedResolver: async (name) => {
      const labels = name.split('.');
      let resolver = zeroAddress;
      if (labels.length === 2 && labels[1] === 'eth') {
        const status = Number(await read(ENSV2_ETH_REGISTRY, ABI.v2, 'getStatus', [BigInt(labelhash(labels[0]))]));
        if (status === V2_REGISTERED) resolver = await read(ENSV2_ETH_REGISTRY, ABI.v2, 'getResolver', [labels[0]]);
      }
      // A v1 name: the nearest resolver set in the registry on the name or an ancestor, up to the second-level name.
      for (let i = 0; i < labels.length - 1 && resolver === zeroAddress; i++) resolver = await read(ENS_REGISTRY, ABI.registry, 'resolver', [namehash(labels.slice(i).join('.'))]);
      if (resolver === zeroAddress) resolver = (await c.getEnsResolver({ name })) ?? zeroAddress;
      if (resolver === zeroAddress) return false;
      return read(resolver, ABI.erc165, 'supportsInterface', [EXTENDED_RESOLVER_ID]).catch((err) => { if (isRevert(err)) return false; throw err; });
    },
  };
}

// The name a challenge declares, or undefined when it does not carry the extension.
function declaredName(challenge) {
  const name = challenge?.extensions?.[EXTENSION_KEY]?.info?.name;
  return typeof name === 'string' ? name : undefined;
}

function toOrigin(value) {
  try {
    const u = new URL(value);
    return u.protocol === 'https:' || u.protocol === 'http:' ? u.origin : null;
  } catch {
    return null;
  }
}

// ENS coin type for a CAIP-2 network, or null when the draft maps none (those use org.x402.payto).
function coinTypeFor(network) {
  if (network === SOLANA_MAINNET) return SOLANA_COIN_TYPE;
  const m = /^eip155:(\d+)$/.exec(String(network));
  return m ? toCoinType(Number(m[1])) : null;
}

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function base58(bytes) {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  let out = '';
  for (; n > 0n; n /= 58n) out = B58[Number(n % 58n)] + out;
  for (const b of bytes) { if (b !== 0) break; out = `1${out}`; }
  return out;
}
// An address record's value as payTo is written on that network (a Solana record holds the 32-byte public key).
function recordAccount(network, value) {
  if (network !== SOLANA_MAINNET) return value;
  if (!isHex(value)) return null;
  const bytes = hexToBytes(value);
  return bytes.length === 32 ? base58(bytes) : null;
}
function sameAccount(network, a, b) {
  if (String(network).startsWith('eip155:')) return isAddress(a, { strict: false }) && isAddress(b, { strict: false }) && getAddress(a) === getAddress(b);
  return a === b;
}
const splitList = (value) => (value ? String(value).split(/\s+/).filter(Boolean) : []);
const entryNetwork = (entry) => { const cut = entry.lastIndexOf(':'); return cut > 0 ? entry.slice(0, cut) : null; };

class ReadFailed extends Error {}
async function readOrFail(f) {
  try {
    return await f();
  } catch (err) {
    throw new ReadFailed(String(err?.shortMessage || err?.message || err).slice(0, 160));
  }
}

async function resolveAll(reader, name, labels, networks) {
  const path = labels.slice(0, -1).map((_, i) => labels.slice(i).join('.')); // the name up to its second-level name
  const secondLevel = path[path.length - 1];
  const subnames = path.slice(0, -1);
  const anyEvm = networks.some((n) => n.startsWith('eip155:'));
  const [now, originsRaw, paytoRaw, addrEntries, defaultEvm, sl, subnameData, extendedResolver] = await Promise.all([
    readOrFail(() => reader.now()),
    readOrFail(() => reader.text(name, ORIGINS_KEY)),
    readOrFail(() => reader.text(name, PAYTO_KEY)),
    Promise.all(networks.map(async (network) => {
      const coinType = coinTypeFor(network);
      return [network, coinType === null ? null : await readOrFail(() => reader.addr(name, coinType))];
    })),
    anyEvm ? readOrFail(() => reader.addr(name, DEFAULT_EVM_COIN_TYPE)) : null,
    readOrFail(() => reader.secondLevel(labels[labels.length - 2])),
    Promise.all(subnames.map(async (node) => {
      const owner = await readOrFail(() => reader.registryOwner(node));
      const wrapped = String(owner).toLowerCase() === NAME_WRAPPER.toLowerCase();
      return { node, wrapped, data: wrapped ? await readOrFail(() => reader.wrapperData(node)) : null };
    })),
    Promise.resolve().then(() => reader.extendedResolver(name)).catch(() => 'unknown'), // informational only
  ]);
  // Effective expiry: the earliest along the path. A wrapped subname's own expiry ends it only when
  // PARENT_CANNOT_CONTROL is burned (getData zeroes the owner once it passes); otherwise it lives as long as its parent.
  let at = sl.expiry;
  let grace = sl.grace;
  for (const s of subnameData) {
    if (!s.data) continue;
    const ends = s.data.expiry > now ? (s.data.fuses & PARENT_CANNOT_CONTROL) !== 0 : s.data.owner === zeroAddress;
    if (ends && s.data.expiry < at + grace) { at = s.data.expiry; grace = 0n; }
  }
  return {
    now,
    origins: splitList(originsRaw),
    payto: splitList(paytoRaw),
    addrs: new Map(addrEntries.map(([network, value]) => [network, value ?? (network.startsWith('eip155:') ? defaultEvm : null)])),
    expiry: { at, grace },
    secondLevel,
    registered: sl.expiry !== 0n,
    // Every subname level must be wrapped with PARENT_CANNOT_CONTROL burned, or an ancestor can rewrite the records.
    parentCanControl: subnameData.some((s) => !s.data || (s.data.fuses & PARENT_CANNOT_CONTROL) === 0),
    extendedResolver,
  };
}

// The spec's verification for a 402 challenge and the origin Doctor actually contacted (never resource.url, which
// the server writes). Returns one verdict per accepts entry, or null when the challenge declares no payee-name.
async function verifyPayeeName(challenge, origin, reader, { now: nowOverride } = {}) {
  const declared = declaredName(challenge);
  if (declared === undefined) return null;
  const accepts = (Array.isArray(challenge.accepts) ? challenge.accepts : []).filter((a) => a && typeof a === 'object');
  const checked_at = new Date().toISOString();
  const all = (v) => accepts.map((a, i) => ({ ...v, accepts_index: i, network: String(a.network), payTo: String(a.payTo ?? ''), checked_at }));

  let normalized;
  try { normalized = normalize(declared); } catch { normalized = null; }
  if (normalized !== declared) {
    return all({ verdict: false, reason: 'name-not-normalized', name: declared.slice(0, 255), detail: { field: 'info.name', expected: normalized ?? '(not normalizable)', got: declared.slice(0, 255) } });
  }
  const name = declared;
  const labels = name.split('.');
  if (labels.length < 2 || labels[labels.length - 1] !== 'eth') return all({ verdict: 'inconclusive', reason: 'unsupported-name', name });
  const contacted = toOrigin(origin);
  if (!contacted) throw new TypeError(`origin must be an absolute http(s) URL, got ${origin}`);

  let r, timer;
  try {
    r = await Promise.race([
      resolveAll(reader, name, labels, [...new Set(accepts.map((a) => String(a.network)))]),
      new Promise((_, reject) => { timer = setTimeout(() => reject(new ReadFailed(`no answer within ${LIMIT_MS / 1000} seconds`)), LIMIT_MS); }),
    ]);
  } catch (err) {
    if (!(err instanceof ReadFailed)) throw err;
    return all({ verdict: 'inconclusive', reason: 'resolution-failed', name, detail: { field: 'resolution', expected: 'answer', got: err.message } });
  } finally {
    clearTimeout(timer);
  }
  const now = nowOverride ?? r.now;
  const common = { name, expires_at: new Date(Number(r.expiry.at) * 1000).toISOString(), parent_can_control: r.parentCanControl, extended_resolver: r.extendedResolver };

  if (now >= r.expiry.at + r.expiry.grace) {
    const detail = r.registered ? undefined : { field: r.secondLevel, expected: 'registered', got: 'not registered' };
    return all({ verdict: false, reason: 'name-expired', ...common, ...(detail ? { detail } : {}) });
  }
  if (now >= r.expiry.at) return all({ verdict: 'inconclusive', reason: 'name-in-grace', ...common });
  if (!r.origins.length && !r.payto.length && ![...r.addrs.values()].some(Boolean)) return all({ verdict: 'inconclusive', reason: 'no-records', ...common });

  const listed = r.origins.map(toOrigin).filter(Boolean);
  if (!listed.includes(contacted)) {
    return all({ verdict: false, reason: 'origin-not-listed', ...common, detail: { field: ORIGINS_KEY, expected: contacted, got: listed.join(' ') || '(empty)' } });
  }

  return accepts.map((a, i) => {
    const network = String(a.network);
    const payTo = String(a.payTo ?? '');
    const base = { accepts_index: i, network, payTo, ...common };
    const record = r.addrs.get(network);
    const primary = record ? recordAccount(network, record) : null;
    if (primary && sameAccount(network, primary, payTo)) return { verdict: true, reason: 'payee-bound', ...base, matched_by: 'addr', checked_at };
    if (r.payto.some((e) => entryNetwork(e) === network && sameAccount(network, e.slice(e.lastIndexOf(':') + 1), payTo))) return { verdict: true, reason: 'payee-bound', ...base, matched_by: PAYTO_KEY, checked_at };
    const listsNetwork = Boolean(record) || r.payto.some((e) => entryNetwork(e) === network);
    return {
      verdict: false, reason: 'payto-not-listed', ...base,
      detail: listsNetwork ? { field: 'payTo', expected: `listed for ${network}`, got: payTo } : { field: 'network', expected: `a payee listed for ${network}`, got: 'none listed' },
      checked_at,
    };
  });
}

export {
  EXTENSION_KEY, ORIGINS_KEY, PAYTO_KEY, REASONS, ENS_REGISTRY, NAME_WRAPPER, BASE_REGISTRAR, ENSV2_ETH_REGISTRY,
  DEFAULT_ETH_RPC, PARENT_CANNOT_CONTROL, SOLANA_MAINNET,
  declaredName, coinTypeFor, toOrigin, verifyPayeeName, ensReader, ccipRequest, nullIfUnset,
};
