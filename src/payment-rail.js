// Did this payment go through? src/payment-retry.js asks it before a payment id is used for something new: whether the
// money moved is on chain, and only there.
//
// Readable is the EVM "exact" payment with an EIP-3009 authorization, what every EVM option here asks for. Its nonce
// works once and only before validBefore, so there are four answers:
//   landed   the authorization was used, and that moved this amount from the payer to the seller (tx)
//   never    it can't land any more: past validBefore without being used, or its nonce went to something else
//   open     it still can (until, in seconds): not used and still valid, or not settled yet, see below
//   unknown  not readable: another network, a node that doesn't answer; with `unclear` when a node was read, but what it
//            shows leaves doubt (a token that logs it in another way, or an event that is not found)
// Only "landed" gives an answer away and only "never" frees an id, so both need proof; what is in doubt is "unknown".
//
// A chain can take back its last blocks. What says "never" must therefore have happened more than MARGIN seconds before the
// block it is read at: validBefore passed, or the block with the cancellation or the other transfer. Before that it is "open".
// Both times are the chain's own (block timestamps, what the token compares validBefore with too). This service's own clock
// only decides which nodes are believed, not one that is more than MAX_OFF seconds behind or ahead of it, and where the
// search for a used authorization starts.
// "landed" doesn't wait: if that is taken back this service gave an answer away, and nobody is charged twice.
//
// check says how the answer was found, so that the buyer, or anyone else, can read it again:
//   branch            unused, expired, cancelled, other_transfer or this_payment
//   verdict           held (unused and still valid), pending_finality (no payment, but inside the margin), free, paid, or
//                     paid_provisional (paid, inside the margin)
//   network, asset, nonce          which authorization was read: of the buyer's own address (the id is only his), on that token
//                     contract. A new signature with the same id has another nonce, and the chain says something else about that one
//   block_tag, block, block_time   where it was read: the node's latest block, not a finalized one, so the margin below is
//                     what stands between; block_time in seconds
//   valid_before      unused and expired: the payment's own validBefore, which the count starts from (left out when it is
//                     longer than the 15 digits a number in a structured header may have: "for ever")
//   event_block, event_block_time   the others: the block that used or cancelled the authorization; the count starts there
//   margin_rule, margin_seconds, observed_seconds   what "free" and "paid" need, and what there was at that block:
//                     block_time minus valid_before or event_block_time (0 while validBefore is ahead), and more_than says that
//                     it must be more than the margin: 60 is not enough, 61 is
const RPCS = {
  'eip155:8453': ['https://base-rpc.publicnode.com', 'https://base.drpc.org', 'https://mainnet.base.org'],
  'eip155:137': ['https://polygon-bor-rpc.publicnode.com', 'https://polygon.drpc.org'],
  'eip155:42161': ['https://arb1.arbitrum.io/rpc', 'https://arbitrum.drpc.org'],
  'eip155:43114': ['https://api.avax.network/ext/bc/C/rpc', 'https://avalanche-c-chain-rpc.publicnode.com'],
  'eip155:196': ['https://rpc.xlayer.tech', 'https://xlayerrpc.okx.com'],
  'eip155:143': ['https://rpc.monad.xyz', 'https://rpc1.monad.xyz'],
  'eip155:42220': ['https://forno.celo.org', 'https://celo-rpc.publicnode.com'],
};
const AUTHORIZATION_STATE = '0xe94a0102'; // authorizationState(address,bytes32)
const USED = '0x98de503528ee59b575ef0c0a2576a82497bfc029a5685b209e9ec333479b10a5'; // AuthorizationUsed(address,bytes32)
const CANCELED = '0x1cdd46ff242716cdaa72d159d339a485b3438398348d68f09d7c8c0a59353d81'; // AuthorizationCanceled(address,bytes32)
const TRANSFER = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef'; // Transfer(address,address,uint256)
const MARGIN = 60, MAX_OFF = 300, LONGEST = 999_999_999_999_999;
const ADDRESS = /^0x[0-9a-f]{40}$/i;
const word = (hex) => hex.toLowerCase().replace(/^0x/, '').padStart(64, '0');
const hex = (n) => `0x${Math.max(0, Math.floor(n)).toString(16)}`;

// Which payment (describePayment) it was about, for a buyer who knows his own address; and that with the end of it, for one who
// looks it up himself: not used yet says nothing before validBefore is more than the margin ago.
const namesOf = ({ network, asset, nonce }) => ({ network, asset, nonce });
const endOf = ({ validBefore }) => (validBefore <= LONGEST ? { valid_before: validBefore } : {});
const lookUp = (p) => ({ ...namesOf(p), ...endOf(p) });

// Which authorization a payment carries, by what is signed and by the server's own option, never by what the buyer's payload
// says around it: the same one has the same name here, however it was written. null: it carries none, as on every network but
// the EVM ones, whatever a buyer adds. "unreadable": it does, but not as the two hex strings everybody reads the same way.
function authorizationOf(payment, option) {
  const a = payment?.payload?.authorization;
  if (a === undefined || a === null || !/^eip155:/.test(option?.network)) return null;
  const from = typeof a.from === 'string' && /^(?:0x)?([0-9a-f]{40})$/i.exec(a.from);
  const nonce = typeof a.nonce === 'string' && /^(?:0x)?([0-9a-f]{64})$/i.exec(a.nonce);
  if (!from || !nonce) return 'unreadable';
  return `${option.network} ${String(option.asset).toLowerCase()} 0x${from[1].toLowerCase()} 0x${nonce[1].toLowerCase()}`;
}

// What to look for on chain, from the payment and the option it pays (the server's own, not the buyer's copy); null when
// it can't be read there.
function describePayment(payment, option) {
  const a = payment?.payload?.authorization;
  if (!a || payment.payload.permit2Authorization || !option || !RPCS[option.network]) return null;
  if (![a.from, a.to, option.asset].every((v) => typeof v === 'string' && ADDRESS.test(v)) || typeof a.nonce !== 'string' || !/^0x[0-9a-f]{64}$/i.test(a.nonce)) return null;
  try {
    return { network: option.network, asset: option.asset.toLowerCase(), from: a.from.toLowerCase(), to: a.to.toLowerCase(), value: BigInt(a.value).toString(), nonce: a.nonce.toLowerCase(), validBefore: Number(BigInt(a.validBefore)) };
  } catch { return null; }
}

// maxPerMinute: look-ups over all buyers, maxPerPayer: for one of them, so that one can't use up the rest; the nodes are free
// ones that other checks here use too. maxMs: how long one look-up may take over all nodes together. Past one of these:
// "unknown", with skipped: it didn't get to its end, so a next one may say more.
function createRail({ rpcs = RPCS, fetchImpl = (...args) => globalThis.fetch(...args), timeoutMs = 3000, maxMs = 12_000, maxPerMinute = 60, maxPerPayer = 12, now = () => Date.now(), log = console } = {}) {
  let minute = 0, asked = 0;
  const byPayer = new Map();

  async function ask(url, method, params) {
    const res = await fetchImpl(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }), signal: AbortSignal.timeout(timeoutMs) });
    const body = await res.json();
    if (body.error || body.result === undefined || body.result === null) throw new Error(`${method}: ${body.error?.message ?? `no result (HTTP ${res.status})`}`);
    return body.result;
  }
  async function block(url, at) {
    const b = await ask(url, 'eth_getBlockByNumber', [at, false]);
    const found = { number: Number(b.number), time: Number(b.timestamp) };
    if (![found.number, found.time].every((n) => Number.isSafeInteger(n) && n > 0)) throw new Error('eth_getBlockByNumber: no block number or time');
    return found;
  }

  // The number of a block at most 30 s before or after `time`, from the latest one backwards.
  async function blockAt(url, latest, time) {
    if (latest.time <= time) return latest.number;
    let at = latest, step = 1000;
    for (let i = 0; i < 8; i++) {
      const next = await block(url, hex(at.number - step));
      const pace = Math.max((at.time - next.time) / (at.number - next.number), 0.01); // seconds a block
      at = next;
      if (Math.abs(at.time - time) <= 30) return at.number;
      step = Math.round((at.time - time) / pace);
      if (at.number - step > latest.number) step = at.number - latest.number;
      if (!step) return at.number;
    }
    throw new Error('block of that time not found');
  }

  // The authorization's own events between two blocks. Some free nodes read at most 100 blocks at once; a payment lands
  // soon after it was sent, so those are read from the first block on, four parts at a time.
  async function events(url, p, first, last) {
    const read = (from, to) => ask(url, 'eth_getLogs', [{ address: p.asset, topics: [[USED, CANCELED], `0x${word(p.from)}`, p.nonce], fromBlock: hex(from), toBlock: hex(to) }]);
    try { return await read(first, last); } catch (err) { if (last - first < 100) throw err; }
    const parts = [];
    for (let from = first; from <= last; from += 100) parts.push([from, Math.min(from + 99, last)]);
    if (parts.length > 24) throw new Error(`eth_getLogs: ${last - first} blocks is too many`);
    while (parts.length) {
      const found = (await Promise.all(parts.splice(0, 4).map(([from, to]) => read(from, to)))).flat();
      if (found.length) return found;
    }
    return [];
  }

  async function look(url, p, since) {
    const latest = await block(url, 'latest');
    const off = Math.round(latest.time - now() / 1000);
    if (Math.abs(off) > MAX_OFF) throw new Error(`its last block is ${Math.abs(off)} s ${off < 0 ? 'old' : 'ahead'}`);
    // At that same block, so its time and the nonce's state belong together.
    const state = await ask(url, 'eth_call', [{ to: p.asset, data: AUTHORIZATION_STATE + word(p.from) + word(p.nonce) }, hex(latest.number)]);
    if (!/^0x0{63}[01]$/.test(state)) return { state: 'unknown' };
    // event: the block that the answer rests on; without one it rests on validBefore.
    const checked = (branch, event, end) => {
      const from = event ? event.time : p.validBefore;
      const observed = latest.time - from;
      const settled = observed > MARGIN;
      const since = event ? { event_block: event.number, event_block_time: event.time } : endOf(p);
      const at = { ...namesOf(p), block_tag: 'latest', block: latest.number, block_time: latest.time, ...since, margin_rule: 'more_than', margin_seconds: MARGIN, observed_seconds: Math.max(observed, 0) };
      if (end) return { ...end, check: { branch, verdict: settled ? 'paid' : 'paid_provisional', ...at } };
      if (settled) return { state: 'never', check: { branch, verdict: 'free', ...at } };
      return { state: 'open', until: from + MARGIN, check: { branch, verdict: branch === 'unused' ? 'held' : 'pending_finality', ...at } };
    };
    if (state.endsWith('0')) return checked(latest.time < p.validBefore ? 'unused' : 'expired');
    // Used, but for what? The payer can also cancel a nonce, or sign another transfer with it. A payment that landed did so
    // between the request and validBefore. since is by this service's own clock: when that runs ahead, look further back.
    const [first, last] = await Promise.all([blockAt(url, latest, since + Math.min(off, 0) - MARGIN), blockAt(url, latest, Math.min(p.validBefore, latest.time) + MARGIN)]);
    let logs = await events(url, p, first, last);
    // A payer can still cancel one that expired unused.
    if (!logs.length && latest.number > last) logs = await events(url, p, last + 1, latest.number).catch((err) => { log.warn?.(`[rail] ${p.network} ${new URL(url).host}: later blocks: ${err.message}`); return []; });
    if (logs.length !== 1) return { state: 'unknown' };
    const used = await block(url, logs[0].blockNumber);
    if (logs[0].topics[0].toLowerCase() === CANCELED) return checked('cancelled', used);
    if (!/^0x[0-9a-f]{64}$/i.test(logs[0].transactionHash)) throw new Error('eth_getLogs: no transaction hash');
    const receipt = await ask(url, 'eth_getTransactionReceipt', [logs[0].transactionHash]);
    // Circle's and Tether's tokens log the transfer right after the authorization it used. Only that one counts: the
    // payer can put several transfers in one transaction.
    const next = receipt.logs.find((l) => Number(l.logIndex) === Number(logs[0].logIndex) + 1);
    if (Number(receipt.status) !== 1 || !next || next.address.toLowerCase() !== p.asset || next.topics[0].toLowerCase() !== TRANSFER) return { state: 'unknown' };
    const paid = word(next.topics[1]) === word(p.from) && word(next.topics[2]) === word(p.to) && BigInt(next.data) === BigInt(p.value);
    return paid ? checked('this_payment', used, { state: 'landed', tx: logs[0].transactionHash }) : checked('other_transfer', used);
  }

  return {
    describe: describePayment,
    // since: when the payment was sent, in ms.
    async outcome(p, since) {
      if (!p || !rpcs[p.network]) return { state: 'unknown' };
      const m = Math.floor(now() / 60_000);
      if (m !== minute) { minute = m; asked = 0; byPayer.clear(); }
      const his = (byPayer.get(p.from) ?? 0) + 1;
      if (his > maxPerPayer || asked >= maxPerMinute) return { state: 'unknown', skipped: true };
      byPayer.set(p.from, his);
      asked += 1;
      let timer, late = false, unclear = false;
      const unknown = () => ({ state: 'unknown', ...(unclear && { unclear }) });
      const walk = async () => {
        for (const url of rpcs[p.network]) {
          if (late) break;
          try {
            const found = await look(url, p, Math.floor(since / 1000));
            if (found.state !== 'unknown') return found;
            unclear = true;
          } catch (err) { log.warn?.(`[rail] ${p.network} ${new URL(url).host}: ${err.message}`); }
        }
        return unknown();
      };
      try {
        return await Promise.race([walk(), new Promise((resolve) => { timer = setTimeout(() => { late = true; resolve({ ...unknown(), skipped: true }); }, maxMs); })]);
      } finally { clearTimeout(timer); }
    },
  };
}

export { createRail, describePayment, lookUp, authorizationOf, RPCS, MARGIN };
