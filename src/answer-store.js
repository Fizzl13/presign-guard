// Where the answers of src/payment-retry.js are kept outside the process, so a buyer whose answer got lost can still
// fetch it after a restart: the same Redis as the vault and the delivery records (CREDITS_REDIS_URL), one entry per
// answer, gone after a day. That Redis also holds credits and vault balances, so the answers of one day may take at most
// maxDayBytes there (so twice that at once, around midnight UTC); past it they are kept in memory only.
//
// The answer is a buyer's, so Redis only gets it encrypted (AES-256-GCM). Both the entry's name and the encryption key
// are hashes of the retry's own key, which holds the payment-identifier the buyer's client chose. That id is not
// stored, so what is in Redis can only be read by someone who also has the id (a client should pick a random one). An answer to a
// payment without an id is kept only when nobody said how that payment ended; its names hold the payment and the whole request. What is
// kept about a payment itself is named after that payment, which is public on chain: only a random number or "shared".
import crypto from "node:crypto";
import zlib from "node:zlib";
import { normalizeRedisUrl } from "./fizzl-vault.js";

const hash = (label, key) => crypto.createHash('sha256').update(`${label}\n${key}`).digest();
const WHAT = { answer: 'answers', waiting: 'answers that wait for their payment', small: 'payment ids' };
const CLAIMS = 5; // how often claim() starts again
// In one step for Redis: another process can't write in between.
const REPLACE = `if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end
if ARGV[2] then redis.call('SET', KEYS[1], ARGV[2], 'EX', ARGV[3]) else redis.call('DEL', KEYS[1]) end
return 1`;
const nameOf = (key) => `fizzl-answers:${hash('fizzl-answer-name', key).toString('hex')}`;

function seal(key, answer) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', hash('fizzl-answer-key', key), iv);
  const { body, ...rest } = answer;
  // One line of JSON (status, headers, until), then the body as it is.
  const plain = zlib.gzipSync(Buffer.concat([Buffer.from(`${JSON.stringify(rest)}\n`), body]));
  return Buffer.concat([iv, c.update(plain), c.final(), c.getAuthTag()]).toString('base64');
}
function open(key, sealed) {
  const b = Buffer.from(sealed, 'base64');
  const d = crypto.createDecipheriv('aes-256-gcm', hash('fizzl-answer-key', key), b.subarray(0, 12));
  d.setAuthTag(b.subarray(-16));
  const plain = zlib.gunzipSync(Buffer.concat([d.update(b.subarray(12, -16)), d.final()]));
  const line = plain.indexOf(10);
  return { ...JSON.parse(plain.subarray(0, line).toString('utf8')), body: plain.subarray(line + 1) };
}

// Three kinds of entries, each with a day's limit of its own, so one can't push out the others:
//   answer   what a buyer paid for (maxDayBytes)
//   waiting  an answer whose payment was sent and not yet settled (maxDayWaitingBytes): gone as soon as it settles, but a
//            buyer whose payments all fail leaves them behind for a day
//   small    what each payment id and payment was used for (maxDaySmallBytes), kept for a week, or two when nobody knows how
//            the payment ended. Redis needs about 2.5 times as much for entries this small: 75 MB at the very most, with every
//            day of the two weeks full of those, and what was written with `always` on top.
//
// { get(key) -> answer | null, put(key, answer, { kind, always }) (always: also when the day's limit is reached; for a few
// words about a payment that was really made), claim(key, answer, { kind, always }) -> what was there already (then nothing is
// written) | null (then it is written), small unless a kind is given, replace(key, is, answer | null) -> whether it did: only when what is
// there passes is(), and nobody changed it since, del(key) }; all reject when Redis doesn't answer within timeoutMs. Right after the start
// (startMs) they wait for the first connection, also at most timeoutMs: an answer lost in a restart is asked again then.
// After one late answer all of them reject at once for pauseMs: a purchase asks a few times, and shouldn't wait for each. get,
// claim and replace with { aside: true } are for what no buyer waits for (src/verdict-evidence.js): a late answer to one of
// those pauses nothing.
// null without a usable URL: the answers are then kept in memory only.
function redisAnswerStore(rawUrl, { log = console, connect = null, timeoutMs = 2000, pauseMs = 5000, startMs = 30_000, maxDayBytes = 10 * 1024 * 1024, maxDayWaitingBytes = 5 * 1024 * 1024, maxDaySmallBytes = 2 * 1024 * 1024, now = () => Date.now() } = {}) {
  const url = normalizeRedisUrl(rawUrl);
  if (!url) return null;
  let client = null;
  let ready = false;
  let pausedUntil = 0;
  let connected;
  const first = new Promise((resolve) => { connected = resolve; });
  const started = now();
  (async () => {
    const { createClient } = connect ? { createClient: connect } : await import("redis");
    client = createClient({ url, socket: { reconnectStrategy: (tries) => Math.min(tries * 200, 5000) } });
    client.on('error', (err) => log.warn(`[answers] redis: ${err.message}`));
    client.on('ready', () => { ready = true; pausedUntil = 0; connected(); });
    // Lost, and trying to get it back: until 'ready' it is away ('end' only comes when it stops trying).
    for (const gone of ['reconnecting', 'end']) client.on(gone, () => { ready = false; });
    await client.connect();
    client.unref?.();
  })().catch((err) => log.warn(`[answers] redis connect: ${err.message}`));
  const ask = async (call, aside = false) => {
    if (!ready && now() - started >= startMs) throw new Error('answer store not connected');
    if (now() < pausedUntil) throw new Error('answer store did not answer a moment ago');
    let timer;
    const late = new Promise((_, reject) => { timer = setTimeout(() => { if (!aside) pausedUntil = now() + pauseMs; reject(new Error('answer store did not answer')); }, timeoutMs); });
    try { return await Promise.race([first.then(() => call(client)), late]); } finally { clearTimeout(timer); }
  };
  const limits = { answer: maxDayBytes, waiting: maxDayWaitingBytes, small: maxDaySmallBytes };
  // What this process wrote, to take it off that day's count again when it is removed or written over: name -> { day, size }.
  const written = new Map();
  const giveBack = async (c, name) => {
    const was = written.get(name);
    if (!written.delete(name)) return;
    await c.incrBy(was.day, -was.size);
    await c.expire(was.day, 2 * 86_400); // the count of an earlier day may be gone already, and this made a new one
  };
  const secondsOf = (answer) => Math.ceil((answer.until - now()) / 1000);
  async function write(key, answer, { kind = 'answer', ifNew = false, always = false, aside = false } = {}) {
    const seconds = secondsOf(answer);
    if (seconds <= 0) return true;
    const sealed = seal(key, answer);
    const day = `fizzl-answers:${kind === 'answer' ? '' : `${kind}-`}bytes:${new Date(now()).toISOString().slice(0, 10)}`;
    const limit = limits[kind];
    const name = nameOf(key);
    return ask(async (c) => {
      const [used] = await Promise.all([c.incrBy(day, sealed.length), c.expire(day, 2 * 86_400)]);
      const undo = () => c.incrBy(day, -sealed.length); // not stored, so it doesn't count: a smaller one may still fit
      if (used > limit && !always) { await undo(); throw new Error(`today's ${limit} bytes for ${WHAT[kind]} are used up`); }
      const set = await c.set(name, sealed, ifNew ? { EX: seconds, NX: true } : { EX: seconds });
      if (ifNew && set === null) { await undo(); return false; }
      await giveBack(c, name);
      written.set(name, { day, size: sealed.length });
      if (written.size > 5000) written.delete(written.keys().next().value);
      return true;
    }, aside);
  }
  const get = async (key, { aside = false } = {}) => {
    const v = await ask((c) => c.get(nameOf(key)), aside);
    return v ? open(key, v) : null;
  };
  return {
    get ready() { return ready; },
    get,
    async put(key, answer, options) { await write(key, answer, options); },
    async claim(key, answer, { kind = 'small', always = false, aside = false } = {}) {
      // What was there may be gone by the time it is read. Then it is not claimed yet: null means that it is written.
      for (let i = 0; i < CLAIMS; i++) {
        if (await write(key, answer, { kind, ifNew: true, always, aside })) return null;
        const there = await get(key, { aside });
        if (there) return there;
      }
      throw new Error('an entry came and went');
    },
    async replace(key, is, answer, { aside = false } = {}) {
      const name = nameOf(key), was = await ask((c) => c.get(name), aside);
      if (!was || !is(open(key, was))) return false;
      // It takes the place of one as small as itself, so the day's count stays as it is.
      const next = answer ? [seal(key, answer), String(Math.max(1, secondsOf(answer)))] : [];
      return ask(async (c) => {
        const done = Number(await c.eval(REPLACE, { keys: [name], arguments: [was, ...next] })) === 1;
        if (done && !answer) await giveBack(c, name);
        return done;
      }, aside);
    },
    async del(key) { await ask(async (c) => { if (await c.del(nameOf(key))) await giveBack(c, nameOf(key)); }); },
  };
}

export { redisAnswerStore, seal, open, nameOf };
