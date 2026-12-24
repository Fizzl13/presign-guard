// Has this ever happened for real? Next to each word that src/payment-retry.js says about an earlier payment (a verdict) goes
// how many payments this service said it about before. A word that so far only the tests brought about looks the same as one
// that was seen a hundred times, and a reader can't tell from the answer alone (x402#4774).
//
//   evidence          test_only (this service never found it before; the tests bring it about), live_observed (it did), or
//                     unknown (the count isn't known just now)
//   live_count        of how many payments it was found before this one: 0 with test_only, 1 or more with live_observed, and
//                     never there with unknown
//   live_scope        what is counted: this service, every network and every buyer together, its owner's own purchases too
//   verdict_version   the version of what the word means. A new meaning is a new word: its count starts at 0 again
//   live_since, live_as_of    from when to when was counted, in seconds: live_as_of is when the counts were read from the store
//                     that this payment was counted with, so what another process found after that isn't in it
//
// A payment counts once for each word, whatever ids and requests it came with, and keeps the count that it got, so the same
// request asked again hears the same. The store remembers the LAST payments for each word, this process more: only a payment that
// both forgot counts again. An id is known for two weeks at most (src/payment-retry.js), so after that a payment doesn't have to
// be told apart any more and is forgotten.
//
// An answer never waits for this. It is said from what this process knows, and written to the store afterwards, by the side:
// a store that is slow or away makes a count old or unknown, and nothing else. What a process says right before it stops may
// never be written, so a count can be a little low.
import crypto from "node:crypto";

// means: what the word says. When that changes, so does its version (test/verdict-evidence.test.js holds the two together).
const VERDICTS = {
  held: { version: 1, means: 'the authorization is not used, and validBefore is still ahead' },
  pending_finality: { version: 1, means: 'it was not a payment, but that was 60 seconds before the block that was read, or less' },
  free: { version: 1, means: 'it was not a payment and can not become one: that was more than 60 seconds before the block that was read' },
  paid: { version: 1, means: 'it paid this amount to the seller, more than 60 seconds before the block that was read' },
  paid_provisional: { version: 1, means: 'it paid this amount to the seller, 60 seconds before the block that was read, or less' },
  expired_unknown: { version: 1, means: 'the id was let go after a week, and this service had not found out how its payment ended' },
  pending: { version: 1, means: 'after paid_provisional: not looked at again yet, or neither of the next two shown yet' },
  paid_confirmed: { version: 1, means: 'after paid_provisional: the payment is there, for more than 60 seconds' },
  settlement_vanished: { version: 1, means: 'after paid_provisional: the payment is not there, and it can not land any more' },
  unresolved: { version: 1, means: 'after paid_provisional: an hour after the margin a full look showed neither' },
};
const LAST = 30, MOST = 2000; // how many payments are remembered, in the store for each word and in this process
// How many of one word go into one write. A write that was answered too late may be there after all, and is done again: its
// payments have to be among the LAST then, also when other processes wrote some in between.
const AT_ONCE = 10;
const FORGET_S = 14 * 86_400;
const KEEP_MS = 400 * 86_400_000; // every start of the service makes that new
const TRIES = 5;

const whole = (n) => Number.isSafeInteger(n) && n >= 0;
// What is in the store. Throws when that isn't what this file wrote.
function parsed(found) {
  const counts = JSON.parse(found.body.toString('utf8'));
  const fine = counts && typeof counts === 'object' && Object.values(counts).every((c) => c && whole(c.version) && whole(c.count) && whole(c.since) && Array.isArray(c.last) && c.last.every((m) => Array.isArray(m)));
  if (!fine) throw new Error('these are no counts');
  return counts;
}

// store: src/answer-store.js. Without one this process counts for itself, from its start.
// of(verdict, payment): the fields above, at once; payment: whatever names the payment itself. Never throws.
// status(): the counts of every word, for a page that anyone can read; null until they have been read once, unknown when stale.
// refresh(): reads and writes now; ready: the first time that was done.
// everyMs: how often they are read again, for what other processes found; retryMs: how soon when that failed. After staleMs
// without it they are unknown.
function createVerdictEvidence({ store = null, service, everyMs = 10 * 60_000, retryMs = 30_000, staleMs = 30 * 60_000, now = () => Date.now(), log = console } = {}) {
  const name = `verdict-evidence ${service}`;
  const seconds = () => Math.floor(now() / 1000);
  // What of() was asked about, oldest first: word and id → { mark, at }. A mark: { verdict, id, before, at, since }, with how many
  // came before it, when the store said so and from when that counts: null for as long as that isn't known.
  const given = new Map();
  let toWrite = []; // the marks that the store may not have yet
  let counts = null; // what the store had, with toWrite in it
  let at = 0; // when it had that
  let writing = null, later = null;
  let renewed = false; // written once since the start, so that KEEP_MS counts from there

  const none = (verdict) => ({ version: VERDICTS[verdict].version, count: 0, since: seconds(), last: [] });

  // This word's own count, by the meaning it has here. null: a newer version of the service counts it by a newer meaning.
  function countOf(all, verdict) {
    const { version } = VERDICTS[verdict];
    if (all[verdict]?.version > version) return null;
    if (all[verdict]?.version !== version) all[verdict] = none(verdict);
    const c = all[verdict];
    c.last = c.last.filter(([, , when]) => when > seconds() - FORGET_S);
    return c;
  }
  // Puts this mark in these counts, read at this second, unless it is there already. What it says is filled in once: from the
  // mark that is there, or from the counts now.
  function put(all, mark, read) {
    const c = countOf(all, mark.verdict);
    if (!c) return false;
    const there = c.last.find(([was]) => was === mark.id);
    if (mark.before === null) [mark.before, mark.at, mark.since] = there ? [there[1], there[2], c.since] : [c.count, read, c.since];
    if (there) return false;
    c.count += 1;
    c.last = [...c.last, [mark.id, mark.before, mark.at]].slice(-LAST);
    return true;
  }

  // Reads what is there, puts the first of toWrite in it and writes that, in one step: when another process wrote in between,
  // again with what is there then.
  async function sync() {
    for (let i = 0; i < TRIES; i++) {
      const found = await store.get(name, { aside: true });
      const next = found ? parsed(found) : {}, some = {};
      const mine = toWrite.filter(({ verdict }) => (some[verdict] = (some[verdict] ?? 0) + 1) <= AT_ONCE);
      for (const verdict of Object.keys(VERDICTS)) countOf(next, verdict);
      const read = seconds();
      const added = mine.filter((mark) => put(next, mark, read));
      const entry = { status: 0, headers: {}, body: Buffer.from(JSON.stringify(next)), until: now() + KEEP_MS };
      const done = found && renewed && !added.length ? true
        : found ? await store.replace(name, (is) => is.body.equals(found.body), entry, { aside: true })
          : !(await store.claim(name, entry, { always: true, aside: true }));
      if (!done) continue;
      toWrite = toWrite.filter((mark) => !mine.includes(mark));
      for (const mark of toWrite) put(next, mark, read); // for a next time, and said while this was being written
      counts = next;
      at = now();
      renewed = true;
      return;
    }
    throw new Error('too many at once');
  }
  // One at a time. What comes meanwhile goes with the next.
  function write() {
    if (!store) { counts ??= Object.fromEntries(Object.keys(VERDICTS).map((v) => [v, none(v)])); at = now(); toWrite = []; return Promise.resolve(); }
    writing ??= (async () => {
      let wait = everyMs;
      try { do await sync(); while (toWrite.length); } catch (err) { wait = retryMs; log.warn?.(`[evidence] ${err.message}`); }
      writing = null;
      clearTimeout(later);
      later = setTimeout(write, wait);
      later.unref();
    })();
    return writing;
  }
  const ready = write();

  // Whether the counts are fresh enough to say.
  const known = () => counts !== null && (!store || now() - at <= staleMs);

  function of(verdict, payment) {
    const unknown = { evidence: 'unknown', live_scope: service, verdict_version: VERDICTS[verdict]?.version ?? 0 };
    if (!VERDICTS[verdict]) return unknown;
    const id = crypto.createHash('sha256').update(String(payment)).digest('hex').slice(0, 10), key = `${verdict} ${id}`;
    for (const [old, g] of given) { if (given.size < MOST && g.at > now() - FORGET_S * 1000) break; given.delete(old); }
    if (!given.has(key)) {
      const mark = { verdict, id, before: null, at: null, since: null };
      given.set(key, { mark, at: now() });
      if (!store) at = now();
      const isNew = known() ? put(counts, mark, Math.floor(at / 1000)) : true;
      // Also when nothing is known now: it did happen, and counts for the next one.
      if (store && isNew) { toWrite = [...toWrite, mark].slice(-MOST); write(); }
    }
    const { before, at: when, since } = given.get(key).mark;
    if (before === null) return unknown;
    return { evidence: before ? 'live_observed' : 'test_only', live_count: before, live_scope: service, verdict_version: VERDICTS[verdict].version, live_since: since, live_as_of: when };
  }

  return {
    of,
    status() {
      if (!counts) return null;
      const verdicts = {};
      for (const [verdict, { version }] of Object.entries(VERDICTS)) {
        const c = counts[verdict];
        verdicts[verdict] = known() && c?.version === version ? { evidence: c.count ? 'live_observed' : 'test_only', live_count: c.count, verdict_version: version, live_since: c.since } : { evidence: 'unknown', verdict_version: version };
      }
      return { live_scope: service, live_as_of: Math.floor((store ? at : now()) / 1000), verdicts };
    },
    ready,
    refresh: write,
  };
}

export { createVerdictEvidence, VERDICTS };
