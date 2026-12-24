// Has this ever happened for real? Next to each word that src/payment-retry.js says about an earlier payment (a verdict) goes
// how many payments this service said it about before. A word that so far only the tests brought about looks the same as one
// that was seen a hundred times, and a reader can't tell from the answer alone (x402#4774).
//
//   evidence          test_only (this service never found it before; the tests bring it about), live_observed (it did), or
//                     unknown (the count can't be read just now)
//   live_count        of how many payments it was found before this one: 0 with test_only, 1 or more with live_observed, and
//                     never there with unknown
//   live_scope        what is counted: this service, every network and every buyer together, its owner's own purchases too
//   verdict_version   the version of what the word means. A new meaning is a new word: its count starts at 0 again
//   live_since, live_as_of    from when to when was counted, in seconds
//
// A payment counts once for each word. It keeps the count that it got the first time, so the same request asked again hears the
// same, unless more than LAST other payments came in between. An id is known for two weeks at most (src/payment-retry.js), so
// after that a payment doesn't have to be told apart any more and its mark goes, with the next one that is counted.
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
const LAST = 30; // how many payments it remembers for each word
const FORGET_S = 14 * 86_400;
const KEEP_MS = 400 * 86_400_000; // every start of the service makes that new
const TRIES = 5;

// store: src/answer-store.js. Without one this process counts for itself, from its start.
// of(verdict, payment): the fields above; payment: whatever names the payment. Never throws, and takes waitMs at most.
// status(): what is known of every word, for a page that anyone can read; null until it has been read once.
function createVerdictEvidence({ store = null, service, waitMs = 3000, readMs = 5 * 60_000, now = () => Date.now(), log = console } = {}) {
  const name = `verdict-evidence ${service}`;
  const seconds = () => Math.floor(now() / 1000);
  const given = new Map(); // verdict and payment → what of() gave for it
  let own = null; // the counts, when there is no store
  let known = null; // the last that was read: { counts, at }

  const none = (verdict) => ({ version: VERDICTS[verdict].version, count: 0, since: seconds(), last: [] });
  const fresh = () => Object.fromEntries(Object.keys(VERDICTS).map((v) => [v, none(v)]));
  const packed = (counts) => ({ status: 0, headers: {}, body: Buffer.from(JSON.stringify(counts)), until: now() + KEEP_MS });
  const know = (counts) => { known = { counts, at: now() }; return counts; };

  // Changes the counts in one step: when another process wrote in between, again with what is there then.
  async function change(edit) {
    if (!store) { own ??= fresh(); edit(own); return know(own); }
    for (let i = 0; i < TRIES; i++) {
      const found = await store.get(name);
      const counts = found ? JSON.parse(found.body.toString('utf8')) : fresh();
      edit(counts);
      const done = found ? await store.replace(name, (is) => is.body.equals(found.body), packed(counts)) : !(await store.claim(name, packed(counts), { always: true }));
      if (done) return know(counts);
    }
    throw new Error('too many at once');
  }
  // This word's own count, by the meaning it has here. null: a newer version of the service counts it by a newer meaning.
  function countOf(counts, verdict) {
    if (counts[verdict]?.version > VERDICTS[verdict].version) return null;
    if (counts[verdict]?.version !== VERDICTS[verdict].version) counts[verdict] = none(verdict);
    counts[verdict].last = counts[verdict].last.filter(([, , at]) => at > seconds() - FORGET_S);
    return counts[verdict];
  }

  async function look(verdict, payment) {
    const id = crypto.createHash('sha256').update(String(payment)).digest('hex').slice(0, 10);
    let mine = null;
    await change((counts) => {
      const c = countOf(counts, verdict);
      mine = null;
      if (!c) return;
      mine = c.last.find(([was]) => was === id);
      if (!mine) {
        mine = [id, c.count, seconds()];
        c.count += 1;
        c.last = [...c.last, mine].slice(-LAST);
      }
      mine = { before: mine[1], at: mine[2], since: c.since };
    });
    if (!mine) throw new Error(`a newer version counts ${verdict}`);
    return { evidence: mine.before ? 'live_observed' : 'test_only', live_count: mine.before, live_scope: service, verdict_version: VERDICTS[verdict].version, live_since: mine.since, live_as_of: mine.at };
  }

  const start = change((counts) => { for (const verdict of Object.keys(VERDICTS)) countOf(counts, verdict); }).catch((err) => log.warn?.(`[evidence] ${err.message}`));

  return {
    async of(verdict, payment) {
      const key = `${verdict} ${payment}`;
      const had = given.get(key);
      if (had) return had;
      let timer;
      const late = new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('the counts take too long')), waitMs); });
      try {
        const is = await Promise.race([look(verdict, payment), late]);
        given.set(key, is);
        if (given.size > 2000) given.delete(given.keys().next().value);
        return is;
      } catch (err) {
        log.warn?.(`[evidence] ${verdict}: ${err.message}`);
        return { evidence: 'unknown', live_scope: service, verdict_version: VERDICTS[verdict]?.version ?? 0 };
      } finally { clearTimeout(timer); }
    },
    status() {
      if (store && now() - (known?.at ?? 0) > readMs) {
        const at = known?.at ?? null;
        known = known && { ...known, at: now() }; // one at a time
        store.get(name).then((found) => found && know(JSON.parse(found.body.toString('utf8')))).catch(() => { if (known) known.at = at; });
      }
      if (!known) return null;
      const verdicts = {};
      for (const [verdict, { version }] of Object.entries(VERDICTS)) {
        const c = known.counts[verdict];
        verdicts[verdict] = c?.version === version ? { evidence: c.count ? 'live_observed' : 'test_only', live_count: c.count, verdict_version: version, live_since: c.since } : { evidence: 'unknown', verdict_version: version };
      }
      return { live_scope: service, live_as_of: Math.floor(known.at / 1000), verdicts };
    },
    ready: start,
  };
}

export { createVerdictEvidence, VERDICTS };
