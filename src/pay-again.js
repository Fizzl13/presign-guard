// For a person who pays in the browser: runs in the page with the pay button, not on the server. The button signs a new
// payment at each click. When the answer to a payment got lost (nobody can say yet whether it went through, or the connection
// broke off), a second click would pay a second time. This stands between the button and the network (it wraps the page's
// fetch, and touches only requests that carry a payment):
//   - each payment gets a payment id (x402's payment-identifier) where the service takes one, so that its answer can be fetched
//     again;
//   - while no whole answer comes, and while the service says to ask again (a 409 with Retry-After), the same request goes again
//     with the same payment, for about three minutes. The same payment can't be charged twice;
//   - the signed payment is kept in the tab (sessionStorage) until an answer came, or a 402: it did not go through. At the next
//     click, also after a reload, that one goes first. When the service can't tell how it ended, or says that it was used, the
//     new payment only goes after the person looked in the wallet and said so.
// Written in x402 Doctor and copied to Presign Guard and Ichimoku Signal. It has to work on its own: no
// imports, and its text goes into an inline script.
function payAgain(window) {
  "use strict";
  var send = window.fetch.bind(window), ID = "payment-identifier", NAME = "fizzl-payment:";
  var FOR_MS = 180000, WAIT_MS = 10000, ANSWER_MS = 95000, LOOK_MS = 600000;
  var BUSY = ["payment_in_use", "payment_id_in_use", "payment_open"];
  var wait = function (ms) { return new Promise(function (done) { window.setTimeout(done, ms); }); };

  // Storage can be off or full: then the payment is kept for as long as the page is open.
  var here = {};
  var store = {
    get: function (key) {
      try { var text = window.sessionStorage.getItem(NAME + key); if (text) return JSON.parse(text); } catch (e) { /* the one below */ }
      return here[key] || null;
    },
    set: function (key, value) { here[key] = value; try { window.sessionStorage.setItem(NAME + key, JSON.stringify(value)); } catch (e) { /* kept above */ } },
    end: function (key) { delete here[key]; try { window.sessionStorage.removeItem(NAME + key); } catch (e) { /* not there */ } },
  };

  // The payment's header with an id in it. What the wallet signed isn't touched: the id stands next to it.
  function named(header) {
    try {
      var bytes = Uint8Array.from(window.atob(header), function (c) { return c.charCodeAt(0); }), payment = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
      if (!payment || payment.x402Version !== 2) return header;
      // Only where the service says that it takes one.
      var all = payment.extensions || {}, own = all[ID], info = (own && own.info) || {};
      if (!own || info.id) return header;
      var random = window.crypto.getRandomValues(new Uint8Array(16)), id = "pay_";
      random.forEach(function (n) { id += (n < 16 ? "0" : "") + n.toString(16); });
      payment.extensions = Object.assign({}, all);
      payment.extensions[ID] = Object.assign({}, own, { info: Object.assign({}, info, { id: id }) });
      var text = "";
      new TextEncoder().encode(JSON.stringify(payment)).forEach(function (n) { text += String.fromCharCode(n); });
      return window.btoa(text);
    } catch (e) { return header; }
  }

  // One line at the top while the page waits.
  var line = null;
  function say(text) {
    var doc = window.document;
    if (!text) { if (line && line.parentNode) line.parentNode.removeChild(line); line = null; return; }
    if (!doc || !doc.body) return;
    if (!line) {
      line = doc.createElement("div");
      line.setAttribute("role", "status");
      line.style.cssText = "position:fixed;left:0;right:0;top:0;z-index:2147483647;padding:14px 16px;text-align:center;background:#061413;color:#f4f8f7;border-bottom:1px solid #61f5c3;font:500 15px/1.4 system-ui,sans-serif";
      doc.body.appendChild(line);
    }
    line.textContent = text;
  }

  // One try: the whole answer, or null. An answer that breaks off halfway is no answer.
  async function once(p) {
    var stop = new window.AbortController(), timer = window.setTimeout(function () { stop.abort(); }, ANSWER_MS);
    try {
      var res = await send(p.url, { method: p.method, headers: Object.assign({}, p.headers, { "PAYMENT-SIGNATURE": p.payment }), body: p.body === null ? undefined : p.body, cache: "no-store", signal: stop.signal });
      var bytes = await res.arrayBuffer(), init = { status: res.status, statusText: res.statusText, headers: res.headers };
      return { status: res.status, ok: res.ok, headers: res.headers, make: function () { return new window.Response(bytes.byteLength ? bytes : null, init); } };
    } catch (e) { return null; } finally { window.clearTimeout(timer); }
  }
  // Sends one payment until something is known: { res, over }, or { res: null } when nothing came. over: this payment is done
  // with, so it needn't be kept. doubt: it was sent before, and nobody said how that ended.
  async function toTheEnd(p, doubt) {
    var until = window.Date.now() + FOR_MS;
    for (;;) {
      var res = await once(p), pause = WAIT_MS;
      if (res) {
        var again = res.headers.get("retry-after"), service = res.headers.get("x-payment-retention") !== null;
        // An answer, or a clear no.
        if (res.ok || res.status === 402) return { res: res, over: true };
        // Used, or nobody knows, and asking again right away won't help. Still being paid: that is a wait, also without its header.
        if (res.status === 409 && !again && BUSY.indexOf((await said(res)).code) < 0) return { res: res, over: false };
        // What the service itself says of the request (it names what it keeps of a payment) comes without a charge. The rest is
        // what stands in front of it: a gateway, a limit.
        if (res.status !== 409 && (service || (!doubt && res.status < 502))) return { res: res, over: !doubt };
        pause = Math.min(30, Math.max(2, Number(again) || 10)) * 1000;
      }
      doubt = true;
      if (window.Date.now() + pause > until) return { res: null, over: false };
      say("Waiting to hear whether your payment went through. Please don't pay again.");
      await wait(pause);
    }
  }
  async function said(res) {
    try { var body = await res.make().json(); return { code: body.code, text: typeof body.error === "string" ? body.error : typeof body.message === "string" ? body.message : "" }; } catch (e) { return { text: "" }; }
  }
  var LATER = " Press the pay button again in ten minutes: your wallet asks for a signature again, but this page first looks at the payment you already sent. If you were charged and get no answer, write to frits@fizzl.eu.";
  var UNKNOWN = "It is still not known whether your payment went through. Please don't pay a second time somewhere else." + LATER;
  // The service's own words, and when to come back while nobody knows.
  var words = function (what) { return what.text ? what.text + (what.code === "payment_unknown" ? LATER : "") : UNKNOWN; };
  var LOOK = "\n\nLook in your wallet before you go on. If the money left, press Cancel and write to frits@fizzl.eu with the transaction.\n\nOnly press OK to pay now with a new payment.";

  // Which purchase it is: the same page and question, on whatever network it is paid (?pay= only chooses the page's network).
  function keyOf(method, url, body) {
    var u = new URL(url, window.location.href);
    u.searchParams.delete("pay");
    return method + " " + u.href + (body === null ? "" : " " + body);
  }

  async function pay(p, key) {
    try {
      var earlier = store.get(key), last, what;
      if (earlier && earlier.payment !== p.payment) {
        last = await toTheEnd(earlier, true);
        what = last.res ? await said(last.res) : { text: "" };
        if (last.res && last.res.ok) { store.end(key); return last.res; }
        if (!last.res || last.res.status === 409) {
          // Nobody knows: the person may, but not while that payment can still go through.
          var unknown = !last.res || what.code === "payment_unknown";
          if (unknown && window.Date.now() - earlier.at < LOOK_MS) throw new Error(words(what));
          say("");
          if (!window.confirm((what.text || "An earlier payment for this was sent, and it is not known whether it went through.") + LOOK)) throw new Error("The new payment was not sent. If the earlier one did not leave your wallet, press the pay button again and choose OK, or open this page in a new tab.");
        } else if (last.res.status !== 402) return last.res; // it can't be sold right now: the new payment stays here, and the earlier one kept
      }
      // Kept before it is sent: a page that is closed in between still knows.
      p.at = window.Date.now();
      store.set(key, p);
      last = await toTheEnd(p, false);
      if (last.over) store.end(key);
      if (!last.res) throw new Error(UNKNOWN);
      if (last.res.status === 409) throw new Error(words(await said(last.res)));
      return last.res;
    } finally { say(""); }
  }

  // Clicks while a payment for the same thing is under way get its answer: one purchase.
  var busy = {};
  window.fetch = async function (input, init) {
    var request = null, payment = null;
    try {
      // A copy: reading a request uses up its body.
      request = new window.Request(input instanceof window.Request ? input.clone() : input, init);
      payment = request.headers.get("payment-signature");
    } catch (e) { /* the page's own fetch says what is wrong */ }
    if (!payment || new URL(request.url).origin !== window.location.origin) return send(input, init);
    var headers = {}, body = request.method === "GET" || request.method === "HEAD" ? null : await request.clone().text();
    request.headers.forEach(function (value, name) { if (name !== "payment-signature") headers[name] = value; });
    var key = keyOf(request.method, request.url, body);
    if (!busy[key]) busy[key] = pay({ url: request.url, method: request.method, headers: headers, body: body, payment: named(payment) }, key).finally(function () { delete busy[key]; });
    return (await busy[key]).make();
  };
}

// The script for in a page the server makes, and as a file for a page of our own (/pay-again.js, before any other script). The
// text above holds no tag, so nothing in it can end the script early.
const PAY_AGAIN_FILE = `(${payAgain.toString()})(window);\n`;
const PAY_AGAIN_SCRIPT = `<script>${PAY_AGAIN_FILE}</script>`;
const servePayAgain = (req, res) => res.set("cache-control", "public, max-age=300").type("text/javascript; charset=utf-8").send(PAY_AGAIN_FILE);

export { payAgain, servePayAgain, PAY_AGAIN_SCRIPT };
