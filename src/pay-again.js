// For a person who pays in the browser: runs in the page with the pay button, not on the server. The button signs a new
// payment at each click. When the answer to a payment got lost (nobody can say yet whether it went through, or the connection
// broke off), a second click would pay a second time. This stands between the button and the network (it wraps the page's
// fetch, and touches only requests that carry a payment):
//   - each payment gets a payment id (x402's payment-identifier), so that its answer can be fetched again;
//   - while the service says that the outcome isn't known (a 409 with Retry-After), and when no answer comes at all, the same
//     request goes again with the same payment, for three minutes. The same payment can't be charged twice;
//   - the signed payment is kept in the tab (sessionStorage) until its end is known. At the next click, also after a reload,
//     that one goes first: only when it did not go through, the new one is sent.
// Written in x402 Doctor and copied to Presign Guard and Ichimoku Signal. It has to work on its own: no
// imports, and its text goes into an inline script.
function payAgain(window) {
  "use strict";
  var send = window.fetch.bind(window), ID = "payment-identifier", NAME = "fizzl-payment:";
  var FOR_MS = 180000, WAIT_MS = 10000, ANSWER_MS = 95000;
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

  async function once(p) {
    var stop = new window.AbortController(), timer = window.setTimeout(function () { stop.abort(); }, ANSWER_MS);
    try {
      return await send(p.url, { method: p.method, headers: Object.assign({}, p.headers, { "PAYMENT-SIGNATURE": p.payment }), body: p.body === null ? undefined : p.body, cache: "no-store", signal: stop.signal });
    } catch (e) { return null; } finally { window.clearTimeout(timer); }
  }
  // Sends one payment until its end is known: the response that says it, or null when it still isn't known. doubt: it was
  // sent before, and nobody said how that ended.
  async function toTheEnd(p, doubt) {
    var until = window.Date.now() + FOR_MS;
    for (;;) {
      var res = await once(p), pause = WAIT_MS;
      // Not an end: no answer at all, a 409 with Retry-After, and what stands in front of the service (502 and up). Once there
      // is doubt, only an answer to the payment itself is one: not a 429, a 403 or a 500.
      if (!res || res.status > 501 || (res.status === 409 && res.headers.get("retry-after"))) doubt = true;
      else if (!doubt || res.ok || [400, 402, 409, 422].indexOf(res.status) >= 0) return res;
      if (res) pause = Math.min(30, Math.max(2, Number(res.headers.get("retry-after")) || 10)) * 1000;
      if (window.Date.now() + pause > until) return null;
      say("Your payment was sent. Waiting to hear whether it went through. Please don't pay again.");
      await wait(pause);
    }
  }
  async function words(res) {
    try { var body = await res.clone().json(); return typeof body.error === "string" ? body.error : typeof body.message === "string" ? body.message : ""; } catch (e) { return ""; }
  }
  var UNKNOWN = "Your payment was sent, but it is still not known whether it went through. Please don't pay a second time somewhere else. Press the pay button again in a few minutes: your wallet asks for a signature again, but this page first looks at the payment you already sent, and only sends the new one if that did not go through. If you were charged and get no answer, write to frits@fizzl.eu.";

  // Which purchase it is: the same page and question, on whatever network it is paid (?pay= only chooses the page's network).
  function keyOf(method, url, body) {
    var u = new URL(url, window.location.href);
    u.searchParams.delete("pay");
    return method + " " + u.href + (body === null ? "" : " " + body);
  }

  async function pay(p, key) {
    try {
      var earlier = store.get(key);
      if (earlier && earlier.payment !== p.payment) {
        var first = await toTheEnd(earlier, true);
        if (!first) throw new Error(UNKNOWN);
        // A 402 is a clear no: that payment did not go through, so the new one may.
        if (first.status !== 402) {
          store.end(key);
          if (first.ok) return first;
          throw new Error((await words(first)) || "Your earlier payment was looked at first, and the service answered " + first.status + ". The new payment was not sent.");
        }
      }
      // Kept before it is sent: a page that is closed in between still knows.
      store.set(key, p);
      var res = await toTheEnd(p, false);
      if (!res) throw new Error(UNKNOWN);
      store.end(key);
      if (res.status === 409) throw new Error((await words(res)) || "The service refused this payment (409).");
      return res;
    } finally { say(""); }
  }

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
    return pay({ url: request.url, method: request.method, headers: headers, body: body, payment: named(payment) }, key);
  };
}

// The script for in a page the server makes, and as a file for a page of our own (/pay-again.js, before any other script). The
// text above holds no tag, so nothing in it can end the script early.
const PAY_AGAIN_FILE = `(${payAgain.toString()})(window);\n`;
const PAY_AGAIN_SCRIPT = `<script>${PAY_AGAIN_FILE}</script>`;
const servePayAgain = (req, res) => res.set("cache-control", "public, max-age=300").type("text/javascript; charset=utf-8").send(PAY_AGAIN_FILE);

export { payAgain, servePayAgain, PAY_AGAIN_SCRIPT };
