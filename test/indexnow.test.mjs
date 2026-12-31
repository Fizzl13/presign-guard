// IndexNow (src/indexnow.cjs): the pages are submitted once, only on Render, for this host only; llms.txt is in place,
// and the homepage describes itself in JSON-LD.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import indexNow from "../src/indexnow.cjs";

const { INDEXNOW_KEY, pingIndexNow, scheduleIndexNow } = indexNow;
const quiet = { log() {}, warn() {} };
const HOST = "presign-guard.fizzl.eu";

test("pingIndexNow posts host, key, key location and this host's URLs once each", async () => {
  const calls = [];
  const fetchImpl = async (url, init) => { calls.push({ url, body: JSON.parse(init.body) }); return new Response("", { status: 202 }); };
  assert.equal(await pingIndexNow({ host: HOST, urls: [`https://${HOST}/`, `https://${HOST}/`, "https://evil.example/", `https://${HOST}/llms.txt`], fetchImpl, log: quiet }), 202);
  assert.equal(calls[0].url, "https://api.indexnow.org/indexnow");
  assert.deepEqual(calls[0].body, { host: HOST, key: INDEXNOW_KEY, keyLocation: `https://${HOST}/${INDEXNOW_KEY}.txt`, urlList: [`https://${HOST}/`, `https://${HOST}/llms.txt`] });
  assert.equal(await pingIndexNow({ host: HOST, urls: [`https://${HOST}/`], fetchImpl: async () => { throw new Error("down"); }, log: quiet }), null);
});

test("scheduleIndexNow runs only on Render, and INDEXNOW=off turns it off", async () => {
  let pinged = 0;
  const fetchImpl = async () => { pinged += 1; return new Response("", { status: 200 }); };
  assert.equal(scheduleIndexNow({ env: {}, host: HOST, urls: [`https://${HOST}/`], fetchImpl, log: quiet }), null);
  assert.equal(scheduleIndexNow({ env: { RENDER: "true", INDEXNOW: "off" }, host: HOST, urls: [`https://${HOST}/`], fetchImpl, log: quiet }), null);
  assert.ok(scheduleIndexNow({ env: { RENDER: "true" }, host: HOST, urls: [`https://${HOST}/`], delayMs: 5, fetchImpl, log: quiet }));
  await new Promise((r) => setTimeout(r, 50));
  assert.equal(pinged, 1);
});

test("llms.txt follows llmstxt.org: a title, a summary, and the agent links", () => {
  const text = fs.readFileSync(new URL("../public/llms.txt", import.meta.url), "utf8");
  assert.match(text, /^# presign-guard\n\n> /);
  assert.match(text, /https:\/\/presign-guard\.fizzl\.eu\/skill\.md/);
  assert.match(text, /https:\/\/presign-guard\.fizzl\.eu\/openapi\.json/);
});

test("the homepage carries valid JSON-LD with the per-check price", () => {
  const html = fs.readFileSync(new URL("../public/index.html", import.meta.url), "utf8");
  assert.match(html, /<script src="\/pay-again\.js"><\/script>/, "its pay button goes through pay-again.js");
  assert.match(fs.readFileSync(new URL("../server.js", import.meta.url), "utf8"), /app\.get\("\/pay-again\.js", servePayAgain\)/);
  const ld = JSON.parse(html.match(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/)[1]);
  assert.equal(ld["@type"], "WebApplication");
  assert.equal(ld.url, "https://presign-guard.fizzl.eu/");
  assert.equal(ld.offers[0].price, "0.01");
});

test("the homepage FAQ: every question in the FAQPage JSON-LD is on the page, with the same answer", () => {
  const html = fs.readFileSync(new URL("../public/index.html", import.meta.url), "utf8");
  const blocks = [...html.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)].map((m) => JSON.parse(m[1]));
  const faq = blocks.find((b) => b["@type"] === "FAQPage");
  assert.ok(faq.mainEntity.length >= 5);
  const unescape = (s) => s.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");
  const shown = [...html.matchAll(/<details><summary>([^<]*)<\/summary><p>([^<]*)<\/p><\/details>/g)].map((m) => [unescape(m[1]), unescape(m[2])]);
  assert.deepEqual(shown, faq.mainEntity.map((q) => [q.name, q.acceptedAnswer.text]));
});

test("the homepage: every element its script asks for is there, once, and so is every picture and video", () => {
  const html = fs.readFileSync(new URL("../public/index.html", import.meta.url), "utf8");
  const script = html.match(/<script type="module">([\s\S]*?)<\/script>/)[1];
  const ids = [...html.matchAll(/ id="([^"]+)"/g)].map((m) => m[1]);
  assert.equal(new Set(ids).size, ids.length, "no id twice");
  const asked = new Set([...script.matchAll(/\$\('([\w-]+)'\)|querySelectorAll\('#([\w-]+) /g)].map((m) => m[1] || m[2]));
  assert.ok(asked.has("presets"));
  assert.ok(asked.size >= 10);
  for (const id of asked) assert.ok(ids.includes(id), id);
  for (const name of [...html.matchAll(/data-preset="(\w+)"/g)].map((m) => m[1])) assert.match(script, new RegExp(`\\b${name}: \\(\\) =>`), name);
  for (const [, file] of html.matchAll(/(?:src|poster)="\/media\/([^"]+)"/g)) assert.ok(fs.existsSync(new URL(`../public/media/${file}`, import.meta.url)), file);
  // Links elsewhere point at these places on the page.
  for (const id of ["token-card", "screen-card", "injection-card", "approvals-card", "credits-card", "solana-card", "near-card", "answer-card", "signed-card", "sellers-card"]) assert.ok(ids.includes(id), id);
  // The free checks the page calls: the server mounts their routers.
  const server = fs.readFileSync(new URL("../server.js", import.meta.url), "utf8");
  for (const [path, file] of [["/v1/check/quick", "check-quick"], ["/v1/injection/quick", "injection-quick"]]) {
    assert.ok(script.includes(`'${path}'`), path);
    assert.ok(fs.readFileSync(new URL(`../src/${file}.js`, import.meta.url), "utf8").includes(`router.post("${path}"`), path);
    const name = server.match(new RegExp(`import \\{ (\\w+) \\} from "\\./src/${file}\\.js"`))?.[1];
    assert.ok(name && server.includes(`app.use(${name}(`), `${file} is mounted`);
  }
});
