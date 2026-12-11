import { test } from "node:test";
import assert from "node:assert/strict";
import express from "express";
import { readFileSync } from "node:fs";
import { securityTxt, securityTxtRoute } from "../src/security-txt.js";

test("security.txt: contact, a future Expires under a year, canonical from the public URL (RFC 9116)", () => {
  const now = new Date("2026-12-11T15:00:00Z");
  const txt = securityTxt("https://presign-guard.fizzl.eu/", now);
  assert.match(txt, /^Contact: mailto:frits@fizzl\.eu$/m);
  assert.match(txt, /^Expires: 2027-06-09T00:00:00\.000Z$/m);
  assert.match(txt, /^Canonical: https:\/\/presign-guard\.fizzl\.eu\/\.well-known\/security\.txt$/m);
});

test("security.txt is served as text/plain at both paths, and server.js mounts it before the paywall", async () => {
  const app = express();
  for (const p of ["/.well-known/security.txt", "/security.txt"]) app.get(p, securityTxtRoute("https://presign-guard.test"));
  const server = await new Promise((resolve) => { const s = app.listen(0, () => resolve(s)); });
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    for (const p of ["/.well-known/security.txt", "/security.txt"]) {
      const res = await fetch(`${base}${p}`);
      assert.equal(res.status, 200, p);
      assert.match(res.headers.get("content-type"), /^text\/plain/, p);
      assert.match(await res.text(), /^Canonical: https:\/\/presign-guard\.test\/\.well-known\/security\.txt$/m, p);
    }
  } finally {
    server.close();
  }
  const src = readFileSync(new URL("../server.js", import.meta.url), "utf8");
  assert.ok(src.indexOf("securityTxtRoute(PUBLIC_URL)") > 0 && src.indexOf("securityTxtRoute(PUBLIC_URL)") < src.indexOf("const paywall ="));
});
