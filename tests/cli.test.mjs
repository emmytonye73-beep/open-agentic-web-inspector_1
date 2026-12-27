import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { spawnSync, execFile } from "node:child_process";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const cli = path.join(root, "cli/oaw-check.mjs");
const site = path.join(root, "site");

function serve({ cors }) {
  return new Promise((resolve) => {
    const s = http.createServer((q, r) => {
      const f = path.join(site, decodeURIComponent(new URL(q.url, "http://x").pathname));
      if (!f.startsWith(site) || !fs.existsSync(f) || fs.statSync(f).isDirectory()) { r.writeHead(404); return r.end(); }
      r.writeHead(200, { "Content-Type": "application/json", ...(cors ? { "Access-Control-Allow-Origin": "*" } : {}) });
      r.end(fs.readFileSync(f));
    }).listen(0, () => resolve(s));
  });
}
const runAsync = (...a) => new Promise((res) => execFile("node", [cli, ...a], { encoding: "utf8" }, (err, stdout) => res({ status: err ? err.code : 0, stdout })));
const run = (...a) => spawnSync("node", [cli, ...a], { encoding: "utf8" });

test("cli: faulty demo folder exits 1, good demo exits 0", () => {
  assert.equal(run(path.join(site, "demo/good")).status, 0);
  const bad = run(path.join(site, "demo/faulty"));
  assert.equal(bad.status, 1); assert.match(bad.stdout, /FAIL\s+S1/);
});

test("cli: --json output is parseable and --min-score gates", () => {
  const out = JSON.parse(run(path.join(site, "demo/faulty"), "--json", "--fail-on", "never").stdout);
  assert.ok(out.summary.fail >= 5); assert.ok(Array.isArray(out.findings));
  assert.equal(run(path.join(site, "demo/good"), "--min-score", "101").status, 1);
});

test("cli: live URL with CORS passes; without CORS reports T2/T3 failures", async () => {
  const ok = await serve({ cors: true }); const no = await serve({ cors: false });
  try {
    assert.equal((await runAsync(`http://localhost:${ok.address().port}/demo/good/`)).status, 0);
    const r = await runAsync(`http://localhost:${no.address().port}/demo/good/`);
    assert.equal(r.status, 1); assert.match(r.stdout, /FAIL\s+T2/);
  } finally { ok.close(); no.close(); }
});

test("cli: writes a badge svg", () => {
  const f = path.join(root, "tests", ".badge.svg");
  run(path.join(site, "demo/good"), "--badge", f);
  assert.match(fs.readFileSync(f, "utf8"), /100\/100/); fs.unlinkSync(f);
});

test("shipped site passes its own checks including demo/good", () => {
  assert.equal(run(site, "--fail-on", "warn").status, 0);
});
