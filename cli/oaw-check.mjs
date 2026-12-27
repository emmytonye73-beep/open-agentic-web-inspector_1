#!/usr/bin/env node
// oaw-check: run the Open Agentic Web Inspector checks from a terminal or CI.
//   oaw-check https://site.example/            check a live site (CORS verified via Origin header)
//   oaw-check ./dist                           check a local build folder (transport/CORS checks skipped)
// Options: --json  --fail-on fail|warn|never (default fail)  --badge out.svg  --min-score N
import fs from "node:fs";
import path from "node:path";
import { runChecks, summarize, normalizeManifest } from "../site/js/checks.js";

const ORIGIN = "https://oaw-check.invalid";
const argv = process.argv.slice(2);
const flag = (n, d) => { const i = argv.indexOf(n); return i < 0 ? d : argv[i + 1]; };
const has = (n) => argv.includes(n);
const target = argv.find((a, i) => !a.startsWith("--") && !["--fail-on", "--badge", "--min-score"].includes(argv[i - 1]));

if (!target || has("--help")) {
  console.log("Usage: oaw-check <url|folder> [--json] [--fail-on fail|warn|never] [--min-score N] [--badge out.svg]");
  process.exit(target ? 0 : 2);
}

async function fetchJson(url) {
  try {
    const res = await fetch(url, { headers: { Origin: ORIGIN }, redirect: "follow", signal: AbortSignal.timeout(15000) });
    if (!res.ok) return { ok: false, status: res.status, error: `HTTP ${res.status}` };
    const acao = res.headers.get("access-control-allow-origin");
    const data = await res.json().catch(() => null);
    if (data === null) return { ok: false, status: res.status, error: "Response is not valid JSON" };
    if (acao !== "*" && acao !== ORIGIN) return { ok: false, status: res.status, corsBlocked: true, error: "No Access-Control-Allow-Origin header", data };
    return { ok: true, status: res.status, data };
  } catch (e) { return { ok: false, status: 0, error: `Unreachable (${e.cause?.code || e.message})` }; }
}
const readJson = (file) => {
  try { return { ok: true, status: 200, data: JSON.parse(fs.readFileSync(file, "utf8")) }; }
  catch (e) { return { ok: false, error: e.code === "ENOENT" ? "File not found" : e.message }; }
};

let bundle, local = false;
if (/^https?:\/\//i.test(target)) {
  const base = new URL(target.endsWith("/") ? target : target.replace(/(agent-manifest\.json|index\.html)$/, "") + (target.endsWith("/") ? "" : "/")).href;
  const manifest = await fetchJson(`${base}agent-manifest.json`);
  const net = manifest.data ? normalizeManifest(manifest.data).networks[0] : null;
  const network = net?.hocon ? await fetchJson(new URL(net.hocon, base).href) : { ok: false, error: "Manifest names no hocon/network file" };
  const links = await fetchJson(`${base}links.json`);
  bundle = { baseUrl: base, manifest, network, links };
} else {
  local = true;
  const dir = path.resolve(target);
  const manifest = readJson(path.join(dir, "agent-manifest.json"));
  const net = manifest.ok ? normalizeManifest(manifest.data).networks[0] : null;
  const network = net?.hocon ? readJson(path.resolve(dir, net.hocon)) : { ok: false, error: "Manifest names no hocon/network file" };
  bundle = { baseUrl: "http://localhost/", manifest, network, links: readJson(path.join(dir, "links.json")) };
}

let findings = runChecks(bundle);
if (local) findings = findings.filter((f) => !["T1", "T2", "T3", "T4"].includes(f.code));
const sum = summarize(findings);

if (has("--json")) console.log(JSON.stringify({ target, summary: sum, findings }, null, 2));
else {
  const icon = { pass: "PASS", warn: "WARN", fail: "FAIL" };
  console.log(`Open Agentic Web check: ${target}${local ? "  (local folder: transport/CORS skipped)" : ""}\n`);
  for (const f of findings) {
    if (f.status === "pass" && !has("--verbose")) continue;
    console.log(`${icon[f.status]}  ${f.code.padEnd(4)} ${f.title}\n        ${f.detail}${f.fix ? `\n        fix: ${f.fix}` : ""}`);
  }
  console.log(`\nScore ${sum.score}/100 · ${sum.pass} pass · ${sum.warn} warn · ${sum.fail} fail${has("--verbose") ? "" : "   (use --verbose to list passes)"}`);
}

const badgeOut = flag("--badge");
if (badgeOut) {
  const color = sum.fail ? "#e05d44" : sum.warn ? "#dfb317" : "#4c1";
  const label = "agentic web", value = `${sum.score}/100`;
  const lw = label.length * 6.2 + 14, vw = value.length * 6.8 + 14;
  fs.writeFileSync(badgeOut, `<svg xmlns="http://www.w3.org/2000/svg" width="${lw + vw}" height="20" role="img" aria-label="${label}: ${value}"><rect width="${lw}" height="20" fill="#555"/><rect x="${lw}" width="${vw}" height="20" fill="${color}"/><g fill="#fff" font-family="Verdana,sans-serif" font-size="11" text-anchor="middle"><text x="${lw / 2}" y="14">${label}</text><text x="${lw + vw / 2}" y="14">${value}</text></g></svg>\n`);
}

const failOn = flag("--fail-on", "fail"), min = Number(flag("--min-score", 0));
let code = 0;
if (failOn !== "never" && (sum.fail || (failOn === "warn" && sum.warn))) code = 1;
if (sum.score < min) code = 1;
process.exit(code);
