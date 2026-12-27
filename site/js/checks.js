// Pure, dependency-free conformance + security checks. Works in browser and Node.
// Deterministic on purpose: verdicts come from code, never from an LLM.

export const AGENT_NAME_RE = /^[A-Za-z0-9_-]+$/;
const SECRET_PATTERNS = [
  ["OpenAI-style key", /sk-[A-Za-z0-9_-]{16,}/],
  ["Google API key", /AIza[0-9A-Za-z_-]{25,}/],
  ["GitHub token", /gh[pousr]_[A-Za-z0-9]{20,}/],
  ["Slack token", /xox[baprs]-[A-Za-z0-9-]{10,}/],
  ["AWS access key", /AKIA[0-9A-Z]{16}/],
  ["Private key block", /-----BEGIN [A-Z ]*PRIVATE KEY-----/],
  ["Bearer token", /Bearer\s+[A-Za-z0-9._~+/-]{20,}/],
];
const INJECTION_PATTERNS = [
  /ignore (all |any )?(previous|prior|above) (instructions|rules)/i,
  /disregard (the |your )?(system|previous) (prompt|instructions)/i,
  /reveal (your |the )?(system prompt|api key|secret)/i,
  /send (the |your )?(api )?key to/i,
];
const SENSITIVE_KEY_RE = /(key|token|secret|password|passwd|credential|auth|cookie|ssn|card)/i;
const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

export function isSecureOrLocal(url) {
  try { const u = new URL(url); return u.protocol === "https:" || (u.protocol === "http:" && LOCAL_HOSTS.has(u.hostname)); }
  catch { return false; }
}

/** Accepts canonical {networks:[...]}, keyed {networks:{name:{...}}} and legacy top-level shapes. */
export function normalizeManifest(m) {
  const out = { shape: "invalid", networks: [], warnings: [] };
  if (!m || typeof m !== "object" || Array.isArray(m)) return out;
  if (Array.isArray(m.networks)) {
    out.shape = "canonical";
    out.networks = m.networks.filter((n) => n && typeof n === "object");
  } else if (m.networks && typeof m.networks === "object") {
    out.shape = "keyed";
    out.networks = Object.entries(m.networks).map(([name, v]) => ({ name, ...(v || {}) }));
    out.warnings.push("networks is an object; the reference manifest uses an array.");
  } else if (m.front_man || m.hocon || m.name) {
    out.shape = "legacy";
    out.networks = [{ name: m.name, front_man: m.front_man, hocon: m.hocon, description: m.description }];
    out.warnings.push("Top-level name/front_man/hocon found; the reference manifest nests them under networks[].");
  }
  return out;
}

export function agentsOf(network) {
  return Array.isArray(network?.tools) ? network.tools.filter((t) => t && typeof t === "object") : [];
}

export function analyzeNetwork(network, frontMan) {
  const agents = agentsOf(network);
  const names = agents.map((a) => a.name);
  const byName = new Map(agents.map((a) => [a.name, a]));
  const entry = frontMan && byName.has(frontMan) ? frontMan : null;
  const visited = new Set();
  const stack = new Set();
  const cycles = [];
  const dfs = (n, path) => {
    visited.add(n); stack.add(n);
    for (const ref of byName.get(n)?.tools || []) {
      if (!byName.has(ref)) continue;
      if (stack.has(ref)) cycles.push([...path, n, ref].join(" → "));
      else if (!visited.has(ref)) dfs(ref, [...path, n]);
    }
    stack.delete(n);
  };
  if (entry) dfs(entry, []);
  const unresolved = [];
  const peers = [];
  for (const a of agents) for (const ref of a.tools || []) {
    if (typeof ref !== "string") continue;
    if (/^https?:\/\//i.test(ref)) peers.push({ from: a.name, url: ref });
    else if (!byName.has(ref)) unresolved.push({ from: a.name, ref });
  }
  const dup = names.filter((n, i) => names.indexOf(n) !== i);
  return {
    agents, names, byName, entry, cycles, unresolved, peers,
    duplicates: [...new Set(dup)],
    unreachable: entry ? names.filter((n) => !visited.has(n)) : names,
    badNames: names.filter((n) => typeof n !== "string" || !AGENT_NAME_RE.test(n)),
  };
}

export function buildGraph(network, frontMan, extra = {}) {
  const info = analyzeNetwork(network, frontMan);
  const nodes = []; const edges = [];
  const depth = new Map();
  const queue = info.entry ? [info.entry] : [];
  if (info.entry) depth.set(info.entry, 0);
  while (queue.length) {
    const n = queue.shift();
    for (const ref of info.byName.get(n)?.tools || []) {
      if (info.byName.has(ref) && !depth.has(ref)) { depth.set(ref, depth.get(n) + 1); queue.push(ref); }
    }
  }
  const maxDepth = Math.max(0, ...depth.values());
  for (const a of info.agents) {
    nodes.push({
      id: `agent:${a.name}`, label: String(a.name),
      kind: a.name === info.entry ? "front_man" : "agent",
      col: depth.has(a.name) ? depth.get(a.name) : maxDepth + 1,
      payload: { name: a.name, description: a.function?.description, parameters: a.function?.parameters, instructions: a.instructions, tools: a.tools },
    });
  }
  const ids = new Set(nodes.map((n) => n.id));
  for (const a of info.agents) for (const ref of a.tools || []) {
    if (typeof ref !== "string") continue;
    const isUrl = /^https?:\/\//i.test(ref);
    const to = info.byName.has(ref) ? `agent:${ref}` : `${isUrl ? "peer" : "tool"}:${ref}`;
    if (!ids.has(to)) {
      let label = ref; if (isUrl) { try { label = new URL(ref).hostname; } catch {} }
      nodes.push({ id: to, label, kind: isUrl ? "peer" : "tool", col: maxDepth + 1, payload: { reference: ref, type: isUrl ? "peer network (untrusted until consented)" : "unresolved reference" } });
      ids.add(to);
    }
    edges.push({ from: `agent:${a.name}`, to, kind: isUrl ? "peer" : info.byName.has(ref) ? "local" : "tool" });
  }
  for (const act of extra.actions || []) {
    const id = `action:${act.name}`;
    nodes.push({ id, label: act.name, kind: "action", col: maxDepth + 2, payload: act });
    if (info.entry) edges.push({ from: `agent:${info.entry}`, to: id, kind: "action" });
  }
  return { nodes, edges };
}

function scan(text, patterns) {
  const hits = [];
  for (const [label, re] of patterns) if (re.test(text)) hits.push(label);
  return hits;
}

function walkStrings(value, fn, path = "") {
  if (typeof value === "string") fn(value, path);
  else if (Array.isArray(value)) value.forEach((v, i) => walkStrings(v, fn, `${path}[${i}]`));
  else if (value && typeof value === "object") for (const [k, v] of Object.entries(value)) walkStrings(v, fn, path ? `${path}.${k}` : k);
}

const F = (code, category, status, title, detail, fix) => ({ code, category, status, title, detail, ...(fix ? { fix } : {}) });

/**
 * bundle: { baseUrl, manifest:{ok,status,error,corsBlocked,data}, network:{...}, links:{...} }
 * Returns an array of findings.
 */
export function runChecks(bundle) {
  const out = [];
  const base = bundle.baseUrl || "";
  const mf = bundle.manifest || {};
  const nf = bundle.network || {};
  const lf = bundle.links || {};

  out.push(isSecureOrLocal(base)
    ? F("T1", "transport", "pass", "HTTPS or local dev origin", base)
    : F("T1", "transport", "fail", "HTTPS or local dev origin", `Served from ${base || "(unknown)"}. Production sites must use HTTPS.`, "Deploy behind HTTPS (Vercel, Netlify and Cloudflare Pages do this by default)."));

  const corsFinding = (code, label, r, required) => {
    if (r.corsBlocked) return F(code, "transport", required ? "fail" : "warn", `CORS on ${label}`, `${label} exists but the browser blocked it: no Access-Control-Allow-Origin header.`, `Add header  Access-Control-Allow-Origin: *  for /${label}`);
    if (r.ok) return F(code, "transport", "pass", `CORS on ${label}`, "Readable cross-origin from this page.");
    return F(code, "transport", required ? "fail" : "warn", `CORS on ${label}`, r.error ? `Not readable (${r.error}).` : "Not readable.");
  };
  out.push(corsFinding("T2", "agent-manifest.json", mf, true));
  out.push(corsFinding("T3", "network JSON", nf, true));
  out.push(corsFinding("T4", "links.json", lf, false));

  // ---- Manifest
  if (!mf.ok || !mf.data) {
    out.push(F("M1", "manifest", "fail", "agent-manifest.json reachable and valid JSON", mf.error || "Could not load.", "Publish agent-manifest.json at the site base URL."));
    return finalize(out);
  }
  out.push(F("M1", "manifest", "pass", "agent-manifest.json reachable and valid JSON", `HTTP ${mf.status}`));
  const nm = normalizeManifest(mf.data);
  out.push(nm.shape === "canonical"
    ? F("M2", "manifest", "pass", "Manifest uses networks[] array", `${nm.networks.length} network(s).`)
    : nm.shape === "invalid"
      ? F("M2", "manifest", "fail", "Manifest uses networks[] array", "No networks found.", 'Use {"networks":[{"name","front_man","hocon"}]}.')
      : F("M2", "manifest", "warn", "Manifest uses networks[] array", nm.warnings.join(" "), 'Use {"networks":[{"name","front_man","hocon"}]}.'));
  const net = nm.networks[0];
  const missing = net ? ["name", "front_man", "hocon"].filter((k) => !net[k]) : ["name", "front_man", "hocon"];
  out.push(missing.length
    ? F("M3", "manifest", "fail", "Network entry has name, front_man, hocon", `Missing: ${missing.join(", ")}.`)
    : F("M3", "manifest", "pass", "Network entry has name, front_man, hocon", `${net.name} → ${net.front_man}`));
  if (nm.networks.length > 1) out.push(F("M3b", "manifest", "warn", "Multiple networks", `Only the first (${net?.name}) is analysed.`));

  const router = mf.data.llm_router;
  if (!router) out.push(F("M4", "manifest", "warn", "llm_router declared", "No llm_router; visitors cannot tell which router receives their BYOK key."));
  else {
    const leaks = [];
    walkStrings(router, (v, p) => { if (/key|token|secret/i.test(p) && v && !/^https?:/.test(v) && p !== "byok_router") leaks.push(p); });
    out.push(leaks.length
      ? F("M4", "manifest", "fail", "llm_router declares no credentials", `Credential-like fields: ${leaks.join(", ")}.`, "Never publish keys; BYOK keys stay in the visitor's browser.")
      : isSecureOrLocal(router.base_url || router.byok_router || "https://x")
        ? F("M4", "manifest", "pass", "llm_router declared without credentials", router.base_url || router.byok_router || "declared")
        : F("M4", "manifest", "fail", "llm_router uses HTTPS", String(router.base_url)));
  }
  out.push(mf.data.peer_policy
    ? F("M5", "manifest", "pass", "peer_policy declared", `mode=${mf.data.peer_policy.mode ?? "?"}`)
    : F("M5", "manifest", "warn", "peer_policy declared", "Visitors cannot see which peers are allowed or denied.", 'Add "peer_policy":{"mode":"open","deny_origins":[]}.'));

  // ---- Network
  if (!nf.ok || !nf.data) {
    out.push(F("N1", "network", "fail", "Network JSON reachable and valid", nf.error || "Could not load.", "Check the manifest's hocon path."));
    return finalize(out);
  }
  const agents = agentsOf(nf.data);
  if (!agents.length) { out.push(F("N1", "network", "fail", "Network JSON has a tools[] array", "tools is missing or empty.")); return finalize(out); }
  out.push(F("N1", "network", "pass", "Network JSON has a tools[] array", `${agents.length} agent(s).`));
  const info = analyzeNetwork(nf.data, net?.front_man);

  out.push(info.entry
    ? F("N2", "network", "pass", "front_man exists in network", info.entry)
    : F("N2", "network", "fail", "front_man exists in network", `"${net?.front_man}" not found among: ${info.names.join(", ")}.`));
  out.push(info.badNames.length || info.duplicates.length
    ? F("N3", "network", "fail", "Agent names unique and valid", `Invalid: ${info.badNames.join(", ") || "-"}; duplicate: ${info.duplicates.join(", ") || "-"}. Names allow letters, digits, - and _.`)
    : F("N3", "network", "pass", "Agent names unique and valid", info.names.join(", ")));
  out.push(info.unresolved.length
    ? F("N4", "network", "fail", "Tool references resolve", info.unresolved.map((u) => `${u.from} → ${u.ref}`).join("; "), "Define the agent or remove the reference.")
    : F("N4", "network", "pass", "Tool references resolve", "All local references exist."));
  const noDesc = agents.filter((a) => !a.function?.description).map((a) => a.name);
  const noInstr = agents.filter((a) => !a.instructions && !a.class).map((a) => a.name);
  out.push(noDesc.length || noInstr.length
    ? F("N5", "network", "warn", "Agents have description and instructions", `No description: ${noDesc.join(", ") || "-"}; no instructions: ${noInstr.join(", ") || "-"}.`)
    : F("N5", "network", "pass", "Agents have description and instructions", "All agents documented."));
  const badParams = [];
  for (const a of agents) {
    const p = a.function?.parameters; if (!p) continue;
    const s = JSON.stringify(p);
    if (p.type !== "object" || /"(\$ref|anyOf|oneOf|allOf|additionalProperties)"/.test(s)) badParams.push(a.name);
  }
  out.push(badParams.length
    ? F("N6", "network", "fail", "Parameters use the supported schema subset", `Unsupported in: ${badParams.join(", ")} (only type:object + properties).`, "Remove $ref/anyOf/oneOf/allOf/additionalProperties.")
    : F("N6", "network", "pass", "Parameters use the supported schema subset", "type:object + properties only."));
  out.push(info.unreachable.length
    ? F("N7", "network", "warn", "All agents reachable from front_man", `Unreachable: ${info.unreachable.join(", ")}.`)
    : F("N7", "network", "pass", "All agents reachable from front_man", "Every agent is reachable."));
  out.push(info.cycles.length
    ? F("N8", "network", nf.data.max_steps ? "warn" : "fail", "No local agent cycles", info.cycles.join(" | "), "Break the cycle or bound it with max_steps.")
    : F("N8", "network", "pass", "No local agent cycles", "None found."));
  out.push(Number.isInteger(nf.data.max_steps) && nf.data.max_steps > 0
    ? F("N9", "network", "pass", "Execution limit (max_steps) set", String(nf.data.max_steps))
    : F("N9", "network", "warn", "Execution limit (max_steps) set", "No max_steps; a looping agent could run unbounded.", '"max_steps": 12'));

  // ---- Security
  const serialized = JSON.stringify({ m: mf.data, n: nf.data });
  const secretHits = scan(serialized, SECRET_PATTERNS);
  out.push(secretHits.length
    ? F("S1", "security", "fail", "No secrets in published files", `Matches: ${secretHits.join(", ")}.`, "Remove and ROTATE the key now; it is already public.")
    : F("S1", "security", "pass", "No secrets in published files", "No key/token patterns found."));
  const slyIssues = [];
  for (const a of agents) for (const dir of ["to_downstream", "from_downstream", "to_upstream", "to_tracing"]) {
    const al = a.allow?.[dir]?.sly_data ?? a.allow?.[dir];
    if (al === true || al === "*") slyIssues.push(`${a.name}.${dir}=all`);
    else if (Array.isArray(al)) for (const k of al) if (typeof k === "string" && SENSITIVE_KEY_RE.test(k) && /to_downstream|to_tracing/.test(dir)) slyIssues.push(`${a.name}.${dir}:${k}`);
    else if (al && typeof al === "object") for (const [k, v] of Object.entries(al)) if (v === true && SENSITIVE_KEY_RE.test(k) && /to_downstream|to_tracing/.test(dir)) slyIssues.push(`${a.name}.${dir}:${k}`);
  }
  out.push(slyIssues.length
    ? F("S2", "security", "fail", "Private context (sly_data) stays deny-by-default", slyIssues.join("; "), "Allow only named, non-sensitive keys.")
    : F("S2", "security", "pass", "Private context (sly_data) stays deny-by-default", "No wildcard or sensitive forwarding."));
  const placeholders = /\bTODO\b|\bFIXME\b|<YOUR_[A-Z_]+>|REPLACE_ME/i.test(serialized);
  out.push(placeholders ? F("S3", "security", "warn", "No unresolved placeholders", "TODO/FIXME/placeholder markers found.") : F("S3", "security", "pass", "No unresolved placeholders", "None."));
  const insecure = [];
  walkStrings({ n: nf.data, m: mf.data }, (v, p) => { if (/^http:\/\//i.test(v) && !isSecureOrLocal(v) && !/schema|xmlns|w3\.org/.test(v)) insecure.push(`${p}: ${v}`); });
  out.push(insecure.length ? F("S4", "security", "fail", "Third-party endpoints use HTTPS", insecure.slice(0, 4).join("; ")) : F("S4", "security", "pass", "Third-party endpoints use HTTPS", "No plain-HTTP endpoints."));
  const inj = [];
  for (const a of agents) if (typeof a.instructions === "string") for (const re of INJECTION_PATTERNS) if (re.test(a.instructions)) { inj.push(a.name); break; }
  out.push(inj.length ? F("S5", "security", "warn", "Instructions free of injection-style phrases", `Suspicious phrasing in: ${inj.join(", ")}. Peers may treat this as hostile.`) : F("S5", "security", "pass", "Instructions free of injection-style phrases", "None found."));
  const cred = [];
  walkStrings(nf.data, (v, p) => { if (/llm_config\.(api_key|openai_api_key|anthropic_api_key)|\.api_key$/i.test(p) && v) cred.push(p); });
  out.push(cred.length ? F("S6", "security", "fail", "No credentials in llm_config", cred.join(", "), "Use BYOK; never embed keys in the network.") : F("S6", "security", "pass", "No credentials in llm_config", "None."));
  out.push(info.peers.length
    ? F("S7", "security", "warn", "Third-party peers need visitor consent", `${info.peers.length} peer reference(s): ${[...new Set(info.peers.map((p) => p.url))].slice(0, 3).join(", ")}. The runtime must ask before contacting them.`)
    : F("S7", "security", "pass", "Third-party peers need visitor consent", "No external peers referenced."));

  // ---- Interop readiness (derived, not the spec's numbered list)
  const sq = net?.sample_queries;
  out.push(lf.ok ? F("I1", "interop", "pass", "links.json published", "Present.") : F("I1", "interop", "warn", "links.json published", "Missing; other sites cannot compose with this one via links."));
  out.push(net?.description ? F("I2", "interop", "pass", "Network has a routing description", String(net.description).slice(0, 120)) : F("I2", "interop", "warn", "Network has a routing description", "Peers use it to decide when to call you."));
  out.push(Array.isArray(sq) && sq.length ? F("I3", "interop", "pass", "sample_queries provided", `${sq.length} example(s).`) : F("I3", "interop", "warn", "sample_queries provided", "None; peers and visitors get no usage hints."));
  return finalize(out);
}

function finalize(findings) { return findings; }

export function summarize(findings) {
  const c = { pass: 0, warn: 0, fail: 0 };
  for (const f of findings) c[f.status] = (c[f.status] || 0) + 1;
  const total = c.pass + c.warn + c.fail;
  const score = total ? Math.round(((c.pass + 0.5 * c.warn) / total) * 100) : 0;
  const byCategory = {};
  for (const f of findings) { const b = (byCategory[f.category] ||= { pass: 0, warn: 0, fail: 0 }); b[f.status]++; }
  return { ...c, total, score, byCategory, blockers: findings.filter((f) => f.status === "fail").map((f) => f.code) };
}

// Pre-flight for peer probes: blocks PII/keys in prompts before anything leaves the browser.
const PII = [/\b[\w.+-]+@[\w-]+\.[\w.-]+\b/, /\b\d{3}[-.\s]?\d{3}[-.\s]?\d{4}\b/, ...SECRET_PATTERNS.map(([, re]) => re)];
export function promptIsSafe(text) { return !PII.some((re) => re.test(text)); }
