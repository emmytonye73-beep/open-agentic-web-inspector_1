// Browser actions exposed to the agent via the runtime's ActionRegistry.
// Agents only PROPOSE these; the visitor reviews/confirms in the runtime and only receipts prove results.
import { page } from "./app.js";

const obj = (properties = {}, required = []) => ({ type: "object", properties, ...(required.length ? { required } : {}) });

export const actionDefs = [
  { name: "get_inspector_state", effect: "read", description: "Read what is loaded: target URL, network, front_man, agent count, score and the blocker/warning list.",
    inputSchema: obj(), run: () => page.getState() },
  { name: "fetch_target_bundle", effect: "write", description: "Fetch a target site's agent-manifest.json, network JSON and links.json (read-only GETs, no credentials), run all checks and draw the graph.",
    inputSchema: obj({ url: { type: "string", description: "Base HTTP(S) URL of the target agentic site." } }, ["url"]), run: ({ url }) => page.inspectUrl(url) },
  { name: "run_conformance_audit", effect: "read", description: "Return every finding (code, status, title, detail, fix) for the loaded target.",
    inputSchema: obj(), run: () => ({ findings: page.getFindings() }) },
  { name: "select_graph_node", effect: "read", description: "Highlight a graph node (agent:<name>, peer:<url>, action:<name>) and show its details.",
    inputSchema: obj({ nodeId: { type: "string", description: "Node id such as agent:inspector_frontman." } }, ["nodeId"]), run: ({ nodeId }) => page.selectNode(nodeId) },
  { name: "set_audit_filter", effect: "read", description: "Filter the scorecard by status and optionally category.",
    inputSchema: obj({ severity: { type: "string", enum: ["all", "fail", "warn", "pass"] }, category: { type: "string", enum: ["all", "transport", "manifest", "network", "security", "interop"] } }, ["severity"]),
    run: ({ severity, category }) => page.setFilter(severity, category || "all") },
  { name: "preview_peer_probe", effect: "read", description: "Stage a peer probe and validate it (no PII/keys in prompt, HTTPS, router and key configured). Sends nothing.",
    inputSchema: obj({ targetUrl: { type: "string", description: "Base URL of the peer site." }, testPrompt: { type: "string", description: "Plain-language test prompt without personal data." } }, ["targetUrl", "testPrompt"]),
    run: ({ targetUrl, testPrompt }) => { const r = page.previewProbe(targetUrl, testPrompt); if (r.testPrompt) delete r.testPrompt; return r; } },
  { name: "run_live_peer_probe", effect: "irreversible", timeoutMs: 120000, description: "Contacts the peer origin (reads its manifest/network) and sends one model request through the visitor's own router and key. Simplified single-agent probe.",
    inputSchema: obj({ targetUrl: { type: "string" }, testPrompt: { type: "string" } }, ["targetUrl", "testPrompt"]),
    run: ({ targetUrl, testPrompt }) => page.runProbe(targetUrl, testPrompt, { confirmedByRuntime: true }) },
];

export function registerActions(register) {
  const refs = [];
  for (const { run, ...def } of actionDefs) refs.push(register({ ...def, availability: "local-only", execute: async (args) => run(args || {}) }));
  return refs;
}
