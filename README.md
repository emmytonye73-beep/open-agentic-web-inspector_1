# Open Agentic Web Inspector

A browser tool that audits any **open agentic website**: it fetches the site's `agent-manifest.json` and network JSON, runs 30+ deterministic conformance and security checks, draws the agent graph, and runs consented live probes against peer agents. It is itself an open agentic site (an agent can drive it) and passes its own checks.

**Live:** `https://open-agentic-web-inspector1.vercel.appp` (replace after deploy)

## Problem
Open agentic sites fail quietly: a missing CORS header, a manifest in the wrong shape, an agent referencing a tool that does not exist, or a key pasted into a published file. Nothing tells the author until another site's agent breaks. The Inspector tells you in seconds, with the exact fix.

## What it does
- **Scorecard (30 checks):** transport/CORS, manifest shape, network structure (names, references, cycles, reachability, schema subset, `max_steps`), security (secret patterns, `sly_data` leakage, plain-HTTP endpoints, injection-style instructions, third-party peers) and interop readiness. Every failure includes a fix.
- **Correct CORS diagnosis:** distinguishes "blocked by CORS" from "unreachable" (a failed CORS fetch followed by a succeeding `no-cors` fetch).
- **Agent graph:** front_man, sub-agents, peer networks, and the browser actions the agent can propose.
- **Paste mode + JSON export** for sites you cannot fetch.
- **Inspector agent:** runs on Cognizant's open `nsdeploy` browser runtime. It *proposes* 7 browser actions; you review and confirm each; only the receipt counts. Fetching is a `write`, the live probe is `irreversible`.
- **Consented peer probe:** reads the peer's public files with credentials omitted, then sends one request through *your* router with *your* key. Prompts containing emails, phone numbers or keys are blocked. It is a **simplified single-agent probe** (front_man instructions only; sub-agents/tools are not executed) and is labelled that way in its trace.

## Shared with the community
The same checks ship as a zero-dependency CLI and a GitHub Action, so authors can catch breakage in CI before another site's agent does:
```bash
node cli/oaw-check.mjs https://your-site.example/          # live site (CORS verified with an Origin header)
node cli/oaw-check.mjs ./dist --fail-on warn --badge badge.svg   # build folder + README badge
```
```yaml
- uses: emmytonye73-beep/open-agentic-web-inspector@main
  with: { target: https://your-site.example/, fail-on: fail, min-score: 80 }
```
Exit code is 1 on failures (or below `--min-score`); `--json` gives machine-readable output. Two demo targets (`site/demo/good`, `site/demo/faulty`) are one click away in the UI.

## Design decisions (security)
- Verdicts come from plain code, never an LLM, so findings cannot be hallucinated. Agents only explain and propose.
- All untrusted text (manifests, networks, peer replies) is rendered with `textContent`; tested against HTML injection.
- BYOK key: this tab only (`sessionStorage`), HTTPS router required, never in URLs, manifests, prompts, traces or requests to inspected sites. No keys in any published file (check S1 runs on itself).
- Zero third-party scripts; the sandbox worker is served with a locked-down CSP (`vercel.json`).

## Stack
Static site, zero-dependency ES modules (`site/js`), Cognizant `nsdeploy` runtime (Apache-2.0, `site/runtime`), Node `node:test` tests, Vercel hosting.

## Run locally
```bash
npm run serve          # http://localhost:8080
npm test               # 22 tests (checks + CLI)
```

## Deploy (Vercel)
1. Push this folder to GitHub, import in Vercel, set **Output Directory = `site`** (no build command).
2. `node scripts-prepare-deploy.mjs https://open-agentic-web-inspector1.vercel.appp` and redeploy so the manifest carries your real origin.
3. Open the live site, click **Inspect this site**: expect 0 failures.

## Rebuilding the network / runtime
```bash
python -m nsdeploy open_agentic_web_inspector.hocon --static-bundle --out dist --site-url https://open-agentic-web-inspector1.vercel.appp
```
The runtime also needs its browser bundle (`runtime-build`: `npm install && npm run build`); the built `ts-package/generated/` is already included in `site/runtime/`.

## Honest limits
- The 30 checks are derived from the spec and the reference implementation; the "interop" group is a readiness heuristic, not the spec's numbered list.
- The probe does not execute a peer's sub-agents or tools.

## Licenses
Own code: MIT. `site/runtime/`: Apache-2.0 (Cognizant nsdeploy), see `site/runtime/LICENSE.txt`.
