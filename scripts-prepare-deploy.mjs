// Usage: node scripts-prepare-deploy.mjs https://your-site.vercel.app
// Replaces the placeholder origin in the published manifest/link files.
import fs from "node:fs";
const site = (process.argv[2] || "").replace(/\/$/, "");
if (!/^https:\/\/[^/]+$/.test(site)) { console.error("Pass your https origin, e.g. https://agentic-web-inspector.vercel.app"); process.exit(1); }
for (const f of ["site/agent-manifest.json", "site/.well-known/nsdeploy.json", "site/.well-known/nsdeploy-agent.json", "site/links.json"]) {
  if (!fs.existsSync(f)) continue;
  fs.writeFileSync(f, fs.readFileSync(f, "utf8").replaceAll("https://inspector.example.com", site));
  console.log("updated", f);
}

// Open Graph needs absolute URLs in production.
{ const f = "site/index.html"; let h = fs.readFileSync(f, "utf8");
  h = h.replaceAll('content="./og-image.png"', `content="${site}/og-image.png"`);
  if (!h.includes('property="og:url"')) h = h.replace('<meta property="og:type"', `<meta property="og:url" content="${site}/" />\n  <meta property="og:type"`);
  fs.writeFileSync(f, h); console.log("updated", f); }
