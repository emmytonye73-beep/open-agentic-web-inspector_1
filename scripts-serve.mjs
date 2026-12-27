// Tiny static server honouring the same CORS rules as vercel.json (for local testing).
import http from "node:http"; import fs from "node:fs"; import path from "node:path";
const root = path.resolve(process.argv[2] || "site"); const port = +process.argv[3] || 8080;
const types = { ".html": "text/html", ".js": "text/javascript", ".mjs": "text/javascript", ".json": "application/json", ".css": "text/css" };
http.createServer((q, r) => {
  let p = decodeURIComponent(new URL(q.url, "http://x").pathname); if (p.endsWith("/")) p += "index.html";
  const f = path.join(root, p); if (!f.startsWith(root) || !fs.existsSync(f) || fs.statSync(f).isDirectory()) { r.writeHead(404); return r.end("nf"); }
  const h = { "Content-Type": types[path.extname(f)] || "application/octet-stream", "Cache-Control": "no-store" };
  if (/\.json$/.test(f) && !process.env.NO_CORS) h["Access-Control-Allow-Origin"] = "*";
  r.writeHead(200, h); fs.createReadStream(f).pipe(r);
}).listen(port, () => console.log("serving", root, port));
