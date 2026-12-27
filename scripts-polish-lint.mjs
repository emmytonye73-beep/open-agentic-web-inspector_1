// Automated checks from the 17-point polish checklist (the ones a script can verify).
import fs from "node:fs";
const html = fs.readFileSync("site/index.html", "utf8");
const css = fs.readFileSync("site/style.css", "utf8");
const js = fs.readFileSync("site/js/app.js", "utf8");
const fails = [];
const need = (ok, msg) => { if (!ok) fails.push(msg); };

// 2 meta tags + preview image
for (const m of ['name="description"', 'name="theme-color"', 'property="og:title"', 'property="og:description"', 'property="og:image"', 'name="twitter:card"']) need(html.includes(m), `2: missing meta ${m}`);
need(fs.existsSync("site/og-image.png"), "2: site/og-image.png missing");
// 7 slashed zeros
need(/slashed-zero/.test(css), "7: slashed-zero not set for code");
// 11 focus ring
need(/:focus-visible\s*\{[^}]*outline:\s*[23]px/.test(css), "11: no visible :focus-visible ring");
need(!/outline:\s*(none|0)\b/.test(css), "11: outline removed somewhere");
// 13 no thin small text: font-size below 0.8rem / 12.8px, or weight <400
for (const m of css.matchAll(/font-size:\s*([\d.]+)(rem|px)/g)) { const px = m[2] === "rem" ? m[1] * 16 : +m[1]; need(px >= 12.8, `13: text smaller than 12.8px (${m[0]})`); }
need(!/font-weight:\s*[1-3]00\b/.test(css), "13: thin font weight used");
// 15 svh not vh
need(!/\b\d+vh\b/.test(css), "15: vh unit used; use svh");
// 16 tinted shadows (no pure black)
need(!/box-shadow:[^;]*(#000\b|rgba\(0,\s*0,\s*0)/.test(css), "16: pure-black shadow");
// 3 motion: reduced-motion guard, only cheap properties animated
need(/prefers-reduced-motion/.test(css), "3: no prefers-reduced-motion guard");
// 12 no sideways scroll risk: table fixed layout
need(/overflow-wrap:\s*anywhere/.test(css), "12: long text can overflow sideways");
// 14 urgency in words
need(/blocker/.test(js), "14: verdict text missing");
// 17 hanging quotes
need(/hanging-punctuation|text-indent:\s*-/.test(css), "17: quotes do not hang");
// 4 neutrals share one hue
need(/--h:\s*\d+/.test(css), "4: no shared hue token");

if (fails.length) { console.error("Polish lint failed:\n- " + fails.join("\n- ")); process.exit(1); }
console.log("Polish lint passed (automatable checklist items).");
