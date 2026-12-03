// Rebuilds worker.js: puts admin.html into the ADMIN_HTML string at the bottom.
// Usage: node build.js     (edit admin.html, then run this, then paste worker.js in Cloudflare)
const fs = require("fs");
const html = fs.readFileSync(__dirname + "/admin.html", "utf8");
if (html.includes("`") || html.includes("${")) throw new Error("admin.html must not contain a backtick or dollar-brace");
let w = fs.readFileSync(__dirname + "/worker.js", "utf8");
// SITE_GEN: the invite page (invite.html) and the About / Privacy / Terms pages (pages/*.html) are embedded as strings
const rd = (f) => fs.readFileSync(__dirname + "/" + f, "utf8");
const pages = {};
for (const n of ["about", "privacy", "terms"]) {
  const t = rd("pages/" + n + ".html"), m = t.match(/^<!--title: (.*?)-->\s*/);
  pages[n] = { title: m ? m[1] : n, body: t.replace(/^<!--title: .*?-->\s*/, "").trim() };
}
const gen = "// <SITE_GEN>\nconst INVITE_TPL = " + JSON.stringify(rd("invite.html")) + ";\nconst SITE = " + JSON.stringify({ layout: rd("pages/layout.html"), pages }) + ";\n// </SITE_GEN>";
const g0 = w.indexOf("// <SITE_GEN>"), g1 = w.indexOf("// </SITE_GEN>");
if (g0 < 0 || g1 < 0) throw new Error("SITE_GEN markers not found in worker.js");
w = w.slice(0, g0) + gen + w.slice(g1 + "// </SITE_GEN>".length);
const mark = "// String.raw keeps the backslashes";
const i = w.indexOf(mark);
if (i < 0) throw new Error("marker not found in worker.js");
w = w.slice(0, i) + mark + " of the regular expressions below. No backticks or dollar-brace inside!\nconst ADMIN_HTML = String.raw`" + html.trim() + "`;\n";
fs.writeFileSync(__dirname + "/worker.js", w);
console.log("worker.js rebuilt,", w.length, "bytes");
