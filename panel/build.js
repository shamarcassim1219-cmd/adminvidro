// Rebuilds worker.js: puts admin.html into the ADMIN_HTML string at the bottom.
// Usage: node build.js     (edit admin.html, then run this, then paste worker.js in Cloudflare)
const fs = require("fs");
const html = fs.readFileSync(__dirname + "/admin.html", "utf8");
if (html.includes("`") || html.includes("${")) throw new Error("admin.html must not contain a backtick or dollar-brace");
let w = fs.readFileSync(__dirname + "/worker.js", "utf8");
const mark = "// String.raw keeps the backslashes";
const i = w.indexOf(mark);
if (i < 0) throw new Error("marker not found in worker.js");
w = w.slice(0, i) + mark + " of the regular expressions below. No backticks or dollar-brace inside!\nconst ADMIN_HTML = String.raw`" + html.trim() + "`;\n";
fs.writeFileSync(__dirname + "/worker.js", w);
console.log("worker.js rebuilt,", w.length, "bytes");
