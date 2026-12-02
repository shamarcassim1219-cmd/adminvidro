// Makes a NEW signing key pair. Run:  node gen-keys.js
//
// 1) Put the SIGNING_KEY line into the Worker secret  SIGNING_KEY  (Settings -> Variables and secrets).
// 2) Put the PUBLIC_KEY line into License.kt (private const val PUBLIC_KEY = "...") and rebuild the app.
//
// The two must be a pair. If the app says "Could not verify the server answer", they are not.
// Keep the SIGNING_KEY private (never commit it).

const { webcrypto: crypto } = require("node:crypto");

(async () => {
  const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const priv = await crypto.subtle.exportKey("jwk", kp.privateKey);
  const pub = Buffer.from(await crypto.subtle.exportKey("spki", kp.publicKey)).toString("base64");
  console.log("SIGNING_KEY (Worker secret):\n" + JSON.stringify(priv) + "\n");
  console.log("PUBLIC_KEY (License.kt):\n" + pub + "\n");
})();
