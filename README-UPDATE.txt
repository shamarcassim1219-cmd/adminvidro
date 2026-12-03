Vidro admin update (Live chat queue)

Put the files of panel/ into the panel/ folder of the adminvidro repo (replace admin.html and worker.js).
The admin APP (WebView) does not change: it loads the Worker address.
Then paste panel/worker.js into the Cloudflare Worker and press Deploy.

Edit admin.html -> run `node build.js` -> it rebuilds worker.js.
