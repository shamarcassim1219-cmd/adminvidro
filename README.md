# AdminVidro (Vidro Admin app)

Android app that shows the Vidro license admin panel (`https://<your worker>/admin`) full screen:
Dashboard, Keys, Device log, Free keys (Reset ads), New key, Support (chat, Close & clear), Phone reset.
Everything is the same panel you already use, so when you deploy a new `worker.js` the app shows the new
panel at once - the app never needs a rebuild for panel changes.

## Connect it to Cloudflare (nothing to change on Cloudflare)
1. Open the app. First time it asks for the **Server address**. Type your Worker address, for example
   `https://vidro-license.xxxx.workers.dev` or your own domain `https://xxxx.handloom.online`
   (the same address you open `/admin` on, without `/admin`). Tap **Save**.
2. The panel's login page opens. Type your admin password (the `ADMIN_PASSWORD` Worker secret).
3. To change the address later: long-press the app icon -> **Change server address**
   (or use the button on the error screen).
Optional: set `DEFAULT_SERVER` at the top of `MainActivity.kt` so the box is pre-filled.

## Put it on GitHub and build the APK
1. Create a new GitHub repository called `AdminVidro` and upload this folder (or push it from Termux).
2. Every push to `main` runs **Actions -> Build APK**, which builds the app and makes a Release
   `v<versionName>-<versionCode>` with `AdminVidro-<version>.apk`. Download the APK from Releases and install.
3. For the next release raise `versionCode` / `versionName` in `app/build.gradle.kts` and push.

## Notes
- Password is not saved: close the app and you sign in again (same as closing the browser tab).
- "Export CSV" in Keys saves the file into the phone's Downloads folder. The Photo button in Support works.
- Links to other websites open in the browser, not inside the app.
- Alerts/sound for new support messages work while the app is open (same as the web page). Background
  notifications would need an extra server push feature.
