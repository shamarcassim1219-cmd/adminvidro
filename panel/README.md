# Vidro license server (Cloudflare Workers + D1, free, no card)

Single file `worker.js`. Admin panel at `/admin`. App calls `POST /api/activate`.

## Deploy from the Cloudflare dashboard (phone is fine)
1. https://dash.cloudflare.com -> sign up (free).
2. Storage & Databases -> D1 -> Create database `vidro-licenses` -> Console tab -> paste `schema.sql` -> Run.
   (Optional: the Worker now creates / upgrades these tables by itself on first use.)
3. Workers & Pages -> Create -> Start with Hello World -> name `vidro-license` -> Deploy -> Edit code ->
   delete everything, paste `worker.js` -> Deploy.
4. Worker -> Settings -> Bindings -> Add -> D1 database -> variable name `DB` -> pick `vidro-licenses`.
5. Settings -> Variables and secrets -> add 2 secrets: `ADMIN_PASSWORD` and `SIGNING_KEY`
   (values in license-secrets.txt, never commit that file). Deploy again.
6. Open `https://vidro-license.<your-name>.workers.dev/admin`.
7. Put that address in `License.SERVER` (License.kt) and rebuild the app.

## No login with a fresh key? Check these 3 things
1. `License.SERVER` in License.kt = your Worker address (the app now says so if it is still the placeholder).
2. Worker secret `SIGNING_KEY` and `PUBLIC_KEY` in License.kt must be a pair. If the app says
   "Could not verify the server answer", run `node gen-keys.js`, put the SIGNING_KEY into the Worker secret
   and the PUBLIC_KEY into License.kt, rebuild.
3. Worker binding `DB` points at the D1 database. Open `https://<worker>/admin` - if the key list loads, it does.

## How it works
- Key length: from **1 minute** up (minutes, hours or days), or lifetime. The clock starts at first activation.
  Each key has max phones.
- Every answer is signed (ECDSA P-256); the app trusts only answers that verify against the
  public key inside License.kt, so a fake server cannot unlock it.
- App re-checks every 15 minutes (when opened). "Expire now" locks the app at the next check and the
  lock screen says "Key expired". Offline: works up to 3 days after the last good check.
- Phone clock rollback is ignored.

## Phone reset / new phone (recovery code)
A reset changes the phone's ID, so the old registration no longer matches and the key says
"linked to another phone".
1. In the app tap **Send to support** (or **Copy message**). It contains the key and the phone ID.
   Set `License.SUPPORT_WHATSAPP` to your number to open WhatsApp directly.
2. In the admin panel paste the message into **Support** -> Find customer -> **Create recovery code**.
3. Send the code (REC-XXXX-XXXX) back. The customer pastes it in the app box and taps Activate.
   Works once, valid 48 hours, frees one phone slot. It does not revive a key you expired.
(Quick alternative: press **Reset phones** on the key and ask the customer to Activate again.)

## Support chat (in-app support page)
The app opens a Support page after 3 failed tries (or from "Contact support" on the lock screen). The customer picks a problem
and the key, Device ID, phone model and last error are sent automatically. Requests show in the admin panel under **Support inbox**
(number on the tab, sound while the page is open). **Authorize this phone** approves the new phone and tells the customer.
Optional phone alert: add 2 Worker secrets `TELEGRAM_BOT_TOKEN` (from @BotFather) and `TELEGRAM_CHAT_ID`.
Support is a chat: the customer and you can write several messages, the customer can attach photos (shrunk to ~300 KB by the app,
stored in D1) and can close the request. In the admin panel use **Send reply**, **Close**, **Reopen**.
The app re-checks the key every 2 minutes while it is open (and each time you open it), so **Expire now** / **Reset phones** lock the phone within about 2 minutes.

## Admin panel v2.2 (desktop + phone)
Open `/admin`. Left menu on a PC (bottom tabs on a phone), dark / light switch.
- **Dashboard**: totals, keys ending in 24 hours, phones online now, recent phone activity, and **Quick key** (one tap makes a key and copies it; includes a 1-minute test key).
- **Keys**: search (press `/`), filters, sort, tick many keys for **bulk** Expire / Restore / Add time / Reset phones / Delete, **Export CSV**.
  Click a key (or **Manage**) to open the side panel: edit note and phones allowed, add time (from 5 minutes), recovery code, sign out single phones, copy a ready customer message.
- **New key**: presets from 1 min, minutes / hours / days / lifetime, up to 50 keys at once, copy customer message.
- **Support**: inbox on the left, chat on the right, one-tap quick replies, Authorize this phone, Ctrl+Enter sends.
- **Phone reset**: same tool as before.

To change the panel: edit `admin.html`, run `node build.js` (puts it into `worker.js`), paste `worker.js` into Cloudflare again.
A 1-minute key locks the app within about 30 seconds after the minute ends (the app checks its clock every 30 s).

## v3 changes
- Admin: compact new look (teal) and a **Photo** button in the support reply box. The photo is shrunk in the browser and shown inside the app's Support chat.
- Worker: `treply` accepts `image`; new `POST /api/support/image` (device + message id) returns one photo of that phone's chat. Paste the new `worker.js` into Cloudflare again.
- App: smaller buttons / text, teal accent, photos in the Support chat (tap to open full size).


## Device / key login history (new update)
- The Android app sends its app-scoped device ID and the phone manufacturer/model when the user taps Activate.
- The Worker records successful sign-ins and blocked attempts for known keys in the `device_events` D1 table.
- The admin panel has a **Device log** tab showing the key, phone model, shortened Device ID, result, reason, and time.
- Automatic background rechecks every two minutes are not recorded as separate logins.
- Entries are retained for 90 days. The feature does not collect GPS location or IP addresses.
- Rebuild and redeploy the Worker (`node build.js`, then deploy the generated `worker.js`) and rebuild the Android app.

## v4 changes (free-key ad limit reset + green look)
- Admin **Free keys** tab: every row has **Reset ads** (gives that phone its ad limit back: ends its running free key and clears its earlier free keys, so it can watch the ads again immediately) and the settings box has **Reset today's limit** (restarts the "max keys per day" counter from 0).
- Fix: when you press **Expire now** on a free key, that phone is no longer blocked from watching ads again.
- Admin colours now match the app (dark green #101715 / #1D2924 / #3D8062).
- Support: **Close & clear** (close + wipe messages), **Clear chat** (closed request) and **Clear all closed** (support list). Worker ops `tclear`, `tclear-closed`.
- Worker: new admin ops `free-reset-device`, `free-reset-today`. Paste the new `worker.js` into Cloudflare. No app rebuild needed.

## v5 changes (login)
- Login page: **Show / Hide** password button and **Remember me on this device** (keeps you signed in; **Log out** forgets it). In the Vidro Admin app this keeps you signed in after closing the app.
- Dashboard: **Admin password -> Change** sets a new password (stored only as a salted hash in D1, settings key `admin_pw`). The `ADMIN_PASSWORD` Cloudflare secret keeps working too, as a backup if you forget the new one. Worker op `setpw`.

## v6 changes (phone layout)
- Phone bottom bar now has 4 tabs: **Home, Keys, Support, More**. **More** opens a card page with Device log, Free keys, New key and Phone reset. The desktop side menu is unchanged.
- Top bar on phones keeps Refresh / dark mode / log out on one row (Refresh shows only its icon).
