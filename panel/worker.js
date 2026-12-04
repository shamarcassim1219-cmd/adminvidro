// Vidro license server - Cloudflare Workers + D1 (free). Single file.
// Bindings: DB (D1).  Secrets: ADMIN_PASSWORD, SIGNING_KEY (private JWK json)
//
// v2.2: keys can last from 1 MINUTE upwards, new desktop admin panel (dashboard, bulk actions, edit, export).
// v2.1: keys can last from 1 HOUR upwards, "recovery codes" for customers who reset/changed
// their phone, and the database tables are created / upgraded automatically on first request.

const MIN = 60000;
const DAY = 86400000;
const MAX_MIN = 3650 * 1440;
const ALPHA = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const J = (o, s = 200) =>
  new Response(JSON.stringify(o), {
    status: s,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });
const norm = (k) => String(k || "").trim().toUpperCase();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const first = (db, sql, ...a) => db.prepare(sql).bind(...a).first();
const run = (db, sql, ...a) => db.prepare(sql).bind(...a).run();

function rand(n) {
  const b = crypto.getRandomValues(new Uint8Array(n));
  let s = "";
  for (const x of b) s += ALPHA[x % 32];
  return s;
}
const genKey = () => "VID-" + rand(16).match(/.{4}/g).join("-");
const REQ_TTL = 7 * DAY;
const num8 = () => { const b = crypto.getRandomValues(new Uint32Array(1))[0] % 100000000; return String(b).padStart(8, "0"); };
const digits = (c) => String(c || "").replace(/\D/g, "");
const genRecovery = () => { const s = rand(8); return "REC-" + s.slice(0, 4) + "-" + s.slice(4); };

// ---- database: create / upgrade automatically (no manual SQL needed) ----
let schemaReady;
function ensureSchema(DB) {
  if (!schemaReady) {
    schemaReady = (async () => {
      await DB.batch([
        DB.prepare("CREATE TABLE IF NOT EXISTS licenses (license_key TEXT PRIMARY KEY, note TEXT NOT NULL DEFAULT '', days INTEGER NOT NULL DEFAULT 30, max_devices INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL, activated_at INTEGER, expires_at INTEGER, revoked INTEGER NOT NULL DEFAULT 0, duration_min INTEGER)"),
        DB.prepare("CREATE TABLE IF NOT EXISTS devices (license_key TEXT NOT NULL, device TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, PRIMARY KEY (license_key, device))"),
        DB.prepare("CREATE TABLE IF NOT EXISTS device_events (id INTEGER PRIMARY KEY AUTOINCREMENT, license_key TEXT NOT NULL, device TEXT NOT NULL, device_name TEXT NOT NULL DEFAULT 'Android device', outcome TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL)"),
        DB.prepare("CREATE INDEX IF NOT EXISTS idx_device_events_created ON device_events(created_at DESC)"),
        DB.prepare("CREATE TABLE IF NOT EXISTS requests (code TEXT PRIMARY KEY, license_key TEXT NOT NULL, device TEXT NOT NULL, created_at INTEGER NOT NULL)"),
        DB.prepare("CREATE TABLE IF NOT EXISTS recovery (code TEXT PRIMARY KEY, license_key TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER, used_device TEXT)"),
        DB.prepare("CREATE TABLE IF NOT EXISTS messages (id INTEGER PRIMARY KEY AUTOINCREMENT, ticket_id TEXT NOT NULL, sender TEXT NOT NULL, text TEXT NOT NULL DEFAULT '', image TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL)"),
        DB.prepare("CREATE TABLE IF NOT EXISTS free_claims (id INTEGER PRIMARY KEY AUTOINCREMENT, device TEXT NOT NULL, day TEXT NOT NULL, device_name TEXT NOT NULL DEFAULT '', started_at INTEGER NOT NULL, claimed_at INTEGER, license_key TEXT NOT NULL DEFAULT '', expires_at INTEGER, ads INTEGER NOT NULL DEFAULT 0)"),
        DB.prepare("DROP INDEX IF EXISTS idx_free_dev_day"),
        DB.prepare("CREATE INDEX IF NOT EXISTS idx_free_dev ON free_claims(device, id)"),
        DB.prepare("CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT NOT NULL DEFAULT '')"),
        DB.prepare("CREATE TABLE IF NOT EXISTS invite_codes (device TEXT PRIMARY KEY, code TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL)"),
        DB.prepare("CREATE TABLE IF NOT EXISTS referrals (id INTEGER PRIMARY KEY AUTOINCREMENT, inviter TEXT NOT NULL, invitee TEXT NOT NULL UNIQUE, invitee_name TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, license_key TEXT NOT NULL DEFAULT '')"),
        DB.prepare("CREATE INDEX IF NOT EXISTS idx_ref_inviter ON referrals(inviter, id)"),
        DB.prepare("CREATE TABLE IF NOT EXISTS tickets (id TEXT PRIMARY KEY, license_key TEXT NOT NULL DEFAULT '', device TEXT NOT NULL, category TEXT NOT NULL, message TEXT NOT NULL DEFAULT '', contact TEXT NOT NULL DEFAULT '', info TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'queued', reply TEXT NOT NULL DEFAULT '', replied_at INTEGER, started_at INTEGER, closed_at INTEGER)"),
        DB.prepare("CREATE TABLE IF NOT EXISTS lc_chats (id TEXT PRIMARY KEY, device TEXT NOT NULL, license_key TEXT NOT NULL DEFAULT '', info TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'wait', started_at INTEGER, closed_at INTEGER, user_typing INTEGER NOT NULL DEFAULT 0, admin_typing INTEGER NOT NULL DEFAULT 0, admin_read INTEGER NOT NULL DEFAULT 0, user_read INTEGER NOT NULL DEFAULT 0, user_seen INTEGER NOT NULL DEFAULT 0)"),
        DB.prepare("CREATE TABLE IF NOT EXISTS lc_messages (id INTEGER PRIMARY KEY AUTOINCREMENT, chat_id TEXT NOT NULL, sender TEXT NOT NULL, text TEXT NOT NULL DEFAULT '', image TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL)"),
        DB.prepare("CREATE INDEX IF NOT EXISTS idx_lc_msg_chat ON lc_messages(chat_id, id)"),
        DB.prepare("CREATE INDEX IF NOT EXISTS idx_lc_chat_dev ON lc_chats(device, created_at)"),
      ]);
      // tickets from the old version: add the new columns once; of the old 'open' tickets only the oldest stays open, the rest wait in the queue
      const tcols = (await DB.prepare("PRAGMA table_info(tickets)").all()).results.map((r) => r.name);
      if (!tcols.includes("started_at")) {
        try {
          await DB.prepare("ALTER TABLE tickets ADD COLUMN started_at INTEGER").run();
          await DB.prepare("ALTER TABLE tickets ADD COLUMN closed_at INTEGER").run();
          await DB.prepare("UPDATE tickets SET status = 'queued' WHERE status = 'open' AND id != COALESCE((SELECT id FROM tickets WHERE status = 'open' ORDER BY created_at, id LIMIT 1), '')").run();
          await DB.prepare("UPDATE tickets SET started_at = created_at WHERE status = 'open'").run();
        } catch { /* raced */ }
      }
      const cols = (await DB.prepare("PRAGMA table_info(licenses)").all()).results.map((r) => r.name);
      if (!cols.includes("duration_min")) {
        try { await DB.prepare("ALTER TABLE licenses ADD COLUMN duration_min INTEGER").run(); } catch { /* raced */ }
      }
    })().catch((e) => { schemaReady = null; throw e; });
  }
  return schemaReady;
}

// Store explicit sign-in attempts, not the automatic two-minute background rechecks.
async function logDeviceEvent(DB, key, device, deviceName, outcome, detail, now) {
  await run(DB, "INSERT INTO device_events (license_key, device, device_name, outcome, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)", key, device, deviceName, outcome, detail, now);
  await run(DB, "DELETE FROM device_events WHERE created_at < ?", now - 90 * DAY);
}

// Validity of a key in minutes (0 = lifetime). Old rows only have `days`.
const durMin = (r) => (r.duration_min != null ? r.duration_min : (r.days || 0) * 1440);

// Reads {amount, unit:"minute"|"hour"|"day"|"lifetime"} (or the old {days}). Returns minutes, 0 = lifetime, null = invalid.
function parseDuration(b) {
  if (b.unit === "lifetime") return 0;
  if (b.amount != null && (b.unit === "minute" || b.unit === "hour" || b.unit === "day")) {
    const n = Number(b.amount);
    if (!(n > 0)) return null;
    return Math.max(1, Math.min(MAX_MIN, Math.round(n * (b.unit === "minute" ? 1 : b.unit === "hour" ? 60 : 1440))));
  }
  if (b.days != null) {
    const d = parseInt(b.days, 10) || 0;
    return d <= 0 ? 0 : Math.min(3650, d) * 1440;
  }
  return null;
}

let sk, skSrc;
async function sign(env, str) {
  if (!sk || skSrc !== env.SIGNING_KEY) {
    skSrc = env.SIGNING_KEY;
    sk = await crypto.subtle.importKey(
      "jwk", JSON.parse(env.SIGNING_KEY),
      { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"],
    );
  }
  const sig = new Uint8Array(await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" }, sk, new TextEncoder().encode(str)));
  let s = "";
  for (const x of sig) s += String.fromCharCode(x);
  return btoa(s);
}

async function sha(s) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));
}
const hex = (u) => Array.from(u).map((x) => x.toString(16).padStart(2, "0")).join("");
function same(a, b) {
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}
// The admin password is the ADMIN_PASSWORD secret (always works, also as a recovery password) OR the password
// the admin chose with "Change password" in the panel (stored only as a salted hash in D1, settings key admin_pw).
async function isAdmin(req, env) {
  const h = req.headers.get("authorization") || "";
  if (!h.startsWith("Bearer ")) return false;
  const pw = h.slice(7);
  if (!pw) return false;
  if (env.ADMIN_PASSWORD && same(await sha(pw), await sha(env.ADMIN_PASSWORD))) return true;
  try {
    const r = await first(env.DB, "SELECT v FROM settings WHERE k = 'admin_pw'");
    if (!r) return false;
    const i = String(r.v).indexOf(":");
    const salt = String(r.v).slice(0, i), want = String(r.v).slice(i + 1);
    return hex(await sha(salt + pw)) === want;
  } catch { return false; }
}

// ---- app endpoint ----
async function activate(req, env) {
  const DB = env.DB;
  let b;
  try { b = await req.json(); } catch { return J({ ok: false, code: "bad", error: "Bad request" }, 400); }
  let key = norm(b.key);
  const recCode = norm(b.recovery);
  const dev = String(b.device || "").slice(0, 80);
  const deviceName = String(b.device_name || "Android device").replace(/[<>\\"']/g, "").trim().slice(0, 80) || "Android device";
  const manualLogin = b.recheck !== true;
  if (!dev || (!key && !recCode)) return J({ ok: false, code: "bad", error: "Missing key or device" }, 400);
  await ensureSchema(DB);

  const now = Date.now();
  let rec = null;
  if (recCode) {
    rec = await first(DB, "SELECT * FROM recovery WHERE code = ? AND used_at IS NULL AND expires_at > ?", recCode, now);
    if (!rec) {
      await sleep(400);
      return J({ ok: false, code: "recovery", error: "Recovery code is wrong, already used or expired. Ask the person who gave you the key for a new one." });
    }
    key = rec.license_key;
  }

  const row = await first(DB, "SELECT * FROM licenses WHERE license_key = ?", key);
  if (!row) return J({ ok: false, code: "invalid", error: "Invalid license key" });
  if (row.revoked) {
    if (manualLogin) await logDeviceEvent(DB, key, dev, deviceName, "blocked", "Key revoked by admin", now);
    return J({ ok: false, code: "revoked", error: "This key was expired by the admin. Ask the person who gave you the key for a new one." });
  }

  const dur = durMin(row);
  let exp = row.expires_at;
  if (dur > 0 && exp == null) {
    exp = now + dur * MIN;
    await run(DB, "UPDATE licenses SET activated_at = ?, expires_at = ? WHERE license_key = ?", now, exp, key);
  } else if (row.activated_at == null) {
    await run(DB, "UPDATE licenses SET activated_at = ? WHERE license_key = ?", now, key);
  }
  if (exp != null && now > exp) {
    if (manualLogin) await logDeviceEvent(DB, key, dev, deviceName, "blocked", "Key expired", now);
    return J({ ok: false, code: "expired", error: "This key has expired. Ask the person who gave you the key for a new one." });
  }

  const known = await first(DB, "SELECT 1 AS x FROM devices WHERE license_key = ? AND device = ?", key, dev);
  if (known) {
    await run(DB, "UPDATE devices SET last_seen = ? WHERE license_key = ? AND device = ?", now, key, dev);
    if (manualLogin) await logDeviceEvent(DB, key, dev, deviceName, "success", "Existing device signed in", now);
  } else {
    // A removed phone's automatic re-check must not silently register it again.
    if (b.recheck === true && !rec) {
      return J({ ok: false, code: "reset", error: "This phone was signed out by the admin. Tap Activate to sign in again." });
    }
    const c = await first(DB, "SELECT COUNT(*) AS n FROM devices WHERE license_key = ?", key);
    if (c.n >= row.max_devices) {
      if (!rec) {
        await run(DB, "DELETE FROM requests WHERE created_at < ? OR (license_key = ? AND device = ?)", now - REQ_TTL, key, dev);
        let req = num8();
        for (let i = 0; i < 5; i++) {
          if (!(await first(DB, "SELECT 1 AS x FROM requests WHERE code = ?", req))) break;
          req = num8();
        }
        await run(DB, "INSERT INTO requests (code, license_key, device, created_at) VALUES (?, ?, ?, ?)", req, key, dev, now);
        if (manualLogin) await logDeviceEvent(DB, key, dev, deviceName, "blocked", "Device limit reached; admin approval required", now);
        return J({ ok: false, code: "devices", req, error: "This key is linked to another device. If you reset or changed your phone, contact support." });
      }
      // Recovery code: free the least recently used slot for this phone.
      await run(DB, "DELETE FROM devices WHERE license_key = ? AND device = (SELECT device FROM devices WHERE license_key = ? ORDER BY last_seen ASC LIMIT 1)", key, key);
    }
    await run(DB, "INSERT INTO devices (license_key, device, first_seen, last_seen) VALUES (?, ?, ?, ?)", key, dev, now, now);
    if (manualLogin) await logDeviceEvent(DB, key, dev, deviceName, "success", rec ? "New device signed in with recovery code" : "New device registered", now);
  }
  if (rec) await run(DB, "UPDATE recovery SET used_at = ?, used_device = ? WHERE code = ?", now, dev, rec.code);

  const payload = JSON.stringify({ k: key, d: dev, exp: exp || 0, t: now });
  return J({ ok: true, payload, sig: await sign(env, payload) });
}

// ======================================================================================
// SUPPORT = two SEPARATE flows
//   1) TICKETS   /api/support/*   (lock screen help icon) - one ticket is handled at a time, the rest wait in a queue.
//                When the open ticket is closed, the oldest queued ticket opens by itself. Customers see position + wait time.
//   2) LIVE CHAT /api/chat/*      (Settings -> Live chat) - WhatsApp style, real time, own tables (lc_chats, lc_messages).
// ======================================================================================
const CATS = ["device", "key", "renew", "payment", "other"];
const CAT_NAME = { device: "Changed or reset phone", key: "Key not working", renew: "Key expired or renew", payment: "Payment or buying a key", other: "Other" };
const MAX_IMG = 400000; // base64 characters (~300 KB); the app shrinks photos before sending
const cleanImg = (v) => { v = String(v || ""); return v.length <= MAX_IMG && /^[A-Za-z0-9+/=]*$/.test(v) ? v : ""; };

async function readBody(req) { try { return await req.json(); } catch { return null; } }

// settings kept in the settings table: tk_max = tickets handled at once, lc_max = live chats handled at once
async function numSetting(DB, k, def, lo, hi) {
  const r = await first(DB, "SELECT v FROM settings WHERE k = ?", k);
  const n = parseInt(r && r.v, 10);
  return n >= lo && n <= hi ? n : def;
}
const tkMax = (DB) => numSetting(DB, "tk_max", 1, 1, 20);
const lcMax = (DB) => numSetting(DB, "lc_max", 3, 1, 30);
async function setSetting(DB, k, v) {
  await run(DB, "INSERT INTO settings (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v", k, String(v));
}
// average handling time (minutes) of the last 20 finished items; used for the "estimated wait"
async function avgMin(DB, table, def) {
  const r = await first(DB, "SELECT AVG(d) AS a, COUNT(*) AS n FROM (SELECT MIN(closed_at - started_at, 3600000) AS d FROM " + table +
    " WHERE status = 'done' AND started_at IS NOT NULL AND closed_at IS NOT NULL AND closed_at > started_at ORDER BY closed_at DESC LIMIT 20)");
  if (!r || !r.n) return def;
  return Math.min(60, Math.max(2, Math.round(r.a / 60000)));
}

// ---------------------------------- TICKETS ----------------------------------
async function limitOk(DB, dev, image) {
  const since = Date.now() - DAY;
  const n = await first(DB, "SELECT COUNT(*) AS n FROM messages m JOIN tickets t ON t.id = m.ticket_id WHERE t.device = ? AND m.sender = 'user' AND m.created_at > ?", dev, since);
  if (n.n >= 60) return false;
  if (image) {
    const p = await first(DB, "SELECT COUNT(*) AS n FROM messages m JOIN tickets t ON t.id = m.ticket_id WHERE t.device = ? AND m.sender = 'user' AND m.image != '' AND m.created_at > ?", dev, since);
    if (p.n >= 8) return false;
  }
  return true;
}

function tgSend(env, ctx, body) {
  if (!(env.TELEGRAM_BOT_TOKEN && env.TELEGRAM_CHAT_ID && ctx && ctx.waitUntil)) return;
  ctx.waitUntil(fetch("https://api.telegram.org/bot" + env.TELEGRAM_BOT_TOKEN + "/sendMessage", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ chat_id: env.TELEGRAM_CHAT_ID, text: body }),
  }).catch(() => {}));
}
function telegram(env, ctx, cat, key, contact, text, hasImg) {
  tgSend(env, ctx, "New Vidro support ticket\n" + CAT_NAME[cat] + "\nKey: " + (key || "-") + "\nContact: " + (contact || "-") +
    (text ? "\n\n" + text : "") + (hasImg ? "\n[photo attached]" : "") + "\n\nOpen the admin panel to reply.");
}

// the open ticket(s) are the ones being handled now; free slots are filled from the queue, oldest first
async function promoteTickets(DB) {
  const max = await tkMax(DB);
  const a = await first(DB, "SELECT COUNT(*) AS n FROM tickets WHERE status = 'open'");
  const free = max - (a ? a.n : 0);
  if (free <= 0) return;
  const { results } = await DB.prepare("SELECT id FROM tickets WHERE status = 'queued' ORDER BY created_at, id LIMIT ?").bind(free).all();
  const now = Date.now();
  for (const t of results) {
    await run(DB, "UPDATE tickets SET status = 'open', started_at = ? WHERE id = ? AND status = 'queued'", now, t.id);
    await run(DB, "INSERT INTO messages (ticket_id, sender, text, created_at) VALUES (?, 'sys', 'It is your turn. Support is now with you.', ?)", t.id, now);
  }
}
// closes a ticket (open or still waiting) and lets the next one in
async function closeTicket(DB, id, text) {
  const t = await first(DB, "SELECT status FROM tickets WHERE id = ?", id);
  if (!t || t.status === "done") return false;
  const now = Date.now();
  await run(DB, "UPDATE tickets SET status = 'done', closed_at = ? WHERE id = ?", now, id);
  await run(DB, "INSERT INTO messages (ticket_id, sender, text, created_at) VALUES (?, 'sys', ?, ?)", id, text, now);
  await promoteTickets(DB);
  return true;
}
// position in the queue and estimated wait (minutes) for one ticket row
async function ticketQueue(DB, t) {
  if (!t || t.status !== "queued") return { pos: 0, eta: 0, total: 0 };
  const max = await tkMax(DB);
  const ahead = await first(DB, "SELECT COUNT(*) AS n FROM tickets WHERE status = 'queued' AND (created_at < ? OR (created_at = ? AND id < ?))", t.created_at, t.created_at, t.id);
  const tot = await first(DB, "SELECT COUNT(*) AS n FROM tickets WHERE status = 'queued'");
  const pos = (ahead ? ahead.n : 0) + 1;
  const avg = await avgMin(DB, "tickets", 10);
  return { pos, eta: Math.max(1, Math.ceil(pos * avg / max)), total: tot ? tot.n : pos };
}
const OPEN_OR_QUEUED = "status IN ('open', 'queued')";

// first message of a new ticket (or one more message when the phone already has one)
async function support(req, env, ctx) {
  const DB = env.DB;
  const b = await readBody(req);
  if (!b) return J({ ok: false, error: "Bad request" }, 400);
  const dev = String(b.device || "").slice(0, 80);
  if (!dev) return J({ ok: false, error: "Missing device" }, 400);
  await ensureSchema(DB);
  const cat = CATS.includes(b.category) ? b.category : "other";
  let msg = String(b.message || "").trim().slice(0, 1000);
  const img = cleanImg(b.image);
  if (!msg && !img && cat !== "device") return J({ ok: false, error: "Please write a short message." });
  if (!msg && !img) msg = "I changed or reset my phone.";
  if (!(await limitOk(DB, dev, img))) return J({ ok: false, error: "Too many messages today. Please try again tomorrow." });
  const key = norm(b.key).slice(0, 40);
  const contact = String(b.contact || "").trim().slice(0, 40);
  const i = (b.info && typeof b.info === "object") ? b.info : {};
  const info = JSON.stringify({
    model: String(i.model || "").slice(0, 60), android: String(i.android || "").slice(0, 10),
    app: String(i.app || "").slice(0, 16), code: String(i.code || "").slice(0, 16),
    err: String(i.err || "").slice(0, 160), req: String(i.req || "").slice(0, 12),
  });
  const now = Date.now();
  let t = await first(DB, "SELECT * FROM tickets WHERE device = ? AND " + OPEN_OR_QUEUED + " ORDER BY created_at DESC LIMIT 1", dev);
  if (t && t.status === "queued") {
    // already waiting in the queue: nothing new to add, just report the place in line
    const q = await ticketQueue(DB, t);
    return J({ ok: true, id: t.id, status: "queued", queue_pos: q.pos, eta_min: q.eta });
  }
  const fresh = !t;
  if (!t) {
    const id = rand(6);
    await run(DB, "INSERT INTO tickets (id, license_key, device, category, message, contact, info, created_at, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'queued')",
      id, key, dev, cat, msg, contact, info, now);
    t = { id, category: cat, license_key: key, contact };
  }
  await run(DB, "INSERT INTO messages (ticket_id, sender, text, image, created_at) VALUES (?, 'user', ?, ?, ?)", t.id, msg, img, now);
  await promoteTickets(DB);
  const cur = await first(DB, "SELECT * FROM tickets WHERE id = ?", t.id);
  const q = await ticketQueue(DB, cur);
  if (fresh) telegram(env, ctx, t.category, t.license_key, t.contact, msg, !!img);
  return J({ ok: true, id: t.id, status: cur.status, queue_pos: q.pos, eta_min: q.eta });
}

// one more message in the ticket that is open now (a ticket that still waits cannot receive messages)
async function supportMsg(req, env, ctx) {
  const DB = env.DB;
  const b = await readBody(req);
  const dev = String((b && b.device) || "").slice(0, 80);
  if (!dev) return J({ ok: false, error: "Bad request" }, 400);
  await ensureSchema(DB);
  const text = String(b.text || "").trim().slice(0, 1000);
  const img = cleanImg(b.image);
  if (!text && !img) return J({ ok: false, error: "Write a message first." });
  const t = await first(DB, "SELECT * FROM tickets WHERE device = ? AND " + OPEN_OR_QUEUED + " ORDER BY created_at DESC LIMIT 1", dev);
  if (!t) return J({ ok: false, code: "closed", error: "This request is closed." });
  if (t.status === "queued") return J({ ok: false, code: "queued", error: "Your request is still in the queue. You can write when it is your turn." });
  if (!(await limitOk(DB, dev, img))) return J({ ok: false, error: "Too many messages today. Please try again tomorrow." });
  await run(DB, "INSERT INTO messages (ticket_id, sender, text, image, created_at) VALUES (?, 'user', ?, ?, ?)", t.id, text, img, Date.now());
  telegram(env, ctx, t.category, t.license_key, t.contact, text, !!img);
  return J({ ok: true });
}

// the conversation of this phone's latest ticket, with queue position + estimated wait while it waits
async function supportThread(req, env) {
  const b = await readBody(req);
  const dev = String((b && b.device) || "").slice(0, 80);
  if (!dev) return J({ ok: false }, 400);
  const DB = env.DB;
  await ensureSchema(DB);
  let t = await first(DB, "SELECT id, status, category, created_at FROM tickets WHERE device = ? ORDER BY created_at DESC LIMIT 1", dev);
  if (!t) return J({ ok: true, ticket: null, messages: [] });
  if (t.status === "queued") {
    await promoteTickets(DB); // self-heal: a free slot is never left unused
    t = await first(DB, "SELECT id, status, category, created_at FROM tickets WHERE id = ?", t.id);
  }
  const { results } = await DB.prepare("SELECT id, sender, text, created_at, (image != '') AS img FROM messages WHERE ticket_id = ? ORDER BY id LIMIT 200").bind(t.id).all();
  const q = await ticketQueue(DB, t);
  return J({ ok: true, queue_pos: q.pos, queue_total: q.total, eta_min: q.eta, ticket: t, messages: results.map((m) => ({ id: m.id, sender: m.sender, text: m.text, t: m.created_at, img: !!m.img })) });
}

// one photo of this phone's own conversation (support photos shown inside the app)
async function supportImage(req, env) {
  const b = await readBody(req);
  const dev = String((b && b.device) || "").slice(0, 80);
  const id = parseInt(b && b.id, 10) || 0;
  if (!dev || !id) return J({ ok: false }, 400);
  await ensureSchema(env.DB);
  const m = await first(env.DB, "SELECT m.image AS image FROM messages m JOIN tickets t ON t.id = m.ticket_id WHERE m.id = ? AND t.device = ?", id, dev);
  return J({ ok: true, img: m ? m.image : "" });
}

// the customer closes (or cancels while waiting) his ticket; the next one in the queue opens
async function supportClose(req, env) {
  const b = await readBody(req);
  const dev = String((b && b.device) || "").slice(0, 80);
  if (!dev) return J({ ok: false }, 400);
  await ensureSchema(env.DB);
  const t = await first(env.DB, "SELECT id FROM tickets WHERE device = ? AND " + OPEN_OR_QUEUED + " ORDER BY created_at DESC LIMIT 1", dev);
  if (t) await closeTicket(env.DB, t.id, "Closed by the customer");
  return J({ ok: true });
}

// ---------------------------------- LIVE CHAT (WhatsApp style) ----------------------------------
// status: 'wait' = in the queue (no free agent slot yet), 'live' = being served, 'done' = closed
const LC_MSG_DAY = 200, LC_IMG_DAY = 10;
async function lcLimitOk(DB, dev, image) {
  const since = Date.now() - DAY;
  const n = await first(DB, "SELECT COUNT(*) AS n FROM lc_messages m JOIN lc_chats c ON c.id = m.chat_id WHERE c.device = ? AND m.sender = 'user' AND m.created_at > ?", dev, since);
  if (n.n >= LC_MSG_DAY) return false;
  if (image) {
    const p = await first(DB, "SELECT COUNT(*) AS n FROM lc_messages m JOIN lc_chats c ON c.id = m.chat_id WHERE c.device = ? AND m.sender = 'user' AND m.image != '' AND m.created_at > ?", dev, since);
    if (p.n >= LC_IMG_DAY) return false;
  }
  return true;
}
// the admin panel pings while it is open; customers see "online" when the last ping is under 45 s old
let agentWrite = 0;
async function agentPing(DB) {
  const n = Date.now();
  if (n - agentWrite < 15000) return;
  agentWrite = n;
  await setSetting(DB, "lc_agent_seen", n);
}
async function agentOnline(DB) {
  const r = await first(DB, "SELECT v FROM settings WHERE k = 'lc_agent_seen'");
  return !!r && Date.now() - (parseInt(r.v, 10) || 0) < 45000;
}
// Live chat switch in the admin panel (lc_on, default ON). Customers can write ONLY while it is ON and the admin panel is open; otherwise the app just shows "Closed".
async function lcEnabled(DB) {
  const r = await first(DB, "SELECT v FROM settings WHERE k = 'lc_on'");
  return !(r && String(r.v) === "0");
}
async function lcOpen(DB) { return (await lcEnabled(DB)) && (await agentOnline(DB)); }
const LC_CLOSED = { ok: false, code: "off", error: "Live chat is closed right now." };
async function lcSys(DB, id, text, now) {
  await run(DB, "INSERT INTO lc_messages (chat_id, sender, text, created_at) VALUES (?, 'sys', ?, ?)", id, text, now || Date.now());
}
async function lcPromote(DB) {
  const max = await lcMax(DB);
  const a = await first(DB, "SELECT COUNT(*) AS n FROM lc_chats WHERE status = 'live'");
  const free = max - (a ? a.n : 0);
  if (free <= 0) return;
  const { results } = await DB.prepare("SELECT id FROM lc_chats WHERE status = 'wait' ORDER BY created_at, id LIMIT ?").bind(free).all();
  const now = Date.now();
  for (const c of results) {
    await run(DB, "UPDATE lc_chats SET status = 'live', started_at = ? WHERE id = ? AND status = 'wait'", now, c.id);
    await lcSys(DB, c.id, "You are connected to Vidro support", now);
  }
}
async function lcClose(DB, id, text) {
  const c = await first(DB, "SELECT status FROM lc_chats WHERE id = ?", id);
  if (!c || c.status === "done") return false;
  const now = Date.now();
  await run(DB, "UPDATE lc_chats SET status = 'done', closed_at = ?, user_typing = 0, admin_typing = 0 WHERE id = ?", now, id);
  await lcSys(DB, id, text, now);
  await lcPromote(DB);
  return true;
}
async function lcQueue(DB, c) {
  if (!c || c.status !== "wait") return { pos: 0, eta: 0 };
  const max = await lcMax(DB);
  const ahead = await first(DB, "SELECT COUNT(*) AS n FROM lc_chats WHERE status = 'wait' AND (created_at < ? OR (created_at = ? AND id < ?))", c.created_at, c.created_at, c.id);
  const pos = (ahead ? ahead.n : 0) + 1;
  const avg = await avgMin(DB, "lc_chats", 8);
  return { pos, eta: Math.max(1, Math.ceil(pos * avg / max)) };
}
const LC_ACTIVE = "status IN ('wait', 'live')";

// the customer sends the first message: this opens the chat (queue or straight to an agent slot)
async function chatStart(req, env, ctx) {
  const DB = env.DB;
  const b = await readBody(req);
  const dev = String((b && b.device) || "").slice(0, 80);
  if (!dev) return J({ ok: false, error: "Missing device" }, 400);
  await ensureSchema(DB);
  if (!(await lcOpen(DB))) return J(LC_CLOSED);
  const text = String(b.text || "").trim().slice(0, 1000);
  const img = cleanImg(b.image);
  if (!text && !img) return J({ ok: false, error: "Write a message first." });
  if (!(await lcLimitOk(DB, dev, img))) return J({ ok: false, error: "Too many messages today. Please try again tomorrow." });
  const now = Date.now();
  let c = await first(DB, "SELECT * FROM lc_chats WHERE device = ? AND " + LC_ACTIVE + " ORDER BY created_at DESC LIMIT 1", dev);
  const fresh = !c;
  if (!c) {
    const i = (b.info && typeof b.info === "object") ? b.info : {};
    const info = JSON.stringify({
      model: String(i.model || "").slice(0, 60), android: String(i.android || "").slice(0, 10),
      app: String(i.app || "").slice(0, 16), code: String(i.code || "").slice(0, 16), err: String(i.err || "").slice(0, 160),
    });
    const id = rand(6);
    await run(DB, "INSERT INTO lc_chats (id, device, license_key, info, created_at, status) VALUES (?, ?, ?, ?, ?, 'wait')", id, dev, norm(b.key).slice(0, 40), info, now);
    c = { id, created_at: now, status: "wait", license_key: norm(b.key).slice(0, 40) };
  }
  await run(DB, "INSERT INTO lc_messages (chat_id, sender, text, image, created_at) VALUES (?, 'user', ?, ?, ?)", c.id, text, img, now);
  await lcPromote(DB);
  if (fresh || !(await agentOnline(DB))) {
    tgSend(env, ctx, "New Vidro LIVE CHAT" + (fresh ? "" : " message") + "\nKey: " + (c.license_key || "-") + (text ? "\n\n" + text : "") + (img ? "\n[photo attached]" : "") + "\n\nOpen the admin panel -> Live chat.");
  }
  return J({ ok: true, id: c.id });
}

// one more message in the active chat
async function chatSend(req, env, ctx) {
  const DB = env.DB;
  const b = await readBody(req);
  const dev = String((b && b.device) || "").slice(0, 80);
  if (!dev) return J({ ok: false, error: "Bad request" }, 400);
  await ensureSchema(DB);
  if (!(await lcOpen(DB))) return J(LC_CLOSED);
  const text = String(b.text || "").trim().slice(0, 1000);
  const img = cleanImg(b.image);
  if (!text && !img) return J({ ok: false, error: "Write a message first." });
  const c = await first(DB, "SELECT * FROM lc_chats WHERE device = ? AND " + LC_ACTIVE + " ORDER BY created_at DESC LIMIT 1", dev);
  if (!c) return J({ ok: false, code: "closed", error: "This chat has ended." });
  if (!(await lcLimitOk(DB, dev, img))) return J({ ok: false, error: "Too many messages today. Please try again tomorrow." });
  const now = Date.now();
  await run(DB, "INSERT INTO lc_messages (chat_id, sender, text, image, created_at) VALUES (?, 'user', ?, ?, ?)", c.id, text, img, now);
  await run(DB, "UPDATE lc_chats SET user_typing = 0, user_seen = ? WHERE id = ?", now, c.id);
  if (!(await agentOnline(DB))) tgSend(env, ctx, "Vidro live chat message\nKey: " + (c.license_key || "-") + (text ? "\n\n" + text : "") + (img ? "\n[photo attached]" : ""));
  return J({ ok: true });
}

// the app asks every ~2.5 s while the chat is open: new messages (id > since), queue place, agent online / typing, read ticks
async function chatPoll(req, env) {
  const DB = env.DB;
  const b = await readBody(req);
  const dev = String((b && b.device) || "").slice(0, 80);
  if (!dev) return J({ ok: false }, 400);
  await ensureSchema(DB);
  const since = parseInt(b.since, 10) || 0;
  const c = await first(DB, "SELECT * FROM lc_chats WHERE device = ? ORDER BY created_at DESC LIMIT 1", dev);
  const online = await agentOnline(DB);
  const open = online && (await lcEnabled(DB));
  if (!c) return J({ ok: true, chat: null, agent_online: online, open, messages: [] });
  const now = Date.now();
  if (c.status !== "done") {
    if (c.status === "wait") await lcPromote(DB); // self-heal: a free slot is never left unused
    if (b.typing) await run(DB, "UPDATE lc_chats SET user_typing = ?, user_seen = ? WHERE id = ?", now, now, c.id);
    else if (c.user_typing) await run(DB, "UPDATE lc_chats SET user_typing = 0, user_seen = ? WHERE id = ?", now, c.id);
    else if (now - (c.user_seen || 0) > 20000) await run(DB, "UPDATE lc_chats SET user_seen = ? WHERE id = ?", now, c.id);
  }
  const cur = await first(DB, "SELECT * FROM lc_chats WHERE id = ?", c.id);
  const sql = since > 0
    ? "SELECT id, sender, text, created_at, (image != '') AS img FROM lc_messages WHERE chat_id = ? AND id > ? ORDER BY id LIMIT 300"
    : "SELECT * FROM (SELECT id, sender, text, created_at, (image != '') AS img FROM lc_messages WHERE chat_id = ? AND id > ? ORDER BY id DESC LIMIT 200) ORDER BY id";
  const { results } = await DB.prepare(sql).bind(c.id, since).all();
  // the customer has the screen open, so everything the agent wrote is read
  const am = await first(DB, "SELECT COALESCE(MAX(id), 0) AS n FROM lc_messages WHERE chat_id = ? AND sender = 'admin'", c.id);
  if (am && am.n > (cur.user_read || 0)) await run(DB, "UPDATE lc_chats SET user_read = ? WHERE id = ?", am.n, c.id);
  const q = await lcQueue(DB, cur);
  return J({
    ok: true, now, agent_online: online, open,
    chat: { id: cur.id, status: cur.status, created_at: cur.created_at },
    queue_pos: q.pos, eta_min: q.eta,
    agent_typing: cur.status !== "done" && (cur.admin_typing || 0) > now - 5000,
    admin_read: cur.admin_read || 0,
    messages: results.map((m) => ({ id: m.id, sender: m.sender, text: m.text, t: m.created_at, img: !!m.img })),
  });
}

async function chatClose(req, env) {
  const b = await readBody(req);
  const dev = String((b && b.device) || "").slice(0, 80);
  if (!dev) return J({ ok: false }, 400);
  await ensureSchema(env.DB);
  const c = await first(env.DB, "SELECT id FROM lc_chats WHERE device = ? AND " + LC_ACTIVE + " ORDER BY created_at DESC LIMIT 1", dev);
  if (c) await lcClose(env.DB, c.id, "Chat ended by the customer");
  return J({ ok: true });
}

async function chatImage(req, env) {
  const b = await readBody(req);
  const dev = String((b && b.device) || "").slice(0, 80);
  const id = parseInt(b && b.id, 10) || 0;
  if (!dev || !id) return J({ ok: false }, 400);
  await ensureSchema(env.DB);
  const m = await first(env.DB, "SELECT m.image AS image FROM lc_messages m JOIN lc_chats c ON c.id = m.chat_id WHERE m.id = ? AND c.device = ?", id, dev);
  return J({ ok: true, img: m ? m.image : "" });
}

// ---- admin side of the live chat + counters ----
async function adminCounts(DB) {
  await agentPing(DB);
  const tw = await first(DB, "SELECT COUNT(*) AS n FROM tickets t WHERE t.status = 'open' AND (SELECT m.sender FROM messages m WHERE m.ticket_id = t.id AND m.sender != 'sys' ORDER BY m.id DESC LIMIT 1) = 'user'");
  const tq = await first(DB, "SELECT COUNT(*) AS n FROM tickets WHERE status = 'queued'");
  const tl = await first(DB, "SELECT COALESCE(MAX(id), 0) AS n FROM messages WHERE sender = 'user'");
  const cw = await first(DB, "SELECT COUNT(*) AS n FROM lc_chats WHERE status = 'wait'");
  const cu = await first(DB, "SELECT COUNT(*) AS n FROM lc_chats c WHERE c.status IN ('wait', 'live') AND EXISTS (SELECT 1 FROM lc_messages m WHERE m.chat_id = c.id AND m.sender = 'user' AND m.id > c.admin_read)");
  const cl = await first(DB, "SELECT COALESCE(MAX(id), 0) AS n FROM lc_messages WHERE sender = 'user'");
  return { now: Date.now(), tk_open: tw.n, tk_queued: tq.n, tk_last: tl.n, lc_wait: cw.n, lc_unread: cu.n, lc_last: cl.n };
}
async function adminChatList(DB) {
  await agentPing(DB);
  await lcPromote(DB);
  const { results } = await DB.prepare(
    "SELECT c.id, c.device, c.license_key, c.info, c.created_at, c.status, c.started_at, c.closed_at, c.user_seen, c.admin_read, c.user_read, " +
    "(SELECT text FROM lc_messages m WHERE m.chat_id = c.id AND m.sender != 'sys' ORDER BY m.id DESC LIMIT 1) AS last_text, " +
    "(SELECT (image != '') FROM lc_messages m WHERE m.chat_id = c.id AND m.sender != 'sys' ORDER BY m.id DESC LIMIT 1) AS last_img, " +
    "(SELECT sender FROM lc_messages m WHERE m.chat_id = c.id AND m.sender != 'sys' ORDER BY m.id DESC LIMIT 1) AS last_sender, " +
    "COALESCE((SELECT created_at FROM lc_messages m WHERE m.chat_id = c.id ORDER BY m.id DESC LIMIT 1), c.created_at) AS last_at, " +
    "(SELECT COUNT(*) FROM lc_messages m WHERE m.chat_id = c.id AND m.sender = 'user' AND m.id > c.admin_read) AS unread " +
    "FROM lc_chats c ORDER BY c.created_at DESC LIMIT 150").all();
  return { now: Date.now(), chats: results, lc_on: await lcEnabled(DB), lc_max: await lcMax(DB), avg_min: await avgMin(DB, "lc_chats", 8), agent_online: true };
}
async function adminChat(DB, b) {
  const id = String(b.id || "");
  const c = await first(DB, "SELECT * FROM lc_chats WHERE id = ?", id);
  if (!c) return J({ error: "Chat not found (it may have been cleared)" }, 404);
  const since = parseInt(b.since, 10) || 0;
  const sql = since > 0
    ? "SELECT id, sender, text, created_at, (image != '') AS img FROM lc_messages WHERE chat_id = ? AND id > ? ORDER BY id LIMIT 300"
    : "SELECT * FROM (SELECT id, sender, text, created_at, (image != '') AS img FROM lc_messages WHERE chat_id = ? AND id > ? ORDER BY id DESC LIMIT 300) ORDER BY id";
  const { results } = await DB.prepare(sql).bind(id, since).all();
  if (b.read) {
    const um = await first(DB, "SELECT COALESCE(MAX(id), 0) AS n FROM lc_messages WHERE chat_id = ? AND sender = 'user'", id);
    if (um && um.n > c.admin_read) { await run(DB, "UPDATE lc_chats SET admin_read = ? WHERE id = ?", um.n, id); c.admin_read = um.n; }
  }
  const now = Date.now();
  return J({
    now, chat: { id: c.id, device: c.device, license_key: c.license_key, info: c.info, created_at: c.created_at, status: c.status, started_at: c.started_at, closed_at: c.closed_at },
    user_typing: c.status !== "done" && (c.user_typing || 0) > now - 5000,
    user_online: c.status !== "done" && (c.user_seen || 0) > now - 25000,
    user_read: c.user_read || 0, admin_read: c.admin_read || 0,
    messages: results.map((m) => ({ id: m.id, sender: m.sender, text: m.text, created_at: m.created_at, img: !!m.img })),
  });
}

// ---- tickets and chats clear themselves: no new message for 12 hours = deleted (a ticket / chat that still WAITS in the queue is kept) ----
const SUPPORT_TTL = 12 * 3600000;
let lastSweep = 0;
async function sweepSupport(DB, force) {
  const now = Date.now();
  if (!force && now - lastSweep < 5 * MIN) return; // at most every 5 minutes per worker instance
  lastSweep = now;
  const cut = now - SUPPORT_TTL;
  await run(DB, "DELETE FROM messages WHERE ticket_id IN (SELECT t.id FROM tickets t WHERE t.status != 'queued' AND COALESCE((SELECT MAX(m.created_at) FROM messages m WHERE m.ticket_id = t.id), t.created_at) < ?)", cut);
  await run(DB, "DELETE FROM tickets WHERE status != 'queued' AND COALESCE((SELECT MAX(m.created_at) FROM messages m WHERE m.ticket_id = tickets.id), created_at) < ?", cut);
  await run(DB, "DELETE FROM lc_messages WHERE chat_id IN (SELECT c.id FROM lc_chats c WHERE c.status != 'wait' AND COALESCE((SELECT MAX(m.created_at) FROM lc_messages m WHERE m.chat_id = c.id), c.created_at) < ?)", cut);
  await run(DB, "DELETE FROM lc_chats WHERE status != 'wait' AND COALESCE((SELECT MAX(m.created_at) FROM lc_messages m WHERE m.chat_id = lc_chats.id), created_at) < ?", cut);
  await promoteTickets(DB);
  await lcPromote(DB);
}

// ---- FREE KEY: watch rewarded ads, get a key that works for 1 hour (free_minutes). When it has ended, the phone can watch ads again for the next one ----
const TZ = 19800000; // UTC+5:30, no daylight saving
const dayOf = (t) => new Date(t + TZ).toISOString().slice(0, 10);
const midnightAfter = (t) => (Math.floor((t + TZ) / DAY) + 1) * DAY - TZ;
const FREE_DEF = { free_enabled: "1", free_ads: "5", free_cap: "0", free_min_sec: "40", free_minutes: "60", free_game_id: "", free_placement: "Rewarded_Android", free_test: "1" };
async function freeCfg(DB) {
  const { results } = await DB.prepare("SELECT k, v FROM settings WHERE k LIKE 'free_%'").all();
  const m = Object.assign({}, FREE_DEF);
  for (const r of results) m[r.k] = r.v;
  return {
    enabled: m.free_enabled === "1", ads: Math.max(1, Math.min(10, parseInt(m.free_ads, 10) || 5)),
    cap: Math.max(0, parseInt(m.free_cap, 10) || 0), minSec: Math.max(0, Math.min(600, parseInt(m.free_min_sec, 10) || 0)),
    gameId: String(m.free_game_id || ""), placement: String(m.free_placement || "Rewarded_Android"), test: m.free_test === "1",
    minutes: Math.max(1, Math.min(1440, parseInt(m.free_minutes, 10) || 60)),
    capFrom: parseInt(m.free_cap_from, 10) || 0,   // admin "Reset today's limit": only keys given after this moment count towards the daily limit
  };
}
const freePublic = (c) => ({ enabled: c.enabled && !!c.gameId, ads: c.ads, minutes: c.minutes, game_id: c.gameId, placement: c.placement, test: c.test });

async function free(p, req, env) {
  const DB = env.DB;
  const b = await readBody(req);
  const dev = String((b && b.device) || "").trim().toLowerCase().slice(0, 80);
  if (!dev) return J({ ok: false, error: "Missing device" }, 400);
  await ensureSchema(DB);
  const cfg = await freeCfg(DB), now = Date.now(), day = dayOf(now);
  // the phone's newest record: a key that is still running = no new key yet; an ended key (or none) = ads can be watched again
  const row = await first(DB, "SELECT f.*, COALESCE(l.revoked, 0) AS revoked FROM free_claims f LEFT JOIN licenses l ON l.license_key = f.license_key WHERE f.device = ? ORDER BY f.id DESC LIMIT 1", dev);
  // a key the admin expired (or deleted) no longer blocks the phone: it can watch the ads again
  const have = row && row.claimed_at && row.expires_at > now && !row.revoked ? { key: row.license_key, expires: row.expires_at } : null;
  const open = row && !row.claimed_at ? row : null;   // ads were started but not finished
  const capped = async () => cfg.cap > 0 && (await first(DB, "SELECT COUNT(*) AS n FROM free_claims WHERE day = ? AND claimed_at IS NOT NULL AND claimed_at >= ?", day, cfg.capFrom)).n >= cfg.cap;

  if (p === "/api/free/status") {
    return J(Object.assign({ ok: true, now, claimed: !!have, capped: have ? false : await capped() }, freePublic(cfg), have || {}));
  }
  if (have) return J(Object.assign({ ok: true, claimed: true }, have));
  if (!cfg.enabled || !cfg.gameId) return J({ ok: false, error: "Free keys are not available right now." });
  if (await capped()) return J({ ok: false, error: "Today's free keys are finished. Try again tomorrow." });

  if (p === "/api/free/start") {
    if (open) await run(DB, "UPDATE free_claims SET started_at = ? WHERE id = ? AND claimed_at IS NULL", now, open.id);
    else await run(DB, "INSERT INTO free_claims (device, day, started_at) VALUES (?, ?, ?)", dev, day, now);
    return J({ ok: true, ads: cfg.ads });
  }
  if (p === "/api/free/claim") {
    if (!open) return J({ ok: false, error: "Please start again." });
    if ((parseInt(b.ads, 10) || 0) < cfg.ads) return J({ ok: false, error: "Watch all " + cfg.ads + " ads first." });
    if (now - open.started_at < cfg.minSec * 1000) return J({ ok: false, error: "Ads were skipped too fast. Please watch them fully." });
    // take the claim first (atomic), so two taps cannot make two keys
    const upd = await run(DB, "UPDATE free_claims SET claimed_at = ? WHERE id = ? AND claimed_at IS NULL", now, open.id);
    if (!upd.meta || !upd.meta.changes) {
      const r2 = await first(DB, "SELECT * FROM free_claims WHERE id = ?", open.id);
      return J({ ok: true, claimed: true, key: r2.license_key, expires: r2.expires_at });
    }
    const mins = cfg.minutes, exp = now + mins * MIN;
    const k = genKey();
    const name = String(b.device_name || "").replace(/[<>\\"']/g, "").trim().slice(0, 80);
    await run(DB, "INSERT INTO licenses (license_key, note, days, duration_min, max_devices, created_at, activated_at, expires_at) VALUES (?, ?, 1, ?, 1, ?, ?, ?)", k, "FREE " + day, mins, now, now, exp);
    await run(DB, "UPDATE free_claims SET license_key = ?, expires_at = ?, ads = ?, device_name = ? WHERE id = ?", k, exp, cfg.ads, name, open.id);
    await run(DB, "DELETE FROM free_claims WHERE started_at < ?", now - 60 * DAY);
    return J({ ok: true, claimed: true, key: k, expires: exp });
  }
  return J({ error: "Not found" }, 404);
}

// ---- admin endpoints ----
async function admin(op, req, env) {
  const DB = env.DB;
  await ensureSchema(DB);
  let b = {};
  try { b = await req.json(); } catch { /* empty */ }
  const key = norm(b.license_key);
  const done = () => J({ ok: true });
  switch (op) {
    case "list": {
      const { results } = await DB.prepare(
        "SELECT l.*, (SELECT COUNT(*) FROM devices d WHERE d.license_key = l.license_key) AS devices, " +
        "(SELECT MAX(d.last_seen) FROM devices d WHERE d.license_key = l.license_key) AS last_seen " +
        "FROM licenses l ORDER BY created_at DESC LIMIT 2000").all();
      return J({
        now: Date.now(),
        licenses: results.map((r) => ({
          key: r.license_key, note: r.note, mins: durMin(r), max: r.max_devices, created: r.created_at,
          activated: r.activated_at, expires: r.expires_at, revoked: !!r.revoked, devices: r.devices, seen: r.last_seen || 0,
        })),
      });
    }
    case "info": {
      const r = await first(DB, "SELECT * FROM licenses WHERE license_key = ?", key);
      if (!r) return J({ error: "Key not found" }, 404);
      const { results } = await DB.prepare(
        "SELECT device, first_seen, last_seen FROM devices WHERE license_key = ? ORDER BY last_seen DESC").bind(key).all();
      return J({
        now: Date.now(),
        license: {
          key: r.license_key, note: r.note, mins: durMin(r), max: r.max_devices, created: r.created_at,
          activated: r.activated_at, expires: r.expires_at, revoked: !!r.revoked, devices: results.length,
        },
        devices: results,
      });
    }
    case "create": {
      const mins = parseDuration(b);
      if (mins == null) return J({ error: "Bad duration" }, 400);
      const max = Math.max(1, Math.min(100, parseInt(b.max_devices, 10) || 1));
      const count = Math.max(1, Math.min(50, parseInt(b.count, 10) || 1));
      const note = String(b.note || "").slice(0, 80);
      const keys = [];
      for (let i = 0; i < count; i++) {
        const k = genKey();
        await run(DB,
          "INSERT INTO licenses (license_key, note, days, duration_min, max_devices, created_at) VALUES (?, ?, ?, ?, ?, ?)",
          k, note, Math.ceil(mins / 1440), mins, max, Date.now());
        keys.push(k);
      }
      return J({ keys });
    }
    case "update": {
      // edit note and / or the number of phones of a key
      const row = await first(DB, "SELECT license_key FROM licenses WHERE license_key = ?", key);
      if (!row) return J({ error: "Key not found" }, 404);
      if (b.note != null) await run(DB, "UPDATE licenses SET note = ? WHERE license_key = ?", String(b.note).slice(0, 80), key);
      if (b.max_devices != null) {
        const m = Math.max(1, Math.min(100, parseInt(b.max_devices, 10) || 1));
        await run(DB, "UPDATE licenses SET max_devices = ? WHERE license_key = ?", m, key);
      }
      return done();
    }
    case "bulk": {
      // one action on many keys: revoke | restore | delete | reset | extend
      const list = (Array.isArray(b.keys) ? b.keys : []).map(norm).filter(Boolean).slice(0, 500);
      if (!list.length) return J({ error: "No keys selected" }, 400);
      const act = String(b.action || "");
      if (!["revoke", "restore", "delete", "reset", "extend"].includes(act)) return J({ error: "Bad action" }, 400);
      const add = act === "extend" ? parseDuration(b) : 0;
      if (act === "extend" && !add) return J({ error: "Bad duration" }, 400);
      let n = 0;
      for (const k of list) {
        if (act === "revoke") await run(DB, "UPDATE licenses SET revoked = 1 WHERE license_key = ?", k);
        else if (act === "restore") await run(DB, "UPDATE licenses SET revoked = 0 WHERE license_key = ?", k);
        else if (act === "reset") await run(DB, "DELETE FROM devices WHERE license_key = ?", k);
        else if (act === "delete") {
          await run(DB, "DELETE FROM devices WHERE license_key = ?", k);
          await run(DB, "DELETE FROM recovery WHERE license_key = ?", k);
          await run(DB, "DELETE FROM licenses WHERE license_key = ?", k);
        } else {
          const row = await first(DB, "SELECT * FROM licenses WHERE license_key = ?", k);
          if (!row) continue;
          const cur = durMin(row);
          if (cur === 0) continue;
          if (row.expires_at == null) await run(DB, "UPDATE licenses SET duration_min = ?, days = ? WHERE license_key = ?", cur + add, Math.ceil((cur + add) / 1440), k);
          else await run(DB, "UPDATE licenses SET expires_at = ? WHERE license_key = ?", Math.max(row.expires_at, Date.now()) + add * MIN, k);
        }
        n++;
      }
      return J({ ok: true, n });
    }
    case "activity": {
      // newest phone check-ins across all keys (the app checks in every 2 minutes while open)
      const { results } = await DB.prepare(
        "SELECT d.license_key, d.device, d.first_seen, d.last_seen, l.note FROM devices d LEFT JOIN licenses l ON l.license_key = d.license_key " +
        "ORDER BY d.last_seen DESC LIMIT 40").all();
      return J({ now: Date.now(), items: results });
    }
    case "device-logs": {
      const { results } = await DB.prepare(
        "SELECT e.id, e.license_key, e.device, e.device_name, e.outcome, e.detail, e.created_at, l.note " +
        "FROM device_events e LEFT JOIN licenses l ON l.license_key = e.license_key " +
        "ORDER BY e.created_at DESC LIMIT 200").all();
      return J({ now: Date.now(), items: results });
    }
    case "revoke": await run(DB, "UPDATE licenses SET revoked = 1 WHERE license_key = ?", key); return done();
    case "restore": await run(DB, "UPDATE licenses SET revoked = 0 WHERE license_key = ?", key); return done();
    case "tcount": {
      // waiting = open requests whose last message is from the customer
      const w = await first(DB, "SELECT COUNT(*) AS n FROM tickets t WHERE t.status = 'open' AND (SELECT m.sender FROM messages m WHERE m.ticket_id = t.id AND m.sender != 'sys' ORDER BY m.id DESC LIMIT 1) = 'user'");
      const l = await first(DB, "SELECT COALESCE(MAX(id), 0) AS n FROM messages WHERE sender = 'user'");
      return J({ open: w.n, last: l.n });
    }
    case "counts": return J(await adminCounts(DB));
    case "tickets": {
      await promoteTickets(DB);
      const { results } = await DB.prepare("SELECT * FROM tickets ORDER BY (status = 'open') DESC, (status = 'queued') DESC, created_at DESC LIMIT 150").all();
      const ms = await DB.prepare("SELECT id, ticket_id, sender, text, created_at, (image != '') AS img FROM messages ORDER BY id DESC LIMIT 1200").all();
      const w = await first(DB, "SELECT COUNT(*) AS n FROM tickets t WHERE t.status = 'open' AND (SELECT m.sender FROM messages m WHERE m.ticket_id = t.id AND m.sender != 'sys' ORDER BY m.id DESC LIMIT 1) = 'user'");
      const q = await first(DB, "SELECT COUNT(*) AS n FROM tickets WHERE status = 'queued'");
      const l = await first(DB, "SELECT COALESCE(MAX(id), 0) AS n FROM messages WHERE sender = 'user'");
      return J({ now: Date.now(), open: w.n, queued: q.n, last: l.n, tk_max: await tkMax(DB), avg_min: await avgMin(DB, "tickets", 10),
        tickets: results, messages: ms.results.reverse().map((m) => ({ id: m.id, ticket_id: m.ticket_id, sender: m.sender, text: m.text, created_at: m.created_at, img: !!m.img })) });
    }
    case "mimg": {
      const m = await first(DB, "SELECT image FROM messages WHERE id = ?", parseInt(b.id, 10) || 0);
      return J({ img: m ? m.image : "" });
    }
    case "tdone": {
      const id = String(b.id || "");
      if (b.reopen) {
        // admin override: the ticket becomes the open one again (even if the slot is taken)
        await run(DB, "UPDATE tickets SET status = 'open', started_at = ?, closed_at = NULL WHERE id = ?", Date.now(), id);
        await run(DB, "INSERT INTO messages (ticket_id, sender, text, created_at) VALUES (?, 'sys', 'Reopened by support', ?)", id, Date.now());
      } else {
        await closeTicket(DB, id, "Closed by support"); // the next ticket in the queue opens by itself
      }
      return done();
    }
    case "tsetkey": {
      // attach a key to a support request (so Extend / Send key work even when the customer left the key empty)
      const row = await first(DB, "SELECT license_key FROM licenses WHERE license_key = ?", key);
      if (!row) return J({ error: "Key not found" }, 404);
      await run(DB, "UPDATE tickets SET license_key = ? WHERE id = ?", key, String(b.id || ""));
      return done();
    }
    case "treply": {
      const text = String(b.reply || "").trim().slice(0, 1000);
      const img = cleanImg(b.image);
      if (!text && !img) return J({ error: "Write a reply or add a photo first" }, 400);
      await run(DB, "INSERT INTO messages (ticket_id, sender, text, image, created_at) VALUES (?, 'admin', ?, ?, ?)", String(b.id || ""), text, img, Date.now());
      return done();
    }
    case "setpw": {
      // choose a new admin password (the request itself was already checked with the old one)
      const np = String(b.new_password || "");
      if (np.length < 6 || np.length > 100) return J({ error: "Use 6 to 100 characters" }, 400);
      const salt = rand(16);
      await run(DB, "INSERT INTO settings (k, v) VALUES ('admin_pw', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v", salt + ":" + hex(await sha(salt + np)));
      return done();
    }
    case "tclear": {
      // wipes the messages (and photos) of one request but keeps the request; b.close = also close it
      const id = String(b.id || "");
      await run(DB, "DELETE FROM messages WHERE ticket_id = ?", id);
      if (b.close) { await run(DB, "UPDATE tickets SET status = 'done', closed_at = ? WHERE id = ? AND status != 'done'", Date.now(), id); await promoteTickets(DB); }
      return done();
    }
    case "tclear-closed":
      // deletes every closed request together with its messages
      await run(DB, "DELETE FROM messages WHERE ticket_id IN (SELECT id FROM tickets WHERE status = 'done')");
      await run(DB, "DELETE FROM tickets WHERE status = 'done'");
      return done();
    case "tdelete":
      await run(DB, "DELETE FROM messages WHERE ticket_id = ?", String(b.id || ""));
      await run(DB, "DELETE FROM tickets WHERE id = ?", String(b.id || ""));
      await promoteTickets(DB);
      return done();
    case "settings": return J({ tk_max: await tkMax(DB), lc_max: await lcMax(DB), lc_on: await lcEnabled(DB) });
    case "setsettings": {
      if (b.tk_max != null) { const n = parseInt(b.tk_max, 10); if (!(n >= 1 && n <= 20)) return J({ error: "Tickets at once: 1 to 20" }, 400); await setSetting(DB, "tk_max", n); }
      if (b.lc_on != null) await setSetting(DB, "lc_on", (b.lc_on === true || b.lc_on === 1 || b.lc_on === "1") ? 1 : 0);
      if (b.lc_max != null) { const n = parseInt(b.lc_max, 10); if (!(n >= 1 && n <= 30)) return J({ error: "Chats at once: 1 to 30" }, 400); await setSetting(DB, "lc_max", n); }
      await promoteTickets(DB); await lcPromote(DB);
      return J({ ok: true, tk_max: await tkMax(DB), lc_max: await lcMax(DB) });
    }
    // ---- live chat (admin) ----
    case "clist": return J(await adminChatList(DB));
    case "cchat": return await adminChat(DB, b);
    case "cimg": {
      const m = await first(DB, "SELECT image FROM lc_messages WHERE id = ?", parseInt(b.id, 10) || 0);
      return J({ img: m ? m.image : "" });
    }
    case "csend": {
      const id = String(b.id || "");
      const c = await first(DB, "SELECT * FROM lc_chats WHERE id = ?", id);
      if (!c) return J({ error: "Chat not found" }, 404);
      if (c.status === "done") return J({ error: "This chat is closed. Reopen it first." }, 400);
      const text = String(b.text || "").trim().slice(0, 1000);
      const img = cleanImg(b.image);
      if (!text && !img) return J({ error: "Write a message or add a photo first" }, 400);
      const now = Date.now();
      if (c.status === "wait") {
        // answering a waiting customer connects him right now, even if all slots are taken
        await run(DB, "UPDATE lc_chats SET status = 'live', started_at = ? WHERE id = ?", now, id);
        await lcSys(DB, id, "You are connected to Vidro support", now);
      }
      await run(DB, "INSERT INTO lc_messages (chat_id, sender, text, image, created_at) VALUES (?, 'admin', ?, ?, ?)", id, text, img, Date.now());
      await run(DB, "UPDATE lc_chats SET admin_typing = 0 WHERE id = ?", id);
      return done();
    }
    case "ctyping": await run(DB, "UPDATE lc_chats SET admin_typing = ? WHERE id = ? AND status != 'done'", Date.now(), String(b.id || "")); return done();
    case "cdone": {
      const id = String(b.id || "");
      if (b.reopen) {
        await run(DB, "UPDATE lc_chats SET status = 'live', started_at = ?, closed_at = NULL WHERE id = ?", Date.now(), id);
        await lcSys(DB, id, "Chat reopened by support");
      } else {
        await lcClose(DB, id, "Chat closed by support");
      }
      return done();
    }
    case "cclear": {
      const id = String(b.id || "");
      await run(DB, "DELETE FROM lc_messages WHERE chat_id = ?", id);
      await run(DB, "UPDATE lc_chats SET admin_read = 0, user_read = 0 WHERE id = ?", id);
      if (b.close) { await run(DB, "UPDATE lc_chats SET status = 'done', closed_at = ? WHERE id = ? AND status != 'done'", Date.now(), id); await lcPromote(DB); }
      return done();
    }
    case "cclear-closed":
      await run(DB, "DELETE FROM lc_messages WHERE chat_id IN (SELECT id FROM lc_chats WHERE status = 'done')");
      await run(DB, "DELETE FROM lc_chats WHERE status = 'done'");
      return done();
    case "cdelete":
      await run(DB, "DELETE FROM lc_messages WHERE chat_id = ?", String(b.id || ""));
      await run(DB, "DELETE FROM lc_chats WHERE id = ?", String(b.id || ""));
      await lcPromote(DB);
      return done();
    case "csetkey": {
      const row = await first(DB, "SELECT license_key FROM licenses WHERE license_key = ?", key);
      if (!row) return J({ error: "Key not found" }, 404);
      await run(DB, "UPDATE lc_chats SET license_key = ? WHERE id = ?", key, String(b.id || ""));
      return done();
    }
    case "removedev": {
      const dv = String(b.device || "").trim().toLowerCase().slice(0, 80);
      await run(DB, "DELETE FROM devices WHERE license_key = ? AND device = ?", key, dv);
      return done();
    }
    case "reset": await run(DB, "DELETE FROM devices WHERE license_key = ?", key); return done();
    case "delete":
      await run(DB, "DELETE FROM devices WHERE license_key = ?", key);
      await run(DB, "DELETE FROM recovery WHERE license_key = ?", key);
      await run(DB, "DELETE FROM licenses WHERE license_key = ?", key);
      return done();
    case "extend": {
      const add = parseDuration(b);
      if (!add) return J({ error: "Bad duration" }, 400);
      const row = await first(DB, "SELECT * FROM licenses WHERE license_key = ?", key);
      if (!row) return J({ error: "Not found" }, 404);
      const cur = durMin(row);
      if (cur === 0) return J({ error: "Lifetime key" }, 400);
      if (row.expires_at == null) {
        await run(DB, "UPDATE licenses SET duration_min = ?, days = ? WHERE license_key = ?",
          cur + add, Math.ceil((cur + add) / 1440), key);
      } else {
        await run(DB, "UPDATE licenses SET expires_at = ? WHERE license_key = ?",
          Math.max(row.expires_at, Date.now()) + add * MIN, key);
      }
      return done();
    }
    case "request": {
      const rq = await first(DB, "SELECT * FROM requests WHERE code = ? AND created_at > ?", digits(b.code), Date.now() - REQ_TTL);
      if (!rq) return J({ error: "Request code not found or too old. Ask the customer to tap Activate again for a new one." }, 404);
      const r = await first(DB, "SELECT * FROM licenses WHERE license_key = ?", rq.license_key);
      if (!r) return J({ error: "Key not found" }, 404);
      return J({
        now: Date.now(), code: rq.code, device: rq.device,
        license: {
          key: r.license_key, note: r.note, mins: durMin(r), max: r.max_devices, created: r.created_at,
          activated: r.activated_at, expires: r.expires_at, revoked: !!r.revoked,
          devices: (await first(DB, "SELECT COUNT(*) AS n FROM devices WHERE license_key = ?", r.license_key)).n,
        },
      });
    }
    case "authorize": {
      // admin adds a customer's phone to a key (by Device ID, or by the 8-digit request code from the app).
      // Frees the oldest slot if full.
      let dev = String(b.device || "").trim().toLowerCase().slice(0, 80);
      let key = norm(b.license_key);
      if (b.code) {
        const rq = await first(DB, "SELECT * FROM requests WHERE code = ? AND created_at > ?", digits(b.code), Date.now() - REQ_TTL);
        if (!rq) return J({ error: "Request code not found or too old" }, 404);
        dev = rq.device; key = rq.license_key;
      }
      if (!dev) return J({ error: "Device ID missing" }, 400);
      const row = await first(DB, "SELECT * FROM licenses WHERE license_key = ?", key);
      if (!row) return J({ error: "Key not found" }, 404);
      const now = Date.now();
      const known = await first(DB, "SELECT 1 AS x FROM devices WHERE license_key = ? AND device = ?", key, dev);
      if (!known) {
        const c = await first(DB, "SELECT COUNT(*) AS n FROM devices WHERE license_key = ?", key);
        if (c.n >= row.max_devices) {
          await run(DB, "DELETE FROM devices WHERE license_key = ? AND device = (SELECT device FROM devices WHERE license_key = ? ORDER BY last_seen ASC LIMIT 1)", key, key);
        }
        await run(DB, "INSERT INTO devices (license_key, device, first_seen, last_seen) VALUES (?, ?, ?, ?)", key, dev, now, now);
      }
      await run(DB, "DELETE FROM requests WHERE license_key = ? AND device = ?", key, dev);
      return J({ ok: true, key });
    }
    case "recovery": {
      const row = await first(DB, "SELECT license_key FROM licenses WHERE license_key = ?", key);
      if (!row) return J({ error: "Key not found" }, 404);
      const hours = Math.max(1, Math.min(168, parseInt(b.hours, 10) || 48));
      await run(DB, "DELETE FROM recovery WHERE license_key = ? AND used_at IS NULL", key);
      const code = genRecovery(), now = Date.now();
      await run(DB, "INSERT INTO recovery (code, license_key, created_at, expires_at) VALUES (?, ?, ?, ?)",
        code, key, now, now + hours * 3600000);
      return J({ code, expires: now + hours * 3600000 });
    }
    case "free-list": {
      const now = Date.now(), day = dayOf(now);
      const cfg = await freeCfg(DB);
      const { results } = await DB.prepare(
        "SELECT f.id, f.device, f.device_name, f.day, f.started_at, f.claimed_at, f.license_key, f.expires_at, f.ads, l.revoked, l.activated_at, " +
        "(SELECT COUNT(*) FROM devices d WHERE d.license_key = f.license_key) AS devices " +
        "FROM free_claims f LEFT JOIN licenses l ON l.license_key = f.license_key ORDER BY f.started_at DESC LIMIT 300").all();
      const t = await first(DB, "SELECT COUNT(*) AS n FROM free_claims WHERE day = ? AND claimed_at IS NOT NULL AND claimed_at >= ?", day, cfg.capFrom);
      const s = await first(DB, "SELECT COUNT(*) AS n FROM free_claims WHERE day = ? AND claimed_at IS NULL", day);
      const a = await first(DB, "SELECT COUNT(*) AS n FROM free_claims WHERE claimed_at IS NOT NULL");
      return J({ now, day, capped: cfg.cap > 0 && t.n >= cfg.cap, today: t.n, unfinished: s.n, total: a.n, items: results,
        cfg: { free_enabled: cfg.enabled ? "1" : "0", free_ads: String(cfg.ads), free_cap: String(cfg.cap), free_min_sec: String(cfg.minSec), free_minutes: String(cfg.minutes),
          free_game_id: cfg.gameId, free_placement: cfg.placement, free_test: cfg.test ? "1" : "0" } });
    }
    case "free-set": {
      const v = {
        free_enabled: b.free_enabled === "1" ? "1" : "0",
        free_ads: String(Math.max(1, Math.min(10, parseInt(b.free_ads, 10) || 5))),
        free_cap: String(Math.max(0, Math.min(100000, parseInt(b.free_cap, 10) || 0))),
        free_min_sec: String(Math.max(0, Math.min(600, parseInt(b.free_min_sec, 10) || 0))),
        free_minutes: String(Math.max(1, Math.min(1440, parseInt(b.free_minutes, 10) || 60))),
        free_game_id: String(b.free_game_id || "").replace(/[^A-Za-z0-9_-]/g, "").slice(0, 40),
        free_placement: String(b.free_placement || "Rewarded_Android").replace(/[^A-Za-z0-9_-]/g, "").slice(0, 60) || "Rewarded_Android",
        free_test: b.free_test === "0" ? "0" : "1",
      };
      for (const k of Object.keys(v)) await run(DB, "INSERT INTO settings (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v", k, v[k]);
      return done();
    }
    case "free-reset-device": {
      // gives ONE phone its ad limit back: ends its running free key and forgets its earlier free keys, so it can watch the ads again right now
      const dev = String(b.device || "").trim().toLowerCase().slice(0, 80);
      if (!dev) return J({ error: "Missing device" }, 400);
      await run(DB, "UPDATE licenses SET revoked = 1 WHERE license_key IN (SELECT license_key FROM free_claims WHERE device = ? AND license_key != '' AND expires_at > ?)", dev, Date.now());
      await run(DB, "DELETE FROM free_claims WHERE device = ?", dev);
      return done();
    }
    case "free-reset-today": {
      // resets the "max keys per day" counter for everybody (keys already given keep working)
      await run(DB, "INSERT INTO settings (k, v) VALUES ('free_cap_from', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v", String(Date.now()));
      return done();
    }
    case "free-reset":
      // ends this free key now, so the phone can watch the ads for a new one
      {
        const r = await first(DB, "SELECT license_key FROM free_claims WHERE id = ?", parseInt(b.id, 10) || 0);
        if (r && r.license_key) await run(DB, "UPDATE licenses SET revoked = 1 WHERE license_key = ?", r.license_key);
        await run(DB, "DELETE FROM free_claims WHERE id = ?", parseInt(b.id, 10) || 0);
        return done();
      }
    default: return J({ error: "Not found" }, 404);
  }
}

// <SITE_GEN>
const INVITE_TPL = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width,initial-scale=1,viewport-fit=cover\">\n<meta name=\"theme-color\" content=\"#101715\">\n<title>You're invited to Vidro</title>\n<meta name=\"description\" content=\"Your friend invited you to Vidro. Save videos from any site, straight to your phone.\">\n<meta property=\"og:type\" content=\"website\">\n<meta property=\"og:site_name\" content=\"Vidro\">\n<meta property=\"og:title\" content=\"You're invited to Vidro\">\n<meta property=\"og:description\" content=\"Save videos from any site, straight to your phone. Tap to download the app, your invite is applied for you.\">\n<meta property=\"og:url\" content=\"{{ORIGIN}}/i/{{CODE}}\">\n<meta property=\"og:image\" content=\"{{ORIGIN}}/og.png\">\n<meta property=\"og:image:type\" content=\"image/png\">\n<meta property=\"og:image:width\" content=\"1000\">\n<meta property=\"og:image:height\" content=\"525\">\n<meta name=\"twitter:card\" content=\"summary_large_image\">\n<meta name=\"twitter:title\" content=\"You're invited to Vidro\">\n<meta name=\"twitter:description\" content=\"Save videos from any site, straight to your phone.\">\n<meta name=\"twitter:image\" content=\"{{ORIGIN}}/og.png\">\n<style>\n*{box-sizing:border-box;margin:0}\n:root{--bg:#101715;--card:#18211E;--card2:#1D2924;--ln:#29372F;--tx:#EDF1EA;--mut:#A3AEA5;--ac:#3D8062;--g:#0F9D6E;--soft:#7FC4A3;--ease:cubic-bezier(.22,1,.36,1)}\nhtml{-webkit-text-size-adjust:100%;background:var(--bg)}\nbody{min-height:100vh;min-height:100dvh;background:var(--bg);color:var(--tx);font-family:system-ui,-apple-system,\"Segoe UI\",Roboto,sans-serif;line-height:1.5;overflow-x:hidden;position:relative}\n\n/* soft moving glow in the app greens */\n.bg{position:fixed;inset:0;z-index:0;pointer-events:none;overflow:hidden}\n.bg i{position:absolute;border-radius:50%;filter:blur(80px);will-change:transform}\n.bg i:nth-child(1){width:360px;height:360px;background:var(--g);opacity:.22;top:-150px;right:-110px;animation:drift1 16s ease-in-out infinite alternate}\n.bg i:nth-child(2){width:320px;height:320px;background:var(--ac);opacity:.2;bottom:-150px;left:-120px;animation:drift2 19s ease-in-out infinite alternate}\n@keyframes drift1{to{transform:translate(-50px,70px) scale(1.15)}}\n@keyframes drift2{to{transform:translate(60px,-60px) scale(1.1)}}\n\n.w{position:relative;z-index:1;max-width:440px;margin:0 auto;padding:calc(env(safe-area-inset-top,0px) + 26px) 20px calc(env(safe-area-inset-bottom,0px) + 26px)}\n\n/* entrance */\n.r{opacity:0;transform:translateY(18px);animation:rise .7s var(--ease) forwards;animation-delay:calc(var(--d,0)*90ms)}\n@keyframes rise{to{opacity:1;transform:none}}\n\n/* hero */\n.hero{text-align:center}\n.mark{position:relative;width:84px;height:84px;margin:6px auto 22px}\n.mark:before,.mark:after{content:\"\";position:absolute;inset:0;border-radius:27px;border:2px solid var(--g);opacity:0;animation:ring 3.2s ease-out infinite}\n.mark:after{animation-delay:1.6s}\n@keyframes ring{0%{transform:scale(1);opacity:.55}100%{transform:scale(1.7);opacity:0}}\n.logo{position:relative;width:84px;height:84px;border-radius:27px;background:linear-gradient(145deg,var(--g),var(--ac));display:grid;place-items:center;font-weight:800;font-size:40px;color:#fff;box-shadow:0 14px 34px rgba(15,157,110,.32);animation:float 5s ease-in-out infinite}\n@keyframes float{50%{transform:translateY(-6px)}}\n\n.pill{display:inline-flex;align-items:center;gap:8px;font-size:12px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:var(--soft);background:var(--card);border:1px solid var(--ln);padding:6px 14px;border-radius:99px}\n.pill i{width:7px;height:7px;border-radius:50%;background:var(--g);animation:blink 1.8s ease-in-out infinite}\n@keyframes blink{50%{box-shadow:0 0 0 5px rgba(15,157,110,0);opacity:.55}0%{box-shadow:0 0 0 0 rgba(15,157,110,.5)}}\n\nh1{font-size:33px;line-height:1.13;letter-spacing:-.8px;margin:18px 0 12px}\nh1 span{color:var(--soft);background:linear-gradient(90deg,var(--soft),#b6e3cf,var(--soft));background-size:200% 100%;-webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent;animation:sheen 5s linear infinite}\n@keyframes sheen{to{background-position:-200% 0}}\n.lead{color:var(--mut);font-size:15px;max-width:340px;margin:0 auto}\n\n/* invite ticket */\n.ticket{position:relative;margin-top:28px;background:var(--card);border:1px solid var(--ln);border-radius:22px;padding:22px 18px 16px;text-align:center;overflow:hidden}\n.ticket:before{content:\"\";position:absolute;left:0;right:0;top:0;height:3px;background:linear-gradient(90deg,transparent,var(--g),var(--soft),var(--g),transparent);background-size:200% 100%;animation:sheen 4s linear infinite}\n.lbl{color:var(--mut);font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.12em}\n.tk{color:var(--mut);font-size:14px;margin:8px auto 18px;max-width:300px}\n.ok{display:none;align-items:center;justify-content:center;gap:8px;margin-top:12px;color:var(--soft);font-size:13px;font-weight:600}\n.ok svg{width:16px;height:16px;stroke:currentColor;fill:none;stroke-width:2.4;stroke-linecap:round;stroke-linejoin:round;stroke-dasharray:24;stroke-dashoffset:24;animation:tick .5s .1s ease forwards}\n.ok.on{display:flex;animation:rise .5s var(--ease) both}\n@keyframes tick{to{stroke-dashoffset:0}}\n\n.cta{position:relative;overflow:hidden;display:flex;align-items:center;justify-content:center;gap:10px;background:linear-gradient(135deg,var(--ac),#2f7a5b);color:#fff;text-decoration:none;font-weight:800;font-size:16.5px;padding:16px 20px;border-radius:16px;box-shadow:0 10px 26px rgba(61,128,98,.35);transition:transform .2s var(--ease),box-shadow .2s;animation:glow 3s ease-in-out infinite}\n.cta:before{content:\"\";position:absolute;top:0;bottom:0;left:-60%;width:40%;background:linear-gradient(100deg,transparent,rgba(255,255,255,.22),transparent);transform:skewX(-20deg);animation:shine 3.6s ease-in-out infinite}\n@keyframes shine{0%,55%{left:-60%}100%{left:130%}}\n@keyframes glow{50%{box-shadow:0 12px 34px rgba(15,157,110,.5)}}\n.cta:active{transform:scale(.97)}\n.cta svg{position:relative;width:20px;height:20px;animation:nudge 1.8s ease-in-out infinite}\n@keyframes nudge{50%{transform:translateY(3px)}}\n.sub{color:#77847A;font-size:12px;margin-top:11px}\n\n/* features */\n.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-top:22px}\n.f{background:var(--card);border:1px solid var(--ln);border-radius:16px;padding:16px 8px 14px;text-align:center;transition:transform .25s var(--ease),border-color .25s}\n.f:hover{transform:translateY(-3px);border-color:#3a4d42}\n.f .ic{width:38px;height:38px;border-radius:12px;background:#203B30;display:grid;place-items:center;margin:0 auto 9px}\n.f svg{width:20px;height:20px;stroke:var(--soft);fill:none;stroke-width:1.9;stroke-linecap:round;stroke-linejoin:round}\n.f b{display:block;font-size:13px}\n.f span{display:block;color:var(--mut);font-size:11.5px;margin-top:2px}\n\n/* steps */\nh2{font-size:12px;margin:32px 0 14px;color:var(--mut);font-weight:700;letter-spacing:.12em;text-transform:uppercase;text-align:center}\n.steps{position:relative;display:grid;gap:10px}\n.steps:before{content:\"\";position:absolute;left:29px;top:26px;bottom:26px;width:2px;background:var(--ln);border-radius:2px}\n.steps:after{content:\"\";position:absolute;left:29px;top:26px;height:calc(100% - 52px);width:2px;background:linear-gradient(var(--g),var(--soft));border-radius:2px;transform-origin:top;transform:scaleY(0);animation:draw 1.6s var(--ease) 1.3s forwards}\n@keyframes draw{to{transform:scaleY(1)}}\n.s{position:relative;z-index:1;display:flex;gap:14px;align-items:center;background:var(--card);border:1px solid var(--ln);border-radius:16px;padding:12px 14px}\n.n{flex:none;width:32px;height:32px;border-radius:50%;background:var(--card2);border:2px solid var(--g);color:var(--soft);font-weight:800;font-size:14px;display:grid;place-items:center;animation:lit .5s ease forwards;animation-delay:calc(1.3s + var(--k)*.45s)}\n@keyframes lit{to{background:var(--g);color:#fff;box-shadow:0 0 0 5px rgba(15,157,110,.16)}}\n.s b{display:block;font-size:14.5px}\n.s span{color:var(--mut);font-size:12.5px}\n\n.foot{text-align:center;color:#77847A;font-size:12px;margin-top:30px}\n.foot a{color:var(--mut);text-decoration:none;margin:0 7px}\n.foot a:hover{color:var(--tx)}\n\n@media (prefers-reduced-motion:reduce){\n *,*:before,*:after{animation:none!important;transition:none!important}\n .r{opacity:1;transform:none}\n .steps:after{transform:none}\n .n{background:var(--g);color:#fff}\n}\n</style></head><body>\n<div class=\"bg\"><i></i><i></i></div>\n<div class=\"w\">\n\n<div class=\"hero\">\n<div class=\"mark r\" style=\"--d:0\"><div class=\"logo\">V</div></div>\n<span class=\"pill r\" style=\"--d:1\"><i></i>A friend invited you</span>\n<h1 class=\"r\" style=\"--d:2\">Save videos from <span>any site</span>, straight to your phone.</h1>\n<p class=\"lead r\" style=\"--d:3\">Fast, simple and made for Android. Download the app, open it, and your invite is applied for you.</p>\n</div>\n\n<div class=\"ticket r\" style=\"--d:4\">\n<a class=\"cta\" id=\"d\" href=\"{{DL}}\"><svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.4\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M12 3v12M7 10l5 5 5-5M5 21h14\"/></svg><span>Download Vidro</span></a>\n<div class=\"ok\" id=\"ok\" aria-live=\"polite\"><svg viewBox=\"0 0 24 24\"><path d=\"M5 12.5l4.5 4.5L19 7.5\"/></svg>Invite saved. Install and open Vidro.</div>\n<p class=\"sub\" id=\"sb\">Android app &middot; free download</p>\n</div>\n\n<div class=\"grid\">\n<div class=\"f r\" style=\"--d:5\"><div class=\"ic\"><svg viewBox=\"0 0 24 24\"><circle cx=\"12\" cy=\"12\" r=\"9\"/><path d=\"M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18\"/></svg></div><b>Any site</b><span>Paste a link</span></div>\n<div class=\"f r\" style=\"--d:6\"><div class=\"ic\"><svg viewBox=\"0 0 24 24\"><path d=\"M13 2L4 14h7l-1 8 9-12h-7z\"/></svg></div><b>Fast</b><span>Quick saves</span></div>\n<div class=\"f r\" style=\"--d:7\"><div class=\"ic\"><svg viewBox=\"0 0 24 24\"><rect x=\"6\" y=\"2\" width=\"12\" height=\"20\" rx=\"3\"/><path d=\"M11 18h2\"/></svg></div><b>On device</b><span>Watch offline</span></div>\n</div>\n\n<h2 class=\"r\" style=\"--d:8\">How it works</h2>\n<div class=\"steps r\" style=\"--d:9\">\n<div class=\"s\" style=\"--k:0\"><div class=\"n\">1</div><div><b>Tap Download</b><span>The app file starts downloading</span></div></div>\n<div class=\"s\" style=\"--k:1\"><div class=\"n\">2</div><div><b>Install it</b><span>Allow the install if your phone asks</span></div></div>\n<div class=\"s\" style=\"--k:2\"><div class=\"n\">3</div><div><b>Open Vidro</b><span>Your invite is applied automatically</span></div></div>\n</div>\n\n<p class=\"foot r\" style=\"--d:10\"><a href=\"/about\">About</a>&middot;<a href=\"/privacy\">Privacy</a>&middot;<a href=\"/terms\">Terms</a></p>\n</div>\n<script>\nfunction cp(){try{navigator.clipboard.writeText(\"VIDRO-INVITE:{{CODE}}\").catch(function(){})}catch(e){}}\ndocument.getElementById(\"d\").addEventListener(\"click\",function(){cp();document.getElementById(\"ok\").classList.add(\"on\");document.getElementById(\"sb\").style.display=\"none\"});\n</script></body></html>\n";
const SITE = {"layout":"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width,initial-scale=1,viewport-fit=cover\">\n<meta name=\"theme-color\" content=\"#101715\">\n<title>{{TITLE}} - Vidro</title>\n<style>\n*{box-sizing:border-box;margin:0}\n:root{--bg:#101715;--card:#18211E;--card2:#1D2924;--ln:#29372F;--tx:#EDF1EA;--mut:#A3AEA5;--ac:#3D8062;--g:#0F9D6E;--soft:#7FC4A3}\nhtml{-webkit-text-size-adjust:100%}\nbody{min-height:100vh;background:var(--bg);color:var(--tx);font-family:system-ui,-apple-system,\"Segoe UI\",Roboto,sans-serif;line-height:1.65}\n.w{max-width:720px;margin:0 auto;padding:calc(env(safe-area-inset-top,0px) + 18px) 18px calc(env(safe-area-inset-bottom,0px) + 30px)}\n.top{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:26px}\n.brand{display:flex;align-items:center;gap:10px;color:var(--tx);text-decoration:none;margin-right:auto}\n.logo{width:36px;height:36px;border-radius:11px;background:var(--g);display:grid;place-items:center;font-weight:800;font-size:18px;color:#fff}\n.brand b{font-size:18px}\nnav{display:flex;gap:6px}\nnav a{color:var(--mut);text-decoration:none;font-size:13.5px;font-weight:600;padding:7px 12px;border-radius:10px;border:1px solid transparent}\nnav a.on{color:var(--tx);background:var(--card2);border-color:var(--ln)}\n.card{background:var(--card);border:1px solid var(--ln);border-radius:20px;padding:24px 22px}\nh1{font-size:28px;line-height:1.2;letter-spacing:-.4px;margin-bottom:6px}\n.up{color:var(--mut);font-size:13px;margin-bottom:18px}\nh2{font-size:17px;margin:26px 0 8px;color:var(--soft)}\np,li{color:#D5DDD6;font-size:15px}\np{margin:0 0 12px}\nul{margin:0 0 12px;padding-left:20px}li{margin:5px 0}\na{color:var(--soft)}\n.note{background:var(--card2);border:1px solid var(--ln);border-radius:14px;padding:12px 14px;margin:14px 0;font-size:14px;color:var(--mut)}\n.foot{text-align:center;color:#77847A;font-size:12.5px;margin-top:22px}\n.foot a{color:var(--mut);margin:0 6px}\n</style></head><body><div class=\"w\">\n<div class=\"top\"><a class=\"brand\" href=\"/about\"><span class=\"logo\">V</span><b>Vidro</b></a>\n<nav><a href=\"/about\" class=\"{{ON_about}}\">About</a><a href=\"/privacy\" class=\"{{ON_privacy}}\">Privacy</a><a href=\"/terms\" class=\"{{ON_terms}}\">Terms</a></nav></div>\n<div class=\"card\">{{BODY}}</div>\n<p class=\"foot\"><a href=\"/about\">About</a>&middot;<a href=\"/privacy\">Privacy Policy</a>&middot;<a href=\"/terms\">Terms</a><br>Vidro &middot; Android</p>\n</div></body></html>\n","pages":{"about":{"title":"About Vidro","body":"<h1>About Vidro</h1>\n<p class=\"up\">An Android app for saving videos to your phone.</p>\n<p>Vidro lets you paste a link from a website and save the video to your phone, so you can watch it later, even without internet. The downloading happens on your phone.</p>\n<h2>How access works</h2>\n<ul>\n<li><b>Licence keys.</b> The app unlocks with a key. A key works for a set time (for example a day, a week or a month) and on a limited number of phones.</li>\n<li><b>Free keys.</b> You can watch a few short ads in the app to get a free key for a short time.</li>\n<li><b>Invite friends.</b> Share your invite link. When a friend installs Vidro with your code, you earn a 1-day key.</li>\n</ul>\n<div class=\"note\">Read our <a href=\"/privacy\">Privacy Policy</a> to see what data the app uses, and the <a href=\"/terms\">Terms</a> for the rules of using Vidro.</div>"},"privacy":{"title":"Privacy Policy","body":"<h1>Privacy Policy</h1>\n<p class=\"up\">Last updated: 4 December 2026</p>\n<p>This page explains what Vidro collects, why, and what we do with it. We keep it to what the app needs to work.</p>\n\n<h2>What the app sends to our server</h2>\n<ul>\n<li><b>Your licence key</b>, when you activate or check it.</li>\n<li><b>A device ID.</b> The app creates it by hashing your phone's Android ID together with the app name (SHA-256), and uses only a short part of the result. It is not your phone number, name, email or IMEI. We use it to tie a key to the phone(s) allowed to use it.</li>\n<li><b>Phone details:</b> the phone model name, Android version, app version and the last licence error code. They help us fix activation problems.</li>\n<li><b>Key activity:</b> when a key was activated or checked on a phone and whether it worked. Our admin panel shows this as a device log.</li>\n</ul>\n\n<h2>Invites and free keys</h2>\n<ul>\n<li>When you use an invite code, we store the code, the phone name of the friend who joined, and the time, so the inviter can see who joined and receive the reward key.</li>\n<li>Free keys are earned by watching rewarded ads. We store which phone started and claimed a free key and how many ads were watched. The ads are shown by Unity Ads, which may process an advertising identifier and other data under its own privacy policy.</li>\n</ul>\n\n<h2>What we do not receive</h2>\n<ul>\n<li>Our licence server does <b>not</b> receive the links you paste or the videos you download. Downloading happens on your phone, straight between your phone and the website you chose.</li>\n<li>We do not read your files, contacts, messages or location.</li>\n<li>We do not store IP addresses in our own database. Our hosting provider (Cloudflare) handles IP addresses as part of delivering web traffic.</li>\n</ul>\n\n<h2>Permissions</h2>\n<p>Internet and network state (to talk to the server and download), notifications (download progress), foreground service (to keep downloads and playback running), and permission to install updates (so the app can update itself).</p>\n\n<h2>Who else is involved</h2>\n<p>We do not sell your data. We use service providers to run Vidro: Cloudflare (hosting), GitHub (delivering app updates) and Unity Ads (rewarded ads).</p>\n\n<h2>How long we keep data</h2>\n<p>Key and device records are kept while the key exists.</p>\n\n<h2>Your choices</h2>\n<ul>\n<li>You can stop using Vidro and uninstall it at any time. Downloaded videos stay on your phone until you delete them.</li>\n<li>To ask us to delete the data tied to your key or phone, contact us: {{CONTACT}}.</li>\n</ul>\n\n<h2>Children</h2>\n<p>Vidro is not meant for children under 13, and we do not knowingly collect their data.</p>\n\n<h2>Changes</h2>\n<p>If we change this policy we will update the date at the top of this page.</p>\n\n<h2>Contact</h2>\n<p>Questions about privacy: {{CONTACT}}.</p>"},"terms":{"title":"Terms of Use","body":"<h1>Terms of Use</h1>\n<p class=\"up\">Last updated: 4 December 2026</p>\n<p>By installing or using Vidro you agree to these terms.</p>\n<h2>Using Vidro</h2>\n<ul>\n<li>A licence key is for your own use, on the number of phones it allows. Do not sell, share publicly or resell keys.</li>\n<li>Keys last for the time they were issued for. We may extend, expire or lock a key, for example when it is misused or shared.</li>\n<li>Do not try to bypass the licence check, the ads, or the limits of a key.</li>\n</ul>\n<h2>Your content and the law</h2>\n<p>You are responsible for what you download. Only save videos you have the right to save, and follow the terms of the websites you use and the copyright laws that apply to you. Vidro does not host or provide any videos.</p>\n<h2>Free keys and invites</h2>\n<p>Free keys and invite rewards are offered as a courtesy, may change or stop, and can be limited per phone or per day. Abuse of invites (for example fake installs) can lead to rewards being removed.</p>\n<h2>No warranty</h2>\n<p>Vidro is provided \"as is\". Websites change often, so some downloads may stop working from time to time. We do our best to update the app, but we cannot promise it will work on every site, every time.</p>\n<h2>Changes</h2>\n<p>We may update these terms and the app. Continuing to use Vidro means you accept the updated terms.</p>\n<h2>Contact</h2>\n<p>Questions about these terms: {{CONTACT}}.</p>"}}};
// </SITE_GEN>

// ---- INVITE: 1 invited friend = one 1-day key, kept in the inviter's "key store" (max 5 waiting keys) ----
// The key starts its 24 hours only when it is first used (duration_min=1440, no expires_at yet).
// If the store already holds 5 unused keys, new invites are still counted and their keys are added later, when there is room.
const INV_MAX = 5, INV_DAY_CAP = 20;
async function invite(p, req, env) {
  const DB = env.DB;
  const b = await readBody(req);
  const dev = String((b && b.device) || "").trim().toLowerCase().slice(0, 80);
  if (!dev) return J({ ok: false, error: "Missing device" }, 400);
  await ensureSchema(DB);
  const now = Date.now();
  const name = String(b.device_name || "").replace(/[<>\\"']/g, "").trim().slice(0, 80) || "Android device";

  async function myCode() {
    let r = await first(DB, "SELECT code FROM invite_codes WHERE device = ?", dev);
    if (r) return r.code;
    for (let i = 0; i < 8; i++) {
      try { await run(DB, "INSERT INTO invite_codes (device, code, created_at) VALUES (?, ?, ?)", dev, rand(6), now); } catch { /* code clash or raced */ }
      r = await first(DB, "SELECT code FROM invite_codes WHERE device = ?", dev);
      if (r) return r.code;
    }
    return "";
  }

  // turns waiting invites into stored keys while the store has room
  async function grant(who) {
    const un = await first(DB, "SELECT COUNT(*) AS n FROM referrals r JOIN licenses l ON l.license_key = r.license_key WHERE r.inviter = ? AND l.activated_at IS NULL AND l.revoked = 0", who);
    const room = INV_MAX - un.n;
    if (room <= 0) return;
    const { results } = await DB.prepare("SELECT id FROM referrals WHERE inviter = ? AND license_key = '' ORDER BY id LIMIT ?").bind(who, room).all();
    for (const r of results) {
      const k = genKey();
      const up = await run(DB, "UPDATE referrals SET license_key = ? WHERE id = ? AND license_key = ''", k, r.id);   // atomic: one key per invite
      if (!up.meta || !up.meta.changes) continue;
      await run(DB, "INSERT INTO licenses (license_key, note, days, duration_min, max_devices, created_at) VALUES (?, ?, 1, 1440, 1, ?)", k, "INVITE " + who.slice(0, 8), now);
    }
  }

  if (p === "/api/invite/apply") {
    const code = String(b.code || "").toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 12);
    if (code.length < 4) return J({ ok: false, error: "Enter the invite code your friend sent you." });
    const owner = await first(DB, "SELECT device FROM invite_codes WHERE code = ?", code);
    if (!owner) { await sleep(400); return J({ ok: false, error: "Invite code not found. Check it and try again." }); }
    if (owner.device === dev) return J({ ok: false, error: "You cannot use your own invite code." });
    if (await first(DB, "SELECT 1 AS x FROM referrals WHERE invitee = ?", dev)) return J({ ok: false, error: "You already used an invite code on this phone." });
    if (await first(DB, "SELECT 1 AS x FROM referrals WHERE inviter = ? AND invitee = ?", dev, owner.device)) return J({ ok: false, error: "This invite code cannot be used." });
    const today = await first(DB, "SELECT COUNT(*) AS n FROM referrals WHERE inviter = ? AND created_at > ?", owner.device, now - DAY);
    if (today.n >= INV_DAY_CAP) return J({ ok: false, error: "This invite code reached today's limit. Try again tomorrow." });
    try {
      await run(DB, "INSERT INTO referrals (inviter, invitee, invitee_name, created_at) VALUES (?, ?, ?, ?)", owner.device, dev, name, now);
    } catch { return J({ ok: false, error: "You already used an invite code on this phone." }); }
    await grant(owner.device);
    return J({ ok: true, message: "Invite accepted. Thank you!" });
  }

  if (p === "/api/invite/status") {
    const code = await myCode();
    await grant(dev);
    const total = (await first(DB, "SELECT COUNT(*) AS n FROM referrals WHERE inviter = ?", dev)).n;
    const pending = (await first(DB, "SELECT COUNT(*) AS n FROM referrals WHERE inviter = ? AND license_key = ''", dev)).n;
    const people = (await DB.prepare("SELECT invitee_name AS name, created_at AS at, license_key AS k FROM referrals WHERE inviter = ? ORDER BY id DESC LIMIT 100").bind(dev).all()).results
      .map((r) => ({ name: r.name, at: r.at, rewarded: !!r.k }));
    const keys = (await DB.prepare("SELECT l.license_key AS k, l.activated_at AS a, l.expires_at AS e, l.revoked AS rv FROM referrals r JOIN licenses l ON l.license_key = r.license_key WHERE r.inviter = ? ORDER BY r.id DESC LIMIT 60").bind(dev).all()).results
      .filter((r) => !r.rv)
      .map((r) => ({ key: r.k, status: r.a == null ? "unused" : (r.e != null && r.e <= now ? "expired" : "active"), expires: r.e || 0 }));
    const by = await first(DB, "SELECT 1 AS x FROM referrals WHERE invitee = ?", dev);
    // the shared link is a small landing page of this Worker that carries the code (see /i/CODE below)
    const share = code ? new URL(req.url).origin + "/i/" + code : (env.SHARE_URL || "");
    return J({ ok: true, now, code, total, pending, store_max: INV_MAX, keys, invited: people, invited_by: !!by, share_url: share });
  }
  return J({ error: "Not found" }, 404);
}

// ---- auto update info from the newest GitHub Release (cached 2 minutes) ----
let relCache = null, relAt = 0;
async function latestRelease(repo) {
  if (relCache && relCache.repo === repo && Date.now() - relAt < 120000) return relCache.data;
  try {
    const r = await fetch("https://api.github.com/repos/" + repo + "/releases/latest", {
      headers: { "user-agent": "vidro-license-server", accept: "application/vnd.github+json" },
    });
    if (!r.ok) return null;
    const j = await r.json();
    const m = String(j.tag_name || "").match(/^v?(.+?)[-+](\d+)$/);
    const apk = (j.assets || []).find((a) => /\.apk$/i.test(a.name));
    if (!m || !apk) return null;
    const body = String(j.body || "");
    const mn = body.match(/\[min=(\d+)\]/i);
    const data = {
      code: parseInt(m[2], 10), name: m[1], url: apk.browser_download_url,
      notes: body.replace(/\[force\]|\[min=\d+\]/gi, "").trim().slice(0, 500),
      force: /\[force\]/i.test(body), min: mn ? parseInt(mn[1], 10) : 0,
    };
    relCache = { repo, data }; relAt = Date.now();
    return data;
  } catch { return null; }
}

export default {
  async fetch(req, env, ctx) {
    const p = new URL(req.url).pathname;
    try {
      if (req.method === "GET" && p === "/admin") {
        return new Response(ADMIN_HTML, {
          headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store",
            "x-frame-options": "DENY", "x-robots-tag": "noindex" },
        });
      }
      // The APK is served from this domain (GitHub only builds it). /apk always gives the newest release.
      if ((req.method === "GET" || req.method === "HEAD") && (p === "/apk" || p === "/vidro.apk")) {
        const rel = env.GITHUB_REPO ? await latestRelease(env.GITHUB_REPO) : null;
        const src = rel && rel.url ? rel.url : (env.UPDATE_URL || "");
        if (!src) return J({ error: "No APK published yet" }, 404);
        const up = await fetch(src, { redirect: "follow", headers: { "user-agent": "vidro-license-server" } });
        if (!up.ok) return J({ error: "APK download failed (" + up.status + ")" }, 502);
        const h = new Headers();
        h.set("content-type", "application/vnd.android.package-archive");
        h.set("content-disposition", 'attachment; filename="Vidro' + (rel && rel.name ? "-" + rel.name : "") + '.apk"');
        h.set("cache-control", "no-store");
        const len = up.headers.get("content-length");
        if (len) h.set("content-length", len);
        return new Response(req.method === "HEAD" ? null : up.body, { headers: h });
      }
      // About / Privacy / Terms (source: pages/*.html, built into SITE by node build.js)
      if (req.method === "GET" && (p === "/about" || p === "/privacy" || p === "/terms")) {
        const key = p.slice(1), pg = SITE.pages[key];
        const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
        const mail = String(env.CONTACT_EMAIL || "").trim();
        const contact = mail ? '<a href="mailto:' + esc(mail) + '">' + esc(mail) + "</a>" : "the person who gave you your key";
        let html = SITE.layout.split("{{BODY}}").join(pg.body).split("{{TITLE}}").join(pg.title).split("{{CONTACT}}").join(contact);
        for (const k of ["about", "privacy", "terms"]) html = html.split("{{ON_" + k + "}}").join(k === key ? "on" : "");
        return new Response(html, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "public, max-age=300" } });
      }
      // Invite landing page: the friend opens this link, taps Download, the code is copied for the app (it applies it by itself)
      // Preview picture shown when an invite link is shared (WhatsApp, Telegram, Facebook...)
      if (req.method === "GET" && p === "/og.png") {
        const bin = Uint8Array.from(atob(OG_PNG_B64), (ch) => ch.charCodeAt(0));
        return new Response(bin, { headers: { "content-type": "image/png", "cache-control": "public, max-age=86400" } });
      }
      if (req.method === "GET" && /^\/i\/[A-Za-z0-9]{4,12}$/.test(p)) {
        const code = p.slice(3).toUpperCase();
        let dl = env.SHARE_URL || "";
        if (env.GITHUB_REPO || env.UPDATE_URL) dl = new URL(req.url).origin + "/apk";
        const html = INVITE_TPL.split("{{ORIGIN}}").join(new URL(req.url).origin).split("{{CODE}}").join(code).split("{{DL}}").join(dl.replace(/&/g, "&amp;").replace(/"/g, ""));
        return new Response(html, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
      }
      if (req.method === "GET" && p === "/api/update") {
        // AUTO mode: set ONE variable GITHUB_REPO = "owner/repo" (public repo). The newest GitHub Release is the update.
        //   tag      "v1.0.8-55"  -> version name 1.0.8, versionCode 55
        //   APK      the first .apk attached to the release
        //   notes    the release description  ([force] anywhere in it = everyone must update, [min=55] = apps older than 55 must update)
        // MANUAL mode (no GITHUB_REPO, or GitHub unreachable): UPDATE_CODE, UPDATE_NAME, UPDATE_URL, UPDATE_NOTES, UPDATE_FORCE ("1"), UPDATE_MIN_CODE
        if (env.GITHUB_REPO) {
          const r = await latestRelease(env.GITHUB_REPO);
          if (r) return J(Object.assign({}, r, { url: new URL(req.url).origin + "/apk" }));   // the app downloads from THIS domain
        }
        return J({ code: parseInt(env.UPDATE_CODE || "0", 10) || 0, name: env.UPDATE_NAME || "", url: env.UPDATE_URL || "", notes: env.UPDATE_NOTES || "", force: env.UPDATE_FORCE === "1", min: parseInt(env.UPDATE_MIN_CODE || "0", 10) || 0 });
      }
      // Customer support (tickets + live chat) has been removed from the apps. Older app versions that still call it just see "closed".
      if (req.method === "POST" && (p.startsWith("/api/support") || p.startsWith("/api/chat"))) {
        if (p === "/api/chat/poll") return J({ ok: true, chat: null, agent_online: false, open: false, messages: [] });
        return J({ ok: false, code: "off", error: "Support is closed." });
      }
      if (p.startsWith("/api/support") || p.startsWith("/api/chat") || p.startsWith("/admin/api/")) {
        await ensureSchema(env.DB);
        await sweepSupport(env.DB, false);
      }
      if (req.method === "POST" && p === "/api/activate") return await activate(req, env);
      if (req.method === "POST" && p.startsWith("/api/free/")) return await free(p, req, env);
      if (req.method === "POST" && p.startsWith("/api/invite/")) return await invite(p, req, env);
      if (req.method === "POST" && p === "/api/support") return await support(req, env, ctx);
      if (req.method === "POST" && p === "/api/support/msg") return await supportMsg(req, env, ctx);
      if (req.method === "POST" && p === "/api/support/thread") return await supportThread(req, env);
      if (req.method === "POST" && p === "/api/support/close") return await supportClose(req, env);
      if (req.method === "POST" && p === "/api/support/image") return await supportImage(req, env);
      if (req.method === "POST" && p === "/api/chat/start") return await chatStart(req, env, ctx);
      if (req.method === "POST" && p === "/api/chat/send") return await chatSend(req, env, ctx);
      if (req.method === "POST" && p === "/api/chat/poll") return await chatPoll(req, env);
      if (req.method === "POST" && p === "/api/chat/close") return await chatClose(req, env);
      if (req.method === "POST" && p === "/api/chat/image") return await chatImage(req, env);
      if (req.method === "POST" && p.startsWith("/admin/api/")) {
        if (!(await isAdmin(req, env))) { await sleep(500); return J({ error: "Unauthorized" }, 401); }
        return await admin(p.slice("/admin/api/".length), req, env);
      }
      if (p === "/") return new Response("Vidro license server");
      return J({ error: "Not found" }, 404);
    } catch (e) {
      // always answer with JSON so the app / admin panel can show a real reason
      return J({ ok: false, code: "server", error: "Server error: " + (e && e.message ? e.message : e) }, 500);
    }
  },
  // Optional: add a Cron Trigger (e.g. every hour) in Cloudflare so chats clear even when nobody opens the app
  async scheduled(event, env, ctx) {
    await ensureSchema(env.DB);
    await sweepSupport(env.DB, true);
  },
};

// Invite link preview picture (PNG, base64)
const OG_PNG_B64 = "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";

// String.raw keeps the backslashes of the regular expressions below. No backticks or dollar-brace inside!
const ADMIN_HTML = String.raw`<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><meta name="color-scheme" content="light dark">
<title>Vidro admin</title>
<style>
:root{--bg:#f3f4f9;--pn:#fff;--ln:#e2e5ee;--tx:#12151f;--mut:#667085;--in:#f6f7fb;--soft:#eceef6;--pri:#4a66f0;--pri2:#8a4dff;--prit:#fff;--ok:#0f9f7c;--wn:#cf860b;--bd:#dc4458;--un:#8792a6;--sh:0 1px 2px rgba(16,24,40,.05),0 4px 16px rgba(16,24,40,.05);--side:#0e1118;--sidetx:#c9cfdd;--r:12px}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--bg:#0b0d12;--pn:#14171e;--ln:#242935;--tx:#e8eaf0;--mut:#8a94a8;--in:#0f1218;--soft:#1b1f27;--pri:#6b8bff;--pri2:#a07bff;--prit:#0b0d12;--ok:#2ccb9d;--wn:#f0b44d;--bd:#ff6b78;--un:#8a94a8;--sh:none;--side:#0a0c10}}
:root[data-theme=dark]{--bg:#0b0d12;--pn:#14171e;--ln:#242935;--tx:#e8eaf0;--mut:#8a94a8;--in:#0f1218;--soft:#1b1f27;--pri:#6b8bff;--pri2:#a07bff;--prit:#0b0d12;--ok:#2ccb9d;--wn:#f0b44d;--bd:#ff6b78;--un:#8a94a8;--sh:none;--side:#0a0c10}
*{box-sizing:border-box}
html,body{height:100%}
body{margin:0;background:var(--bg);color:var(--tx);font:14px/1.45 Inter,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;-webkit-font-smoothing:antialiased}
svg.i{width:18px;height:18px;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round;flex:none}
input,select,textarea,button{font:inherit;color:var(--tx)}
input,select,textarea{border-radius:9px;border:1px solid var(--ln);background:var(--in);padding:9px 11px;min-width:0;width:100%}
input:focus,select:focus,textarea:focus,button:focus-visible{outline:2px solid var(--pri);outline-offset:1px}
textarea{min-height:70px;resize:vertical}
select{width:auto}
input[type=checkbox]{width:17px;height:17px;padding:0;accent-color:var(--pri);cursor:pointer}
.bt{display:inline-flex;align-items:center;justify-content:center;gap:6px;cursor:pointer;background:var(--pn);border:1px solid var(--ln);border-radius:9px;padding:8px 12px;font-weight:600;font-size:13px;white-space:nowrap}
.bt:hover{border-color:var(--pri)}
.bt:active{transform:scale(.97)}
.bt.pri{background:linear-gradient(135deg,var(--pri),var(--pri2));border-color:transparent;color:#fff}
.bt.bad{color:var(--bd)}.bt.sm{padding:5px 9px;font-size:12px}.bt.ic{padding:7px}
.bt[disabled]{opacity:.5;pointer-events:none}
label{display:block;font-size:12px;font-weight:600;color:var(--mut)}
label>input,label>select,label>textarea{display:block;margin-top:5px;font-weight:400;color:var(--tx)}
label>select{width:100%}
[hidden]{display:none!important}
a{color:var(--pri)}
.m{color:var(--mut);font-size:13px}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}

/* login */
#login{min-height:100%;display:grid;place-items:center;padding:20px}
.lg{width:min(380px,100%);background:var(--pn);border:1px solid var(--ln);border-radius:18px;padding:28px;box-shadow:var(--sh);text-align:center}
.logo{width:44px;height:44px;border-radius:13px;background:linear-gradient(135deg,#2f6b52,#5aa583);color:#fff;display:grid;place-items:center;font-weight:800;font-size:22px;margin:0 auto}
.lg h1{font-size:20px;margin:14px 0 4px}.lg .m{margin-bottom:16px}
.lg input{margin-bottom:10px;text-align:center}.lg .bt{width:100%;padding:11px}
.pwrow{display:flex;gap:8px;align-items:flex-start}.pwrow input{flex:1;min-width:0}.lg .pwrow .bt{width:auto;padding:8px 12px}
.lg .rem{display:flex;gap:8px;align-items:center;justify-content:center;font-size:12px;color:var(--mut);margin:0 0 12px;cursor:pointer}.lg .rem input{width:auto;margin:0}
#err{color:var(--bd);min-height:20px;margin-top:10px;font-size:13px}

/* shell */
.shell{display:grid;grid-template-columns:230px 1fr;min-height:100%}
.side{background:var(--side);color:var(--sidetx);padding:18px 12px;display:flex;flex-direction:column;gap:4px;position:sticky;top:0;height:100vh}
.brand{display:flex;align-items:center;gap:10px;padding:2px 8px 18px;color:#fff;font-weight:700;font-size:16px}
.brand .logo{width:32px;height:32px;border-radius:10px;font-size:16px;margin:0}
.nv{display:flex;align-items:center;gap:11px;padding:10px 12px;border-radius:10px;border:0;background:none;color:inherit;cursor:pointer;font-weight:600;font-size:14px;text-align:left;width:100%}
.nv:hover{background:rgba(255,255,255,.06)}
.nv.on{background:linear-gradient(135deg,rgba(61,128,98,.55),rgba(90,165,131,.35));color:#fff}
.nv .bdg{margin-left:auto}
.sp{flex:1}
.main{min-width:0;padding:22px 28px 90px;max-width:1500px;width:100%}
.top{display:flex;align-items:center;gap:12px;margin-bottom:18px;flex-wrap:wrap}
.top h1{font-size:22px;margin:0;letter-spacing:-.02em}
.top .sp{flex:1}
.mobbrand{display:none}
.bdg{min-width:20px;padding:0 6px;border-radius:99px;background:var(--bd);color:#fff;font-size:11px;font-weight:700;text-align:center;line-height:20px;display:inline-block}
.tabbar{display:none}

/* cards */
.pn{background:var(--pn);border:1px solid var(--ln);border-radius:var(--r);box-shadow:var(--sh)}
.pn>h2{font-size:14px;margin:0;padding:14px 16px;border-bottom:1px solid var(--ln);display:flex;align-items:center;gap:8px}
.pn>h2 .sp{flex:1}
.pb{padding:16px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:16px}
.stat{padding:14px 16px;position:relative;overflow:hidden;cursor:pointer}
.stat b{display:block;font-size:28px;line-height:1.1;font-variant-numeric:tabular-nums;letter-spacing:-.02em}
.stat span{color:var(--mut);font-size:12px;font-weight:600}
.stat::after{content:"";position:absolute;left:0;top:0;bottom:0;width:4px;background:var(--c,var(--pri))}
.cols{display:grid;grid-template-columns:1.2fr 1fr;gap:16px}
.list>*{border-bottom:1px solid var(--ln)}.list>*:last-child{border-bottom:0}
.li{display:flex;align-items:center;gap:10px;padding:11px 16px;cursor:pointer}
.li:hover{background:var(--soft)}
.li .sp{flex:1;min-width:0}
.li .k1{font:600 13px ui-monospace,Menlo,monospace;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.dot{width:8px;height:8px;border-radius:50%;background:var(--c,var(--un));flex:none}
.empty{padding:26px 16px;text-align:center;color:var(--mut)}
.qk{display:flex;gap:8px;flex-wrap:wrap}

/* keys */
.tb{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:12px}
.tb .search{flex:1;min-width:200px;max-width:380px}
.seg{display:inline-flex;background:var(--soft);border-radius:10px;padding:3px;gap:2px}
.seg button{border:0;background:none;padding:6px 12px;border-radius:8px;cursor:pointer;font-weight:600;font-size:13px;color:var(--mut)}
.seg button.on{background:var(--pn);color:var(--tx);box-shadow:var(--sh)}
.seg b{font-variant-numeric:tabular-nums;margin-left:4px;opacity:.7;font-weight:600}
.tbl{overflow:hidden}
.r{display:grid;grid-template-columns:34px minmax(210px,2.1fr) 130px minmax(150px,1.3fr) 76px 110px 150px;gap:12px;align-items:center;padding:11px 16px;border-bottom:1px solid var(--ln)}
.r:last-child{border-bottom:0}
.r.h{background:var(--soft);font-size:11px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;color:var(--mut);padding-top:9px;padding-bottom:9px;position:sticky;top:0;z-index:2}
.r:not(.h):hover{background:var(--soft)}
.r.sel{background:rgba(61,128,98,.12)}
.kk{font:700 13px ui-monospace,Menlo,monospace;cursor:pointer;word-break:break-all}
.kk:hover{color:var(--pri)}
.nt{color:var(--mut);font-size:12px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.st{display:inline-flex;align-items:center;gap:6px;font-size:12px;font-weight:700;color:var(--c);background:color-mix(in srgb,var(--c) 14%,transparent);padding:3px 9px;border-radius:99px;white-space:nowrap;width:fit-content}
.st::before{content:"";width:6px;height:6px;border-radius:50%;background:var(--c)}
.s-ok{--c:var(--ok)}.s-ex{--c:var(--bd)}.s-wn{--c:var(--wn)}.s-un{--c:var(--un)}
.pg{height:4px;background:var(--soft);border-radius:2px;margin-top:5px;overflow:hidden}.pg i{display:block;height:100%;background:var(--c,var(--pri));border-radius:2px}
.acts{display:flex;gap:6px;justify-content:flex-end}.acts .bt:nth-child(2){min-width:66px}
.bulk{position:sticky;bottom:14px;margin-top:14px;display:flex;gap:8px;align-items:center;flex-wrap:wrap;background:#1c2233;color:#eef1f8;padding:10px 14px;border-radius:14px;box-shadow:0 8px 30px rgba(0,0,0,.3);z-index:5}
.bulk .bt{background:rgba(255,255,255,.12);border-color:transparent;color:#eef1f8}
.bulk .bt.bad{color:#ff8d98}
.bulk select{background:rgba(255,255,255,.12);border-color:transparent;color:#eef1f8;padding:7px}
.bulk select option{color:#000}
.cl{display:none}

/* new key */
.nk{display:grid;grid-template-columns:minmax(300px,480px) 1fr;gap:16px;align-items:start}
.chips{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:14px}
.chip{padding:6px 12px;border-radius:99px;border:1px solid var(--ln);background:var(--in);cursor:pointer;font-size:13px;font-weight:600}
.chip.on{background:linear-gradient(135deg,var(--pri),var(--pri2));border-color:transparent;color:#fff}
.fg{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-bottom:12px}
.fg .w2{grid-column:span 2}
.two{display:grid;grid-template-columns:1fr 1.2fr;gap:8px}
.kb{display:flex;align-items:center;gap:8px;justify-content:space-between;padding:10px 12px;border:1px dashed var(--ln);border-radius:10px;background:var(--in);margin-bottom:8px}
.kb .mono{font-weight:700;word-break:break-all}
.code{font:800 26px ui-monospace,monospace;letter-spacing:.08em;color:var(--pri);margin:6px 0}
pre{white-space:pre-wrap;margin:6px 0;font:12px ui-monospace,monospace;color:var(--mut)}
.res{padding:12px;border-radius:10px;background:var(--in);border:1px dashed var(--ln);margin-top:12px}

/* drawer */
#veil{position:fixed;inset:0;background:rgba(5,8,15,.5);z-index:30;opacity:0;pointer-events:none;transition:opacity .2s}
#veil.on{opacity:1;pointer-events:auto}
#drawer{position:fixed;top:0;right:0;bottom:0;width:min(480px,100%);background:var(--pn);border-left:1px solid var(--ln);z-index:31;transform:translateX(102%);transition:transform .22s;overflow-y:auto;box-shadow:-10px 0 40px rgba(0,0,0,.25)}
#drawer.on{transform:none}
.dh{display:flex;align-items:flex-start;gap:10px;padding:18px 18px 12px;position:sticky;top:0;background:var(--pn);border-bottom:1px solid var(--ln);z-index:2}
.dh .sp{flex:1;min-width:0}
.ds{padding:14px 18px;border-bottom:1px solid var(--ln)}
.ds h3{margin:0 0 10px;font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--mut)}
.facts{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.facts div span{display:block;color:var(--mut);font-size:11px;font-weight:600}
.facts div b{font-weight:600;font-size:13px}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.dev{display:flex;align-items:center;gap:10px;justify-content:space-between;padding:8px 0;border-bottom:1px solid var(--ln)}
.dev:last-child{border:0}
.dev .mono{font-size:12px;word-break:break-all}

/* support */
.sup{display:grid;grid-template-columns:340px 1fr;gap:16px;height:calc(100vh - 130px);min-height:480px}
.sup>.pn{display:flex;flex-direction:column;min-height:0;overflow:hidden}
.tl{overflow-y:auto;flex:1}
.ti{display:block;width:100%;text-align:left;background:none;border:0;border-bottom:1px solid var(--ln);padding:12px 14px;cursor:pointer;border-left:3px solid transparent}
.ti:hover{background:var(--soft)}
.ti.on{background:var(--soft);border-left-color:var(--pri)}
.ti b{display:flex;gap:8px;align-items:center;font-size:13px}
.ti .pv{color:var(--mut);font-size:12px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;margin-top:2px}
.th{padding:14px 16px;border-bottom:1px solid var(--ln)}
.chat{flex:1;overflow-y:auto;padding:12px 16px;display:flex;flex-direction:column}
.bub{max-width:80%;width:fit-content;padding:8px 12px;border-radius:14px;margin:4px 0;white-space:pre-wrap;word-break:break-word}
.bub.user{background:var(--soft);margin-right:auto;border-bottom-left-radius:4px}
.bub.admin{background:linear-gradient(135deg,var(--pri),var(--pri2));color:#fff;margin-left:auto;border-bottom-right-radius:4px}
.bub small{display:block;opacity:.7;font-size:11px;margin-top:3px}
.sys{text-align:center;color:var(--mut);font-size:12px;margin:6px 0}
.rp{padding:12px 16px;border-top:1px solid var(--ln)}
.rp textarea{min-height:56px;margin:8px 0}
.qr{display:flex;gap:6px;flex-wrap:wrap}
.tt{display:flex;gap:4px;background:var(--soft);border-radius:10px;padding:3px;margin-top:10px}
.tt button{flex:1;display:inline-flex;align-items:center;justify-content:center;gap:6px;border:0;background:none;border-radius:8px;padding:7px;font-weight:600;font-size:13px;color:var(--mut);cursor:pointer}
.tt button.on{background:var(--pn);color:var(--tx);box-shadow:var(--sh)}
.kp{padding:14px 16px;overflow-y:auto;flex:1}
.kp .dev{display:flex;align-items:center;justify-content:space-between;gap:8px;background:var(--soft);border-radius:10px;padding:8px 10px;margin-bottom:6px}
.ks{display:grid;grid-template-columns:repeat(3,1fr);gap:8px;margin-bottom:14px}
.ks div{background:var(--soft);border-radius:10px;padding:8px 10px;min-width:0}
.ks span{display:block;font-size:10px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;color:var(--mut)}
.ks b{display:block;font-size:13px;margin-top:2px;word-break:break-word}.okc{color:var(--ok)}.bdc{color:var(--bd)}
.kt{background:var(--soft);border-radius:12px;padding:10px 12px;margin-bottom:10px}
.kth{display:flex;align-items:center;gap:6px;font-weight:700;font-size:13px;margin-bottom:8px}.kth .i{width:16px;height:16px}
.kl{margin-top:8px}.kth+.kl{margin-top:0}
.kl span{display:block;font-size:11px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;color:var(--mut);margin-bottom:4px}
.kc{display:flex;gap:8px}.kc select,.kc input{flex:1;width:auto;min-width:0}.kc .bt{flex:0 0 auto}
.kx{display:flex;gap:8px;margin-top:10px;flex-wrap:wrap}
.qr{flex-wrap:nowrap;overflow-x:auto;padding-bottom:4px;scrollbar-width:none}.qr::-webkit-scrollbar{display:none}.qr .chip{white-space:nowrap;flex:0 0 auto}
.ra{display:flex;gap:8px;align-items:center}.ra .pri{flex:1}

.back{display:none}

#toasts{position:fixed;left:50%;bottom:calc(24px + env(safe-area-inset-bottom,0px));transform:translateX(-50%);display:flex;flex-direction:column;gap:8px;z-index:60;align-items:center;pointer-events:none}
.toast{background:var(--tx);color:var(--bg);padding:9px 16px;border-radius:10px;font-size:14px;box-shadow:0 6px 24px rgba(0,0,0,.3);animation:up .2s}
@keyframes up{from{opacity:0;transform:translateY(8px)}}
@media (prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}

/* More page (phone) */
.mg{display:grid;grid-template-columns:repeat(2,1fr);gap:12px;max-width:640px}
.mc{background:var(--pn);border:1px solid var(--ln);border-radius:16px;padding:16px 14px;text-align:left;display:flex;flex-direction:column;gap:6px;color:var(--tx);cursor:pointer;box-shadow:var(--sh);font:inherit}
.mc:active{background:var(--soft)}
.mc b{font-size:15px;margin-top:6px}
.mc .m{font-size:12px;line-height:1.35}
.mi{width:42px;height:42px;border-radius:13px;display:grid;place-items:center;background:linear-gradient(135deg,var(--pri),var(--pri2));color:#fff}
.mi svg.i{width:20px;height:20px}
/* tablet / phone */
@media (max-width:1100px){.cols,.nk{grid-template-columns:1fr}.sup{grid-template-columns:280px 1fr}}
@media (max-width:860px){
 .shell{display:block}
 .side{display:none}
 .main{padding:14px 14px 100px}
 .mobbrand{display:flex;align-items:center;gap:8px;font-weight:700}
 .mobbrand .logo{width:28px;height:28px;font-size:14px;border-radius:9px;margin:0}
 .tabbar{display:flex;position:fixed;left:0;right:0;bottom:0;background:var(--pn);border-top:1px solid var(--ln);padding:6px 6px calc(6px + env(safe-area-inset-bottom,0px));z-index:20}
 .tabbar button{flex:1;background:none;border:0;display:flex;flex-direction:column;align-items:center;gap:2px;font-size:11px;font-weight:600;color:var(--mut);padding:5px 0;cursor:pointer;position:relative}
 .tabbar button.on{color:var(--pri)}
 .top{flex-wrap:nowrap;gap:8px}.top h1{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.top .bt:not(.ic){padding:8px 10px}.top .lbl{display:none}
 .tabbar .bdg{position:absolute;top:0;left:56%}
 .r.h{display:none}
 .r{grid-template-columns:30px 1fr auto;gap:6px 10px;padding:13px 14px}
 .r>.c-k{grid-column:2}.r>.c-s{grid-column:3;grid-row:1}
 .r>.c-t,.r>.c-p,.r>.c-l{grid-column:2/4;font-size:12px}
 .r>.c-a{grid-column:2/4}.acts{justify-content:flex-start}
 .r>.c-c{grid-row:1/4}
 .cl{display:inline;color:var(--mut)}
 .sup{display:block;height:auto}
 .sup>.pn{height:calc(100vh - 190px);min-height:420px}
 .sup.thr #tlistp{display:none}.sup:not(.thr) #tpane{display:none}
 .back{display:inline-flex}
 .fg{grid-template-columns:1fr 1fr}
 .top h1{font-size:19px}
 .bulk{bottom:70px}
}

/* ===== v4 look: same dark-green palette as the Android app (#101715 / #1D2924 / #3D8062) ===== */
:root{--pri:#2f6b52;--pri2:#3D8062;--r:10px;--bg:#eef2ee;--pn:#fff;--ln:#d9e1db;--tx:#18211E;--mut:#5d6b62;--in:#f3f6f3;--soft:#e6ece7;--side:#18211E;--sidetx:#cdd8cf;--ok:#3D8062;--un:#77847A}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--pri:#3D8062;--pri2:#5aa583;--prit:#fff;--bg:#101715;--pn:#1D2924;--ln:#324139;--tx:#EDF1EA;--mut:#A3AEA5;--in:#101715;--soft:#29372F;--side:#0b110f;--ok:#5aa583;--un:#77847A}}
:root[data-theme=dark]{--pri:#3D8062;--pri2:#5aa583;--prit:#fff;--bg:#101715;--pn:#1D2924;--ln:#324139;--tx:#EDF1EA;--mut:#A3AEA5;--in:#101715;--soft:#29372F;--side:#0b110f;--ok:#5aa583;--un:#77847A}
body{font-size:13px}
svg.i{width:16px;height:16px}
input,select,textarea{padding:7px 10px;border-radius:8px;font-size:13px}
textarea{min-height:56px}
.bt{padding:6px 10px;font-size:12px;border-radius:8px;gap:5px}
.bt.sm{padding:4px 8px;font-size:11px}
.shell{grid-template-columns:190px 1fr}
.side{padding:14px 8px}
.brand{font-size:14px;padding:2px 8px 12px}
.brand .logo{width:26px;height:26px;font-size:13px;border-radius:8px}
.nv{padding:7px 10px;font-size:13px;border-radius:8px;gap:9px}
.nv.on{background:rgba(61,128,98,.45)}
.main{padding:16px 20px 80px}
.top{margin-bottom:12px}
.top h1{font-size:18px}
.pn>h2{font-size:13px;padding:10px 12px}
.pb{padding:12px}
.stats{grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:8px;margin-bottom:12px}
.stat{padding:10px 12px}
.stat b{font-size:21px}
.stat span{font-size:11px}
.cols{gap:12px}
.li{padding:8px 12px}
.r{padding:8px 12px;gap:10px}
.st{font-size:11px;padding:2px 8px}
.chip{padding:4px 10px;font-size:12px}
.lg{padding:22px;border-radius:14px}
.logo{width:36px;height:36px;font-size:18px;border-radius:11px}
.lg h1{font-size:17px}
.dh{padding:12px 14px 8px}
.ds{padding:10px 14px}
.sup{grid-template-columns:290px 1fr;gap:12px}
.ti{padding:9px 12px}
.th{padding:10px 12px}
.chat{padding:8px 12px}
.bub{padding:6px 10px;border-radius:12px;font-size:13px;max-width:78%}
.rp{padding:8px 12px}
.rp textarea{min-height:44px}
.rp .row{margin-top:6px}
.code{font-size:21px}
@media(max-width:820px){.main{padding:12px 12px 80px}.sup{grid-template-columns:1fr}}

/* ===== v7: Tickets (queue) + Live chat (WhatsApp style, full view) ===== */
:root{--lcbg:#e9e5dc;--lcdot:rgba(0,0,0,.05);--lcout:#d8f5de;--lcin:#fff;--lcouttx:#0f2a1c;--lcintx:#18211E}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--lcbg:#0b1411;--lcdot:rgba(255,255,255,.04);--lcout:#14573f;--lcin:#1d2924;--lcouttx:#eafff4;--lcintx:#EDF1EA}}
:root[data-theme=dark]{--lcbg:#0b1411;--lcdot:rgba(255,255,255,.04);--lcout:#14573f;--lcin:#1d2924;--lcouttx:#eafff4;--lcintx:#EDF1EA}
.lc{display:grid;grid-template-columns:300px minmax(0,1fr);height:calc(100vh - 92px);min-height:440px;border:1px solid var(--ln);border-radius:12px;overflow:hidden;background:var(--pn);position:relative}
.lc.kopen{grid-template-columns:300px minmax(0,1fr) 330px}
.lc:not(.kopen) .lcs{display:none}
.lc>*{min-width:0;min-height:0}
.lc.full{position:fixed;inset:0;z-index:26;height:auto;border-radius:0;border:0}
.lcl{display:flex;flex-direction:column;border-right:1px solid var(--ln);background:var(--pn)}
.lcl-h{display:flex;align-items:center;gap:8px;padding:10px 12px;border-bottom:1px solid var(--ln);font-weight:700;font-size:14px}
.lcl-t{display:flex;align-items:center;gap:6px;flex-wrap:wrap;padding:6px 10px;border-bottom:1px solid var(--ln)}
.lcl-t select{padding:3px 6px;font-size:12px}
.lci{display:flex;gap:10px;width:100%;text-align:left;background:none;border:0;border-bottom:1px solid var(--ln);padding:10px 12px;cursor:pointer;align-items:center}
.lci:hover,.lci.on{background:var(--soft)}
.av{flex:none;width:38px;height:38px;border-radius:50%;display:grid;place-items:center;color:#fff;font-weight:700;font-size:15px}
.lcb{flex:1;min-width:0;display:flex;flex-direction:column;gap:2px}
.lt{display:flex;align-items:baseline;gap:8px}
.lt b{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:13px}
.lt small{color:var(--mut);font-size:11px;flex:none}
.ls{display:flex;align-items:center;gap:6px;color:var(--mut);font-size:12px}
.pv2{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.ub{flex:none;min-width:18px;height:18px;padding:0 5px;border-radius:9px;background:var(--pri2);color:#fff;font-size:11px;font-weight:700;display:grid;place-items:center}
.lt2{font-size:11px;font-weight:700}.lcw{color:var(--wn)}.lcd{color:var(--un)}
.lcmain{display:flex;flex-direction:column;background:var(--lcbg)}
.lcempty{margin:auto;color:var(--mut);text-align:center;padding:20px}
.lch{display:flex;align-items:center;gap:8px;padding:8px 12px;background:var(--pn);border-bottom:1px solid var(--ln)}
.lcht{min-width:0}
.lcht b{display:block;font-size:14px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.lcht small{color:var(--mut);font-size:12px}
.lcm{flex:1;overflow-y:auto;padding:10px 6%;background-color:var(--lcbg);background-image:radial-gradient(var(--lcdot) 1.3px,transparent 1.3px);background-size:20px 20px}
.mrow{display:flex;margin:2px 0}.mrow.out{justify-content:flex-end}
.bb{max-width:min(78%,560px);padding:6px 9px 5px;border-radius:10px;font-size:13.5px;line-height:1.38;white-space:pre-wrap;word-break:break-word;box-shadow:0 1px 1px rgba(0,0,0,.12)}
.in .bb{background:var(--lcin);color:var(--lcintx);border-top-left-radius:2px}
.out .bb{background:var(--lcout);color:var(--lcouttx);border-top-right-radius:2px}
.bb a{color:inherit;text-decoration:underline}
.mt{float:right;margin:7px 0 -3px 10px;font-size:10.5px;opacity:.65;display:inline-flex;align-items:center;gap:3px;line-height:1}
.tk{display:inline-flex}.tk svg.i{width:15px;height:15px;stroke-width:2.4}
.tk.rd{color:#34b7f1;opacity:1}
.dsep{text-align:center;margin:10px 0 6px}
.dsep span{background:var(--pn);color:var(--mut);font-size:11.5px;padding:3px 10px;border-radius:8px;box-shadow:0 1px 1px rgba(0,0,0,.1)}
.sysm{text-align:center;margin:6px 0}
.sysm span{background:rgba(255,206,86,.25);color:var(--tx);font-size:11.5px;padding:3px 10px;border-radius:8px}
.mimg img{display:block;max-width:100%;max-height:260px;border-radius:7px;cursor:zoom-in;margin-bottom:4px}
.ph{padding:18px 30px}
.typ{display:inline-flex;gap:4px;padding:10px 12px}
.typ i{width:6px;height:6px;border-radius:50%;background:var(--mut);animation:tp 1.2s infinite}
.typ i:nth-child(2){animation-delay:.2s}.typ i:nth-child(3){animation-delay:.4s}
@keyframes tp{0%,60%,100%{opacity:.3;transform:none}30%{opacity:1;transform:translateY(-3px)}}
.pend .bb{opacity:.7}
.lcc{display:flex;align-items:flex-end;gap:8px;padding:8px 10px;background:var(--pn);border-top:1px solid var(--ln)}
.lcc textarea{flex:1;min-height:38px;max-height:120px;resize:none;border-radius:20px;padding:9px 14px;line-height:1.3}
.lcsend{flex:none;width:40px;height:40px;border-radius:50%;border:0;background:linear-gradient(135deg,var(--pri),var(--pri2));color:#fff;display:grid;place-items:center;cursor:pointer}
.lcsend svg.i{width:18px;height:18px}
.lcq{display:flex;gap:6px;overflow-x:auto;padding:6px 10px;background:var(--pn);border-top:1px solid var(--ln);scrollbar-width:none}
.lcq .chip{white-space:nowrap;flex:0 0 auto}
.lcclosed{padding:10px 12px;text-align:center;background:var(--pn);border-top:1px solid var(--ln)}
.lcs{overflow-y:auto;border-left:1px solid var(--ln);background:var(--pn)}
.mn{position:relative}
.mn summary{list-style:none;cursor:pointer}.mn summary::-webkit-details-marker{display:none}
.mnb{position:absolute;right:0;top:100%;z-index:5;background:var(--pn);border:1px solid var(--ln);border-radius:10px;padding:6px;display:grid;gap:6px;min-width:150px;box-shadow:var(--sh)}
.lcbk{display:none}
#lbx{position:fixed;inset:0;background:rgba(0,0,0,.88);z-index:70;display:grid;place-items:center;cursor:zoom-out}
#lbx img{max-width:94vw;max-height:92vh;border-radius:8px}
.qtag{font-size:11px;font-weight:700;color:var(--wn)}
@media (max-width:1250px){
 .lc,.lc.kopen{grid-template-columns:290px minmax(0,1fr)}
 .lc.kopen .lcs{position:absolute;top:0;right:0;bottom:0;width:min(340px,92%);z-index:3;box-shadow:-10px 0 30px rgba(0,0,0,.3)}
}
@media (max-width:860px){
 .lc,.lc.kopen{display:block;height:calc(100vh - 170px);height:calc(100dvh - 170px)}
 .lc>*{height:100%}
 .lc[data-pane=list] .lcmain,.lc[data-pane=list] .lcs,.lc[data-pane=chat] .lcl,.lc[data-pane=chat] .lcs,.lc[data-pane=key] .lcl,.lc[data-pane=key] .lcmain{display:none}
 .lc[data-pane=key] .lcs{display:block;position:static;width:auto;box-shadow:none}
 .lc.full{height:auto}
 .lcbk{display:inline-flex}
 .lbl2{display:none}
 .lcm{padding:8px 10px}
 .bb{max-width:86%}
}

/* ===== v8: Support (live chat) redesign, app palette ===== */
:root{--lcbg:#eef2ee;--lcdot:rgba(24,33,30,.045);--lcout:#3D8062;--lcouttx:#fff;--lcin:#fff;--lcintx:#18211E}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--lcbg:#101715;--lcdot:rgba(255,255,255,.035);--lcout:#2f6b52;--lcouttx:#f2fff8;--lcin:#1D2924;--lcintx:#EDF1EA}}
:root[data-theme=dark]{--lcbg:#101715;--lcdot:rgba(255,255,255,.035);--lcout:#2f6b52;--lcouttx:#f2fff8;--lcin:#1D2924;--lcintx:#EDF1EA}
.lc{border-radius:16px;box-shadow:var(--sh)}
.lcl-h{padding:14px 14px 8px;border-bottom:0}
.lcl-ti{font-size:18px;font-weight:800;letter-spacing:-.02em}
.lcsw{padding:4px 12px 10px}
.swt{display:flex;align-items:center;gap:12px;background:var(--soft);border:1px solid var(--ln);border-radius:14px;padding:10px 12px;cursor:pointer;margin:0;position:relative}
.swt input{position:absolute;opacity:0;width:0;height:0}
.sw{flex:none;position:relative;width:42px;height:24px;border-radius:99px;background:var(--un);transition:background .25s}
.sw:after{content:"";position:absolute;top:3px;left:3px;width:18px;height:18px;border-radius:50%;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.3);transition:transform .25s cubic-bezier(.22,1,.36,1)}
.swt input:checked+.sw{background:var(--pri2)}
.swt input:checked+.sw:after{transform:translateX(18px)}
.swt input:focus-visible+.sw{outline:2px solid var(--pri);outline-offset:2px}
.swl{display:flex;flex-direction:column;line-height:1.25}
.swl b{font-size:13.5px;color:var(--tx)}
.swl small{font-size:11.5px;color:var(--mut);font-weight:500}
.lcl-t{padding:4px 12px 8px;border-bottom:0}
.lcl-t2{display:flex;align-items:center;gap:6px;padding:0 12px 10px;border-bottom:1px solid var(--ln)}
.lcl-t2 label{display:inline-flex;align-items:center;gap:6px;margin:0}
.lcl-t2 select{padding:3px 6px;font-size:12px}
.seg{display:inline-flex;background:var(--soft);border-radius:10px;padding:3px;gap:2px}
.seg button{border:0;background:none;padding:5px 11px;border-radius:8px;font-size:12px;font-weight:700;color:var(--mut);cursor:pointer}
.seg button.on{background:var(--pn);color:var(--tx);box-shadow:0 1px 3px rgba(0,0,0,.12)}
.lci{margin:0;padding:11px 14px;gap:12px;border-bottom:1px solid var(--ln);position:relative;transition:background .15s}
.lci.on{background:var(--soft)}
.lci.on:before{content:"";position:absolute;left:0;top:8px;bottom:8px;width:3px;border-radius:0 3px 3px 0;background:var(--pri2)}
.av{width:42px;height:42px;font-size:16px;background:linear-gradient(145deg,var(--pri),var(--pri2))!important}
.lt b{font-size:14px}
.ub{background:var(--pri2);box-shadow:0 0 0 3px rgba(61,128,98,.18)}
.lt2{display:inline-block;margin-top:3px;padding:1px 8px;border-radius:99px;background:rgba(207,134,11,.14)}
.lt2.lcd{background:var(--soft)}
.lch{padding:10px 14px;gap:10px}
.lcht b{font-size:15px}
.lcm{padding:14px 7%}
.bb{padding:8px 12px 6px;border-radius:16px;font-size:14px;box-shadow:0 1px 2px rgba(16,24,40,.08)}
.in .bb{border-top-left-radius:5px;border:1px solid var(--ln)}
.out .bb{border-top-right-radius:5px}
.mrow{animation:mIn .28s cubic-bezier(.22,1,.36,1)}
@keyframes mIn{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}
.dsep span{background:var(--pn);border:1px solid var(--ln);box-shadow:none;font-weight:600}
.lcc{padding:10px 12px;gap:8px;align-items:flex-end}
.lcc textarea{border-radius:22px;padding:10px 16px;background:var(--in)}
.lcsend{width:42px;height:42px;box-shadow:0 4px 12px rgba(61,128,98,.35);transition:transform .15s}
.lcsend:active{transform:scale(.92)}
.lcempty{font-size:15px}
.lcempty .m{display:block;margin-top:6px}
.lcl-t2 label{white-space:nowrap}
.lch .lbl2{display:none}
.lch .bt.sm{padding:6px 8px}
@media(max-width:860px){#lcfullb{display:none}.lcht{flex:1}.lch .sp{display:none}}
@media(prefers-reduced-motion:reduce){.mrow{animation:none}.sw,.sw:after{transition:none}}
</style></head><body>

<div id="login"><div class="lg"><div class="logo">V</div><h1>Vidro admin</h1><div class="m">Sign in to manage licenses and support.</div>
<div class="pwrow"><input id="pw" type="password" placeholder="Admin password" autocomplete="current-password"><button id="pws" type="button" class="bt">Show</button></div><label class="rem"><input id="rem" type="checkbox"> Remember me on this device</label><button id="go" class="bt pri">Sign in</button><div id="err"></div></div></div>

<div id="app" hidden>
<div class="shell">
<aside class="side"><div class="brand"><div class="logo">V</div>Vidro admin</div><div id="nav"></div><div class="sp"></div>
<button class="nv" data-a="refresh"><svg class="i"><use href="#i-refresh"/></svg>Refresh</button>
<button class="nv" data-a="theme"><svg class="i"><use href="#i-moon"/></svg>Dark / light</button>
<button class="nv" data-a="logout"><svg class="i"><use href="#i-logout"/></svg>Log out</button></aside>

<main class="main">
<div class="top"><div class="mobbrand"><div class="logo">V</div></div><h1 id="vt">Dashboard</h1><div class="sp"></div>
<button class="bt" data-a="refresh"><svg class="i"><use href="#i-refresh"/></svg><span class="lbl">Refresh</span></button>
<button class="bt ic" data-a="theme" title="Dark / light"><svg class="i"><use href="#i-moon"/></svg></button>
<button class="bt ic" data-a="logout" title="Log out"><svg class="i"><use href="#i-logout"/></svg></button></div>

<section id="v-dash">
<div class="stats" id="stats"></div>
<div class="cols">
<div style="display:grid;gap:16px;align-content:start">
<div class="pn"><h2>Quick key <span class="m" style="font-weight:400">one tap, copied to clipboard</span></h2><div class="pb"><div class="qk" id="quick"></div><div id="qres"></div></div></div>
<div class="pn"><h2>Ending soon <span class="m" style="font-weight:400">next 24 hours</span></h2><div class="list" id="soon"></div></div>
</div>
<div class="pn" style="align-self:start"><h2>Recent phone activity</h2><div class="list" id="act"></div></div>
</div>
<div class="pn" style="margin-top:16px;max-width:560px"><h2>Admin password <span class="m" style="font-weight:400">your Cloudflare ADMIN_PASSWORD secret keeps working as a backup</span></h2><div class="pb"><div class="row" style="gap:8px;flex-wrap:nowrap"><input id="npw" type="password" placeholder="New password (6+ characters)" autocomplete="new-password" style="flex:1;min-width:0"><button class="bt" data-a="npwshow">Show</button><button class="bt pri" data-a="setpw">Change</button></div></div></div>
</section>

<section id="v-devices" hidden>
<div class="pn"><h2>Device / key login history <span class="m" style="font-weight:400">Explicit sign-ins only · automatic background checks are hidden</span></h2>
<div class="pb"><div class="row" style="margin-bottom:10px"><input id="devq" placeholder="Search key, device name or device ID" style="flex:1;min-width:220px"><button class="bt" data-a="devrefresh">Refresh log</button></div><div class="list" id="devrows"></div></div></div>
</section>

<section id="v-free" hidden>
<div class="stats" id="fstats"></div>
<div class="pn"><h2>Free key settings <span class="m" style="font-weight:400">Ads are watched in the app; each key works for the time below, then the phone can watch the ads again</span></h2><div class="pb">
<div class="row" style="gap:10px;flex-wrap:wrap;align-items:flex-end">
<label>Free keys<select id="fe"><option value="1">On</option><option value="0">Off</option></select></label>
<label>Ads to watch<input id="fads" type="number" min="1" max="10" style="width:90px"></label>
<label>Max keys per day (0 = no limit)<input id="fcap" type="number" min="0" style="width:120px"></label>
<label>Min seconds for all ads<input id="fmin" type="number" min="0" max="600" style="width:110px"></label>
<label>Key lasts (minutes)<input id="fdur" type="number" min="1" max="1440" style="width:110px"></label>
</div>
<div class="row" style="gap:10px;flex-wrap:wrap;align-items:flex-end;margin-top:10px">
<label>Unity Game ID<input id="fgid" placeholder="e.g. 5123456" style="width:160px"></label>
<label>Rewarded placement ID<input id="fpl" placeholder="Rewarded_Android" style="width:190px"></label>
<label>Ads mode<select id="ftest"><option value="1">Test ads</option><option value="0">Real ads</option></select></label>
<button class="bt pri" data-a="freesave">Save</button>
<button class="bt" data-a="freeresettoday" title="Start the daily key counter again from 0">Reset today's limit</button>
</div>
<div class="m" style="margin-top:8px">The app shows the free-key button only when this is On and a Game ID is set.</div>
</div></div>
<div class="pn"><h2>Free keys given <span class="m" style="font-weight:400">newest first</span></h2><div class="pb"><div class="row" style="margin-bottom:10px"><input id="fq" placeholder="Search key, phone name or device ID" style="flex:1;min-width:220px"><button class="bt" data-a="freerefresh">Refresh</button></div><div class="list" id="frows"></div></div></div>
</section>

<section id="v-keys" hidden>
<div class="tb"><input id="q" class="search" placeholder="Search key, note or phone ID  ( / )">
<div class="seg" id="seg"></div>
<select id="sort"><option value="new">Newest first</option><option value="old">Oldest first</option><option value="end">Ending soonest</option><option value="seen">Recently active</option><option value="note">Note A-Z</option></select>
<span class="sp" style="flex:1"></span>
<button class="bt" data-a="export"><svg class="i"><use href="#i-down"/></svg>Export CSV</button>
<button class="bt pri" data-v="new"><svg class="i"><use href="#i-plus"/></svg>New key</button></div>
<div class="pn tbl"><div class="r h"><span><input type="checkbox" id="selall" title="Select all shown"></span><span>Key</span><span>Status</span><span>Time</span><span>Phones</span><span>Last seen</span><span></span></div><div id="rows"></div></div>
<div class="bulk" id="bulk" hidden></div>
</section>

<section id="v-new" hidden><div class="nk">
<div class="pn"><h2>Create keys</h2><div class="pb">
<div class="chips" id="chips"></div>
<div class="fg">
<label class="w2">Duration<div class="two"><input id="amt" type="number" min="1" value="30"><select id="unit" style="width:100%"><option value="minute">Minutes</option><option value="hour">Hours</option><option value="day" selected>Days</option><option value="lifetime">Lifetime</option></select></div></label>
<label>Phones per key<input id="dev" type="number" min="1" value="1"></label>
<label>How many keys<input id="cnt" type="number" min="1" max="50" value="1"></label>
<label class="w2">Customer note<input id="note" placeholder="optional, e.g. name or WhatsApp number"></label>
</div>
<div class="m" id="hint" style="margin-bottom:12px"></div>
<button id="mk" class="bt pri" style="width:100%;padding:11px">Generate</button></div></div>
<div class="pn"><h2>Result</h2><div class="pb" id="made"><div class="m">New keys appear here with a ready-to-send customer message.</div></div></div>
</div></section>

<section id="v-support" hidden>
<div class="sup" id="supwrap">
<div class="pn" id="tlistp"><h2>Ticket queue <span class="sp"></span><span class="seg"><button data-tf="open" class="on">Queue</button><button data-tf="done">Closed</button><button data-tf="all">All</button></span></h2>
<div class="row" style="padding:8px 12px;border-bottom:1px solid var(--ln)"><button class="bt sm" data-a="alerts">Turn on alerts</button><button class="bt sm" data-a="trefresh">Refresh</button><button class="bt sm bad" data-a="tclearall" title="Delete all closed requests and their messages">Clear all closed</button><label class="m" style="display:inline-flex;align-items:center;gap:5px;margin-left:auto">At once <select id="tkmax" title="Tickets handled at the same time"><option>1</option><option>2</option><option>3</option><option>4</option><option>5</option></select></label></div>
<div class="tl" id="tl"></div></div>
<div class="pn" id="tpane"><div class="empty" style="margin:auto">Pick a request on the left.</div></div>
</div></section>

<section id="v-live" hidden>
<div class="lc kopen" id="lcwrap" data-pane="list">
<div class="lcl" id="lclist">
<div class="lcl-h"><span class="lcl-ti">Support</span><span style="flex:1"></span><button class="bt sm ic" data-l="full" id="lcfullb2" title="Full view"><svg class="i"><use href="#i-full"/></svg></button></div>
<div class="lcsw"><label class="swt"><input type="checkbox" id="lcon" checked><span class="sw"></span><span class="swl"><b id="lcont">Support is open</b><small id="lconh">Customers can write to you</small></span></label></div>
<div class="lcl-t"><span class="seg"><button data-lf="active" class="on">Active</button><button data-lf="done">Closed</button><button data-lf="all">All</button></span><span style="flex:1"></span><span class="m" id="lcstat"></span></div>
<div class="lcl-t2"><label class="m">At once <select id="lcmax"><option>1</option><option>2</option><option>3</option><option>4</option><option>5</option><option>6</option><option>8</option><option>10</option></select></label><span style="flex:1"></span><button class="bt sm" data-a="alerts">Alerts</button><button class="bt sm bad" data-l="clearall" title="Delete all closed chats">Clear closed</button></div>
<div class="tl" id="lcl"></div></div>
<div class="lcmain" id="lcmain"><div class="lcempty">Pick a chat on the left.<br><span class="m">Customers who write to Support in the app appear here.</span></div></div>
<div class="lcs" id="lcside"></div>
</div></section>

<section id="v-more" hidden>
<div class="mg" id="mgrid"></div>
</section>

<section id="v-reset" hidden><div class="pn" style="max-width:640px"><h2>Phone reset support</h2><div class="pb">
<div class="m" style="margin-bottom:10px">Paste the 8-digit request code from the customer's app, press <b>Find customer</b>, then <b>Authorize this phone</b>. A Device ID or a whole support message works too.</div>
<textarea id="sup" placeholder="Request code, e.g. 4821 3907"></textarea>
<label style="margin-top:10px">Key (only needed with a Device ID)<input id="supkey" placeholder="VID-XXXX-XXXX-XXXX-XXXX"></label>
<div class="row" style="margin-top:12px"><button class="bt pri" id="find">Find customer</button></div>
<div id="supres"></div></div></div></section>
</main></div>

<nav class="tabbar" id="tabbar"></nav>
<div id="veil"></div><aside id="drawer"></aside>
</div>
<div id="toasts"></div>

<svg width="0" height="0" style="position:absolute" aria-hidden="true"><defs>
<symbol id="i-dash" viewBox="0 0 24 24"><path d="M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z"/></symbol>
<symbol id="i-keys" viewBox="0 0 24 24"><path d="M21 2l-2 2m-7.6 7.6a5.5 5.5 0 1 1-7.8 7.8 5.5 5.5 0 0 1 7.8-7.8zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/></symbol>
<symbol id="i-more" viewBox="0 0 24 24"><path stroke-width="3.4" d="M5 12h.01M12 12h.01M19 12h.01"/></symbol>
<symbol id="i-list" viewBox="0 0 24 24"><path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/></symbol>
<symbol id="i-gift" viewBox="0 0 24 24"><path d="M20 12v10H4V12M2 7h20v5H2zM12 22V7M12 7H7.5a2.5 2.5 0 0 1 0-5C11 2 12 7 12 7zM12 7h4.5a2.5 2.5 0 0 0 0-5C13 2 12 7 12 7z"/></symbol>
<symbol id="i-plus" viewBox="0 0 24 24"><path d="M12 5v14M5 12h14"/></symbol>
<symbol id="i-chat" viewBox="0 0 24 24"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></symbol>
<symbol id="i-phone" viewBox="0 0 24 24"><path d="M7 2h10a1 1 0 0 1 1 1v18a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1V3a1 1 0 0 1 1-1zM12 18h.01"/></symbol>
<symbol id="i-refresh" viewBox="0 0 24 24"><path d="M23 4v6h-6M1 20v-6h6M3.5 9a9 9 0 0 1 14.9-3.4L23 10M1 14l4.6 4.4A9 9 0 0 0 20.5 15"/></symbol>
<symbol id="i-img" viewBox="0 0 24 24"><rect x="3" y="3" width="18" height="18" rx="3"/><circle cx="9" cy="9" r="1.6"/><path d="M21 15l-5-5L5 21"/></symbol>
<symbol id="i-logout" viewBox="0 0 24 24"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/></symbol>
<symbol id="i-moon" viewBox="0 0 24 24"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></symbol>
<symbol id="i-x" viewBox="0 0 24 24"><path d="M18 6L6 18M6 6l12 12"/></symbol>
<symbol id="i-copy" viewBox="0 0 24 24"><path d="M9 9h11v11H9zM5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1"/></symbol>
<symbol id="i-down" viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M7 10l5 5 5-5M12 15V3"/></symbol>
<symbol id="i-back" viewBox="0 0 24 24"><path d="M15 18l-6-6 6-6"/></symbol>
<symbol id="i-ticket" viewBox="0 0 24 24"><path d="M4 6h16v4a2 2 0 0 0 0 4v4H4v-4a2 2 0 0 0 0-4zM14 6v12"/></symbol>
<symbol id="i-send" viewBox="0 0 24 24"><path d="M22 2L11 13M22 2l-7 20-4-9-9-4z"/></symbol>
<symbol id="i-full" viewBox="0 0 24 24"><path d="M8 3H5a2 2 0 0 0-2 2v3m18 0V5a2 2 0 0 0-2-2h-3m0 18h3a2 2 0 0 0 2-2v-3M3 16v3a2 2 0 0 0 2 2h3"/></symbol>
<symbol id="i-bolt" viewBox="0 0 24 24"><path d="M13 2L3 14h9l-1 8 10-12h-9z"/></symbol>
<symbol id="i-tick" viewBox="0 0 24 24"><path d="M5 12.5l4.5 4.5L19 7.5"/></symbol>
<symbol id="i-ticks" viewBox="0 0 24 24"><path d="M2 12.5l4.5 4.5L16 7.5M10 15.5l1.5 1.5L21.5 7.5"/></symbol>
</defs></svg>

<script>
var PW=sessionStorage.getItem("pw")||(function(){try{return localStorage.getItem("pwr")||""}catch(e){return ""}})(),ALL=[],SKEW=0,VIEW="dash",TAB="all",SORT="new",SEL={},DK=null,DINFO=null,ACT=[],DEVLOG=[],FREE=null,TK=[],MS=[],TSEL=null,TF="open",TT="chat",LASTMSG=null,DRAFT={},OPENN=0;
var PRESETS=[["1 min",1,"minute"],["5 min",5,"minute"],["30 min",30,"minute"],["1 hour",1,"hour"],["6 hours",6,"hour"],["1 day",1,"day"],["7 days",7,"day"],["30 days",30,"day"],["90 days",90,"day"],["1 year",365,"day"],["Lifetime",0,"lifetime"]];
var QUICK=[["1 min test",1,"minute"],["1 hour",1,"hour"],["1 day",1,"day"],["7 days",7,"day"],["30 days",30,"day"],["Lifetime",0,"lifetime"]];
var NAV=[["dash","Dashboard","dash"],["keys","Keys","keys"],["devices","Device log","list"],["free","Free keys","gift"],["new","New key","plus"],["reset","Phone reset","phone"]];
var TABS=[["dash","Home","dash"],["keys","Keys","keys"],["more","More","more"]];
var MORE=[["devices","Device log","Who signed in, on which phone and when","list"],["free","Free keys","Ads limit, keys given, Reset ads","gift"],["new","New key","Make one or many keys","plus"],["reset","Phone reset","Authorize a customer's new phone","phone"]];
function inMore(v){return v=="more"||MORE.some(function(m){return m[0]==v})}
var TITLES={more:"More",dash:"Dashboard",keys:"Keys",devices:"Device log",free:"Free keys",new:"New key",support:"Old tickets",live:"Support",reset:"Phone reset"};
var CATN={device:"Changed or reset phone",key:"Key not working",renew:"Key expired or renew",payment:"Payment or buying a key",other:"Other"};
var CANNED=[["Phone approved","Your phone is approved. Open Vidro and tap Activate."],["Send screenshot","Please send a screenshot of what you see on the screen."],["Key extended","Your key was extended. Open Vidro so it can refresh."],["Payment info","Thanks! Please send your payment receipt and I will send your key."],["Closing","Thanks for contacting us. Closing this request, write again any time."]];

function $(i){return document.getElementById(i)}
function ic(n,c){return '<svg class="i'+(c?" "+c:"")+'"><use href="#i-'+n+'"/></svg>'}
function esc(s){return String(s==null?"":s).replace(/[&<>"]/g,function(c){return{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]})}
function toast(t){var e=document.createElement("div");e.className="toast";e.textContent=t;$("toasts").appendChild(e);setTimeout(function(){e.remove()},2200)}
function copy(t){function fb(){var a=document.createElement("textarea");a.value=t;document.body.appendChild(a);a.select();try{document.execCommand("copy");toast("Copied")}catch(e){}a.remove()}try{navigator.clipboard.writeText(t).then(function(){toast("Copied")},fb)}catch(e){fb()}}
var PHOTO={};
function photoUi(id){var b=$("pb_"+id);if(!b)return;var on=!!PHOTO[id];b.className="bt ic"+(on?" pri":"");b.title=on?"Photo added - tap to remove":"Photo"}
function shrinkPhoto(file){return new Promise(function(ok,no){var u=URL.createObjectURL(file),im=new Image();im.onerror=function(){URL.revokeObjectURL(u);no()};im.onload=function(){URL.revokeObjectURL(u);var sc=Math.min(1,1280/Math.max(im.width,im.height)),q=.82,out="";for(var n=0;n<8;n++){var c=document.createElement("canvas");c.width=Math.max(1,Math.round(im.width*sc));c.height=Math.max(1,Math.round(im.height*sc));c.getContext("2d").drawImage(im,0,0,c.width,c.height);out=c.toDataURL("image/jpeg",q).split(",")[1];if(out.length<380000)break;q=Math.max(.4,q-.1);sc*=.85}out.length<400000?ok(out):no()};im.src=u})}
function api(op,body){return fetch("/admin/api/"+op,{method:"POST",headers:{"Authorization":"Bearer "+PW,"Content-Type":"application/json"},body:JSON.stringify(body||{})}).then(function(r){if(r.status==401)throw new Error("Wrong password");return r.json()}).then(function(d){if(d.error)throw new Error(d.error);return d})}
function bad(e){toast(e.message||"Error")}
function now(){return Date.now()+SKEW}
function fmt(t){return t?new Date(t).toLocaleString([],{dateStyle:"medium",timeStyle:"short"}):"-"}
function left(ms){var s=Math.floor(ms/1000);if(s<60)return Math.max(s,0)+"s";var m=Math.floor(s/60),d=Math.floor(m/1440),h=Math.floor(m%1440/60);m=m%60;if(d>=2)return d+"d "+h+"h";if(d>=1||h>=1)return(d*24+h)+"h "+m+"m";return m+"m "+(s%60)+"s"}
function dur(mins){if(!mins)return"Lifetime";if(mins<60)return mins+(mins==1?" minute":" minutes");if(mins%1440===0){var d=mins/1440;return d+(d==1?" day":" days")}if(mins%60===0){var h=mins/60;return h+(h==1?" hour":" hours")}return Math.floor(mins/60)+"h "+mins%60+"m"}
function ago(t){if(!t)return"never";var s=Math.max(1,Math.round((now()-t)/1000));if(s<60)return s+"s ago";var m=Math.round(s/60);if(m<60)return m+"m ago";var h=Math.round(m/60);if(h<48)return h+"h ago";return Math.round(h/24)+"d ago"}
function short(d){return d?d.slice(0,8)+"..."+d.slice(-4):""}
function status(l){var n=now();if(l.revoked)return["Expired by admin","ex"];if(l.expires&&n>l.expires)return["Expired","ex"];if(!l.activated)return["Unused","un"];if(l.expires&&l.mins&&l.expires-n<Math.min(3600000,l.mins*12000))return["Ending soon","wn"];return["Active","ok"]}
function group(l){var s=status(l)[1];return s=="ex"?"expired":s=="un"?"unused":"active"}
function timeLine(l){var n=now();if(l.revoked)return"Locked by admin";if(!l.mins)return"Lifetime";if(l.expires)return n>l.expires?"Ended "+left(n-l.expires)+" ago":left(l.expires-n)+" left";return"Starts at first login, "+dur(l.mins)}
function pct(l){if(!l.mins||!l.expires)return 100;return Math.max(0,Math.min(100,(l.expires-now())/(l.mins*60000)*100))}
function online(l){return l.seen&&now()-l.seen<300000}
function wa(c){var d=String(c||"").replace(/\D/g,"");if(d.length<9)return"";if(d.charAt(0)=="0"&&d.length==10)d="94"+d.slice(1);return"https://wa.me/"+d}
function custMsg(k,l){return"Your Vidro license key:\n"+k+"\n\nOpen Vidro, paste the key and tap Activate."+(l&&l.mins?"\nValid for "+dur(l.mins)+" from your first activation.":(l?"\nThis is a lifetime key.":""))}
function find(k){return ALL.filter(function(x){return x.key==k})[0]}

/* ---------- login / load ---------- */
function showApp(ok){$("login").hidden=ok;$("app").hidden=!ok}
function load(){return api("list").then(function(d){ALL=d.licenses;SKEW=d.now-Date.now();try{sessionStorage.setItem("pw",PW);if($("rem").checked||localStorage.getItem("pwr")!==null)localStorage.setItem("pwr",PW)}catch(e){}showApp(true);drawAll();loadActivity();loadDeviceLogs();poll()}).catch(function(e){if(/password/i.test(e.message)){$("err").textContent=e.message;showApp(false)}else toast(e.message)})}
function loadActivity(){return api("activity").then(function(d){ACT=d.items;if(VIEW=="dash")drawDash()}).catch(function(){})}
function loadDeviceLogs(){return api("device-logs").then(function(d){DEVLOG=d.items||[];SKEW=d.now-Date.now();if(VIEW=="devices")drawDeviceLogs()}).catch(function(){})}
function drawAll(){drawNav();drawDash();drawKeys();drawDeviceLogs();drawDrawerLive();if(VIEW=="support")drawSupport();if(VIEW=="live")lcList()}

/* ---------- navigation ---------- */
function go(v){VIEW=v;["dash","keys","devices","free","new","support","live","reset","more"].forEach(function(x){$("v-"+x).hidden=x!=v});$("vt").textContent=TITLES[v];drawNav();if(v=="more")drawMore();if(v=="support")loadTickets();if(v!="live"&&LC.full)lcFull(false);if(v=="live")lcEnter();if(v=="dash"){drawDash();loadActivity()}if(v=="keys")drawKeys();if(v=="devices")loadDeviceLogs();if(v=="free")loadFree();if(v=="new")hint();window.scrollTo(0,0)}
function drawMore(){$("mgrid").innerHTML=MORE.map(function(m){return'<button class="mc" data-v="'+m[0]+'"><span class="mi">'+ic(m[3])+'</span><b>'+m[1]+(m[0]=="support"&&OPENN?' <span class="bdg" style="position:static;margin-left:6px">'+OPENN+"</span>":"")+'</b><span class="m">'+m[2]+"</span></button>"}).join("")}
function cntOf(v){return v=="support"?OPENN:v=="live"?LCN:0}
function drawNav(){var h="",t="";NAV.forEach(function(n){var c=cntOf(n[0]),b=c?'<span class="bdg">'+c+"</span>":"";h+='<button class="nv'+(VIEW==n[0]?" on":"")+'" data-v="'+n[0]+'">'+ic(n[2])+n[1]+b+"</button>"});TABS.forEach(function(n){var c=cntOf(n[0]),b=c?'<span class="bdg">'+c+"</span>":"",on=n[0]=="more"?inMore(VIEW):VIEW==n[0];t+='<button class="'+(on?"on":"")+'" data-v="'+n[0]+'">'+ic(n[2])+n[1]+b+"</button>"});$("nav").innerHTML=h;$("tabbar").innerHTML=t;document.title=((OPENN+LCN)?"("+(OPENN+LCN)+") ":"")+"Vidro admin"}

/* ---------- dashboard ---------- */
function drawDash(){var c={total:ALL.length,active:0,unused:0,expired:0,soon:0,online:0};var n=now(),soon=[];
ALL.forEach(function(l){var g=group(l);c[g]++;if(online(l))c.online++;if(!l.revoked&&l.expires&&l.expires>n&&l.expires-n<86400000){c.soon++;soon.push(l)}});
var S=[["Total keys",c.total,"all","var(--pri)"],["Active",c.active,"active","var(--ok)"],["Unused",c.unused,"unused","var(--un)"],["Ending in 24h",c.soon,"soon","var(--wn)"],["Expired",c.expired,"expired","var(--bd)"],["Phones online",c.online,"online","var(--pri2)"],["Tickets waiting",OPENN,"support","var(--bd)"],["Live chats waiting",LCN,"live","var(--wn)"]];
$("stats").innerHTML=S.map(function(s){return'<div class="pn stat" style="--c:'+s[3]+'" data-a="stat" data-f="'+s[2]+'"><b>'+s[1]+"</b><span>"+s[0]+"</span></div>"}).join("");
$("quick").innerHTML=QUICK.map(function(q,i){return'<button class="bt" data-a="quick" data-i="'+i+'">'+ic("plus")+q[0]+"</button>"}).join("");
soon.sort(function(a,b){return a.expires-b.expires});
$("soon").innerHTML=soon.slice(0,8).map(function(l){return'<div class="li" data-a="openkey" data-k="'+esc(l.key)+'"><span class="dot" style="--c:var(--wn)"></span><div class="sp"><div class="k1">'+esc(l.key)+'</div><div class="nt">'+esc(l.note||"No note")+'</div></div><span class="m">'+left(l.expires-n)+"</span></div>"}).join("")||'<div class="empty">Nothing ends in the next 24 hours.</div>';
$("act").innerHTML=ACT.slice(0,12).map(function(a){var on=now()-a.last_seen<300000;return'<div class="li" data-a="openkey" data-k="'+esc(a.license_key)+'"><span class="dot" style="--c:'+(on?"var(--ok)":"var(--un)")+'"></span><div class="sp"><div class="k1">'+esc(a.license_key)+'</div><div class="nt">'+esc(a.note||"")+(a.note?" · ":"")+'phone '+esc(short(a.device))+'</div></div><span class="m">'+(on?"online":ago(a.last_seen))+"</span></div>"}).join("")||'<div class="empty">No phone has checked in yet.</div>'}

/* ---------- device login history ---------- */
function drawDeviceLogs(){
var q=$("devq")?$("devq").value.trim().toLowerCase():"";
var list=DEVLOG.filter(function(x){return !q||(x.license_key+" "+(x.note||"")+" "+(x.device_name||"")+" "+x.device+" "+(x.detail||"")).toLowerCase().indexOf(q)>=0;});
var h=list.map(function(x){var ok=x.outcome=="success";return '<div class="li" data-a="openkey" data-k="'+esc(x.license_key)+'"><span class="dot" style="--c:'+(ok?'var(--ok)':'var(--bd)')+'"></span><div class="sp"><div class="k1">'+esc(x.license_key)+' · '+esc(x.device_name||"Android device")+'</div><div class="nt">'+esc(x.note||"No note")+' · Device ID '+esc(short(x.device))+' · '+esc(x.detail||"")+'</div></div><span class="st '+(ok?'s-ok':'s-ex')+'">'+(ok?'Logged in':'Blocked')+'</span><span class="m">'+fmt(x.created_at)+'</span></div>'}).join("");
$("devrows").innerHTML=h||'<div class="empty">No device sign-ins recorded yet.</div>';
}


/* ---------- free keys ---------- */
function loadFree(){return api("free-list").then(function(d){FREE=d;SKEW=d.now-Date.now();drawFree(true)}).catch(bad)}
function drawFree(fillForm){if(!FREE)return;var d=FREE,c=d.cfg;
if(fillForm){$("fe").value=c.free_enabled;$("fads").value=c.free_ads;$("fcap").value=c.free_cap;$("fmin").value=c.free_min_sec;$("fdur").value=c.free_minutes;$("fgid").value=c.free_game_id;$("fpl").value=c.free_placement;$("ftest").value=c.free_test}
var S=[["Keys given today"+(c.free_cap!="0"?" / "+c.free_cap+(d.capped?" (limit reached)":""):""),d.today,d.capped?"var(--bd)":"var(--ok)"],["Started, not finished",d.unfinished,"var(--un)"],["Given in total",d.total,"var(--pri)"]];
$("fstats").innerHTML=S.map(function(s){return'<div class="pn stat" style="--c:'+s[2]+'"><b>'+s[1]+"</b><span>"+s[0]+"</span></div>"}).join("");
var q=$("fq").value.trim().toLowerCase(),n=now();
var list=d.items.filter(function(x){return !q||((x.license_key||"")+" "+(x.device_name||"")+" "+x.device).toLowerCase().indexOf(q)>=0});
$("frows").innerHTML=list.map(function(x){var st,col;
if(!x.claimed_at){st="Not finished";col="var(--un)"}else if(x.revoked){st="Expired by admin";col="var(--bd)"}else if(x.expires_at&&n>x.expires_at){st="Ended";col="var(--bd)"}else{st="Ends in "+left(x.expires_at-n);col="var(--ok)"}
var k=x.license_key?esc(x.license_key):"No key yet";
var sub=esc(x.device_name||"Phone")+" · "+esc(short(x.device))+" · "+esc(x.day)+" · "+(x.claimed_at?"got key "+ago(x.claimed_at)+(x.devices?" · signed in":" · not signed in yet"):"started "+ago(x.started_at));
return'<div class="li"'+(x.license_key?' data-a="openkey" data-k="'+k+'"':"")+'><span class="dot" style="--c:'+col+'"></span><div class="sp"><div class="k1">'+k+'</div><div class="nt">'+sub+'</div></div><span class="m">'+st+'</span>'+'<button class="bt" data-a="freedevreset" data-d="'+esc(x.device)+'" title="Give this phone its ad limit back so it can watch the ads and get a key again">Reset ads</button></div>'}).join("")||'<div class="empty">No free keys yet.</div>'}

/* ---------- keys list ---------- */
function filtered(){var q=$("q").value.trim().toLowerCase(),n=now(),a=ALL.filter(function(l){var g=group(l),ok=TAB=="all"||TAB==g||(TAB=="soon"&&!l.revoked&&l.expires&&l.expires>n&&l.expires-n<86400000)||(TAB=="online"&&online(l));return ok&&(!q||(l.key+" "+l.note).toLowerCase().indexOf(q)>=0)});
var s={new:function(x,y){return y.created-x.created},old:function(x,y){return x.created-y.created},end:function(x,y){return(x.expires||9e15)-(y.expires||9e15)},seen:function(x,y){return(y.seen||0)-(x.seen||0)},note:function(x,y){return(x.note||"~").localeCompare(y.note||"~")}}[SORT];return a.sort(s)}
function drawKeys(){var c={all:ALL.length,active:0,unused:0,expired:0};ALL.forEach(function(l){c[group(l)]++});
var tabs=[["all","All"],["active","Active"],["unused","Unused"],["expired","Expired"]];if(TAB=="soon")tabs.push(["soon","Ending in 24h"]);if(TAB=="online")tabs.push(["online","Online"]);
$("seg").innerHTML=tabs.map(function(t){return'<button data-tab="'+t[0]+'" class="'+(TAB==t[0]?"on":"")+'">'+t[1]+(c[t[0]]!=null?"<b>"+c[t[0]]+"</b>":"")+"</button>"}).join("");
var list=filtered(),h="";
list.forEach(function(l){var s=status(l),k=esc(l.key),on=online(l);
h+='<div class="r'+(SEL[l.key]?" sel":"")+'" style="--c:var(--'+({ok:"ok",ex:"bd",wn:"wn",un:"un"})[s[1]]+')"><span class="c-c"><input type="checkbox" data-a="chk" data-k="'+k+'"'+(SEL[l.key]?" checked":"")+'></span>'
+'<div class="c-k"><div class="kk" data-a="openkey" data-k="'+k+'">'+k+'</div><div class="nt">'+esc(l.note||"No note")+"</div></div>"
+'<div class="c-s"><span class="st s-'+s[1]+'">'+s[0]+"</span></div>"
+'<div class="c-t"><div>'+timeLine(l)+"</div>"+(l.mins&&l.expires&&!l.revoked?'<div class="pg"><i style="width:'+pct(l)+'%"></i></div>':"")+"</div>"
+'<div class="c-p"><span class="cl">Phones </span>'+l.devices+" / "+l.max+"</div>"
+'<div class="c-l m">'+(on?'<span style="color:var(--ok);font-weight:700">online</span>':ago(l.seen))+"</div>"
+'<div class="acts c-a"><button class="bt sm ic" title="Copy key" data-a="copy" data-k="'+k+'">'+ic("copy")+"</button>"
+(l.revoked?'<button class="bt sm" data-a="restore" data-k="'+k+'">Restore</button>':'<button class="bt sm bad" data-a="revoke" data-k="'+k+'">Expire</button>')
+'<button class="bt sm" data-a="openkey" data-k="'+k+'">Manage</button></div></div>'});
$("rows").innerHTML=h||'<div class="empty">No keys here. Press <b>New key</b> to make one.</div>';
var all=list.length>0&&list.every(function(l){return SEL[l.key]});$("selall").checked=all;drawBulk()}
function drawBulk(){var ks=Object.keys(SEL).filter(function(k){return SEL[k]}),b=$("bulk");if(!ks.length){b.hidden=true;return}
b.hidden=false;b.innerHTML='<b>'+ks.length+' selected</b><span style="flex:1"></span><button class="bt sm" data-a="bcopy">Copy keys</button><select id="bx"><option value="1h">+1 hour</option><option value="1d" selected>+1 day</option><option value="7d">+7 days</option><option value="30d">+30 days</option></select><button class="bt sm" data-a="bulk" data-b="extend">Add time</button><button class="bt sm" data-a="bulk" data-b="restore">Restore</button><button class="bt sm" data-a="bulk" data-b="reset">Reset phones</button><button class="bt sm bad" data-a="bulk" data-b="revoke">Expire</button><button class="bt sm bad" data-a="bulk" data-b="delete">Delete</button><button class="bt sm" data-a="bclear">Clear</button>'}
function exportCsv(){var rows=[["key","note","status","duration","created","activated","expires","phones","max_phones","last_seen"]];filtered().forEach(function(l){rows.push([l.key,l.note,status(l)[0],dur(l.mins),fmt(l.created),fmt(l.activated),l.mins?fmt(l.expires):"lifetime",l.devices,l.max,l.seen?fmt(l.seen):""])});
var csv=rows.map(function(r){return r.map(function(v){v=String(v==null?"":v);return/[",\n]/.test(v)?'"'+v.replace(/"/g,'""')+'"':v}).join(",")}).join("\n");
var a=document.createElement("a");a.href=URL.createObjectURL(new Blob([csv],{type:"text/csv"}));a.download="vidro-keys.csv";document.body.appendChild(a);a.click();a.remove();toast("Exported "+(rows.length-1)+" keys")}

/* ---------- key drawer ---------- */
function openKey(k){DK=k;DINFO=null;$("veil").className="on";$("drawer").className="on";drawDrawer();api("info",{license_key:k}).then(function(d){DINFO=d;if(DK==k)drawDrawer()}).catch(bad)}
function closeKey(){DK=null;$("veil").className="";$("drawer").className=""}
function drawDrawerLive(){if(DK&&find(DK))drawDrawer();else if(DK&&!find(DK))closeKey()}
function drawDrawer(){var l=find(DK);if(!l){return}var s=status(l),k=esc(l.key),devs=DINFO?DINFO.devices:null;
var h='<div class="dh"><div class="sp"><div class="mono" style="font-weight:700;font-size:15px;word-break:break-all">'+k+'</div><div style="margin-top:6px"><span class="st s-'+s[1]+'" style="--c:var(--'+({ok:"ok",ex:"bd",wn:"wn",un:"un"})[s[1]]+')">'+s[0]+'</span></div></div><button class="bt ic" data-a="copy" data-k="'+k+'" title="Copy key">'+ic("copy")+'</button><button class="bt ic" data-a="closekey" title="Close">'+ic("x")+"</button></div>"
+'<div class="ds"><div class="facts"><div><span>Time</span><b>'+esc(timeLine(l))+'</b></div><div><span>Length</span><b>'+dur(l.mins)+'</b></div><div><span>Created</span><b>'+fmt(l.created)+'</b></div><div><span>First login</span><b>'+fmt(l.activated)+'</b></div><div><span>Ends</span><b>'+(l.mins?fmt(l.expires):"never")+'</b></div><div><span>Last seen</span><b>'+(l.seen?ago(l.seen):"never")+"</b></div></div>"+(l.mins&&l.expires&&!l.revoked?'<div class="pg" style="--c:var(--'+({ok:"ok",ex:"bd",wn:"wn",un:"un"})[s[1]]+')"><i style="width:'+pct(l)+'%"></i></div>':"")+"</div>"
+'<div class="ds"><h3>Details</h3><div class="fg" style="margin:0"><label class="w2">Customer note<input id="dn" value="'+esc(l.note)+'" maxlength="80"></label><label>Phones allowed<input id="dp" type="number" min="1" max="100" value="'+l.max+'"></label><div style="align-self:end"><button class="bt pri" data-a="savekey" data-k="'+k+'" style="width:100%">Save</button></div></div></div>'
+'<div class="ds"><h3>Actions</h3><div class="row">'+(l.revoked?'<button class="bt pri" data-a="restore" data-k="'+k+'">Restore key</button>':'<button class="bt bad" data-a="revoke" data-k="'+k+'">Expire now</button>')+'<button class="bt" data-a="recovery" data-k="'+k+'">Recovery code</button><button class="bt" data-a="reset" data-k="'+k+'">Reset phones</button><button class="bt" data-a="cmsg" data-k="'+k+'">Copy customer message</button></div>'
+(l.mins?'<div class="row" style="margin-top:10px"><select id="dx"><option value="5m">+5 minutes</option><option value="30m">+30 minutes</option><option value="1h">+1 hour</option><option value="6h">+6 hours</option><option value="1d" selected>+1 day</option><option value="7d">+7 days</option><option value="30d">+30 days</option></select><button class="bt" data-a="extend" data-k="'+k+'">Add time</button></div>':"")
+'<div id="drec"></div></div>'
+'<div class="ds"><h3>Phones ('+l.devices+" of "+l.max+")</h3>"+(devs?(devs.map(function(x){return'<div class="dev"><div><div class="mono">'+esc(x.device)+'</div><div class="m">first '+fmt(x.first_seen)+" · last seen "+ago(x.last_seen)+'</div></div><button class="bt sm bad" data-a="removedev" data-k="'+k+'" data-d="'+esc(x.device)+'">Sign out</button></div>'}).join("")||'<div class="m">No phones registered yet.</div>'):'<div class="m">Loading...</div>')+"</div>"
+'<div class="ds"><button class="bt bad" data-a="delete" data-k="'+k+'">Delete this key</button></div>';
var same=DRAWK==DK&&$("dn"),keep=same&&$("drec")?$("drec").innerHTML:"",sc=$("drawer").scrollTop,dn=same?$("dn").value:null,dp=same?$("dp").value:null;
$("drawer").innerHTML=h;$("drec").innerHTML=keep;$("drawer").scrollTop=sc;if(dn!==null){$("dn").value=dn;$("dp").value=dp}DRAWK=DK}
var DRAWK=null;
function recBox(key,r){var msg="Your Vidro recovery code: "+r.code+"\nOpen the app, paste this code in the box and tap Activate.\nValid until "+fmt(r.expires)+", works once.";
return'<div class="res"><div class="m">Recovery code for <b>'+esc(key)+'</b></div><div class="code">'+esc(r.code)+"</div><pre>"+esc(msg)+'</pre><div class="row"><button class="bt pri" data-a="copyall" data-k="'+esc(msg)+'">Copy reply</button><button class="bt" data-a="copy" data-k="'+esc(r.code)+'">Copy code only</button></div></div>'}

/* ---------- new key ---------- */
$("chips").innerHTML=PRESETS.map(function(p,i){return'<button class="chip" data-p="'+i+'">'+p[0]+"</button>"}).join("");
function hint(){var u=$("unit").value,a=Number($("amt").value)||0;$("amt").disabled=u=="lifetime";
$("hint").textContent=u=="lifetime"?"Never expires.":"The clock starts when the customer first logs in. Lasts "+(a||0)+" "+({minute:"minute(s)",hour:"hour(s)",day:"day(s)"})[u]+(u=="minute"?". The app locks within about 30 seconds after the time ends.":".")}
function madeBox(keys,mins,sel){var l={mins:mins};var h="";keys.forEach(function(k){h+='<div class="kb"><span class="mono">'+esc(k)+'</span><button class="bt sm" data-a="copy" data-k="'+esc(k)+'">Copy</button></div>'});
var msg=keys.map(function(k){return custMsg(k,l)}).join("\n\n");
h+='<div class="row" style="margin:10px 0"><button class="bt pri" data-a="copyall" data-k="'+esc(msg)+'">Copy customer message</button>'+(keys.length>1?'<button class="bt" data-a="copyall" data-k="'+esc(keys.join("\n"))+'">Copy all keys</button>':"")+"</div><pre>"+esc(msg)+"</pre>";return h}
function makeKeys(body,target){return api("create",body).then(function(d){var mins=body.unit=="lifetime"?0:Math.round(Number(body.amount)*({minute:1,hour:60,day:1440})[body.unit]);target.innerHTML=madeBox(d.keys,mins);if(d.keys.length==1)copy(d.keys[0]);return load()}).catch(bad)}

/* ---------- support ---------- */
function badge(n){OPENN=n;drawNav();if(VIEW=="dash")drawDash()}
function ping(t){t=t||"New message";toast(t);try{navigator.vibrate&&navigator.vibrate(200)}catch(e){}try{var A=window.AudioContext||window.webkitAudioContext,a=new A(),o=a.createOscillator();o.connect(a.destination);o.frequency.value=880;o.start();setTimeout(function(){o.stop()},180)}catch(e){}try{if(window.Notification&&Notification.permission=="granted")new Notification("Vidro support",{body:t})}catch(e){}}
function poll(){if(!PW||$("app").hidden)return;api("counts").then(function(d){SKEW=d.now-Date.now();var nt=LASTMSG!==null&&d.tk_last>LASTMSG,nc=LCLAST!==null&&d.lc_last>LCLAST&&VIEW!="live";if(nt){ping("New support ticket message");if(VIEW=="support")loadTickets()}else if(nc)ping("New live chat message");LASTMSG=d.tk_last;LCLAST=d.lc_last;badge(d.tk_open+d.tk_queued);if(VIEW!="live")LCN=Math.max(d.lc_unread,d.lc_wait);drawNav();if(VIEW=="support"&&TKQ!==null&&d.tk_queued!=TKQ)loadTickets();TKQ=d.tk_queued}).catch(function(){})}
function loadTickets(){return api("tickets").then(function(d){SKEW=d.now-Date.now();TK=d.tickets;MS=d.messages;LASTMSG=d.last;TKI={avg:d.avg_min||10,max:d.tk_max||1};TKQ=d.queued;badge(d.open+d.queued);var sm=$("tkmax");if(sm&&document.activeElement!==sm)sm.value=String(TKI.max);drawSupport()}).catch(bad)}
function tstate(t){var ms=MS.filter(function(m){return m.ticket_id==t.id&&m.sender!="sys"}),last=ms.length?ms[ms.length-1]:null;return{ms:ms,last:last,open:t.status=="open",queued:t.status=="queued",wait:t.status=="open"&&last&&last.sender=="user"}}
function tkEta(n){return Math.max(1,Math.ceil(n*TKI.avg/TKI.max))}
var KDEVC={};
function kdevHtml(k){var d=KDEVC[k];if(!d)return'<div class="m">Loading...</div>';return(d.length?d.map(function(x){return'<div class="dev"><div><div class="mono">'+esc(x.device.slice(0,12))+'...</div><div class="m">first '+fmt(x.first_seen)+" · last seen "+ago(x.last_seen)+'</div></div><button class="bt sm bad" data-a="removedev" data-k="'+esc(k)+'" data-d="'+esc(x.device)+'">Sign out</button></div>'}).join(""):'<div class="m">No phones registered.</div>')+'<div class="m" style="margin-top:6px">Authorize adds a phone to this key. To undo it, tap Sign out on that phone.</div>'}
function kdevLoad(t){var k=t.license_key;api("info",{license_key:k}).then(function(d){SKEW=d.now-Date.now();KDEVC[k]=d.devices;var e=$("kdev_"+t.id);if(e)e.innerHTML=kdevHtml(k)}).catch(function(){})}
function drawSupport(){var QN={};TK.filter(function(x){return x.status=="queued"}).sort(function(a,b){return a.created_at-b.created_at||(a.id<b.id?-1:1)}).forEach(function(x,i){QN[x.id]=i+1});var keepR=TSEL&&$("r_"+TSEL)?$("r_"+TSEL).value:null;if(keepR!==null)DRAFT[TSEL]=keepR;
var list=TK.filter(function(t){return TF=="all"||(TF=="open"?t.status!="done":t.status=="done")}),h="";
if(TF=="open"){list.sort(function(a,b){var ra=a.status=="open"?0:1,rb=b.status=="open"?0:1;return ra-rb||a.created_at-b.created_at||(a.id<b.id?-1:1)})}
if(!list.some(function(x){return x.id==TSEL})){var fo=list.filter(function(x){return x.status=="open"})[0];TSEL=fo?fo.id:(list[0]?list[0].id:null)}
list.forEach(function(t){var s=tstate(t),c=s.queued?"var(--wn)":!s.open?"var(--ok)":s.wait?"var(--bd)":"var(--un)",lm=s.last,tag=s.queued?"Queue #"+QN[t.id]+" · about "+tkEta(QN[t.id])+" min":(s.open?"Now chatting":"");h+='<button class="ti'+(TSEL==t.id?" on":"")+'" data-a="tsel" data-t="'+esc(t.id)+'">'+(tag?'<span class="m" style="font-weight:700">'+tag+"</span>":"")+'<b><span class="dot" style="--c:'+c+'"></span>'+esc(CATN[t.category]||t.category)+'<span class="m" style="margin-left:auto;font-weight:400">'+ago(t.created_at)+'</span></b><div class="pv">'+(t.license_key?esc(t.license_key)+" · ":"")+esc(lm?lm.text||"[photo]":t.message)+"</div></button>"});
$("tl").innerHTML=h||'<div class="empty">No '+(TF=="all"?"":TF=="open"?"open ":"closed ")+"requests.</div>";
Array.prototype.forEach.call(document.querySelectorAll("[data-tf]"),function(b){b.className=b.getAttribute("data-tf")==TF?"on":""});
var t=TK.filter(function(x){return x.id==TSEL})[0];$("supwrap").className="sup"+(t?" thr":"");
if(!t){$("tpane").innerHTML='<div class="empty" style="margin:auto">'+(TF=="open"?"No tickets in the queue. A new ticket opens here by itself.":"Pick a request on the left.")+"</div>";return}
var s=tstate(t),inf={};try{inf=JSON.parse(t.info||"{}")}catch(e){}var w=wa(t.contact),id=esc(t.id);
var meta=[inf.model,inf.android?"Android "+inf.android:"",inf.app?"app "+inf.app:"",inf.code?"error: "+inf.code:"",inf.req?"request "+inf.req:""].filter(Boolean).join(", ");
var ch=MS.filter(function(m){return m.ticket_id==t.id}).map(function(m){if(m.sender=="sys")return'<div class="sys">'+esc(m.text)+"</div>";return'<div class="bub '+m.sender+'">'+esc(m.text)+(m.img?'<div style="margin-top:6px"><button class="bt sm" data-a="timg" data-m="'+m.id+'">View photo</button><div id="im_'+m.id+'"></div></div>':"")+"<small>"+ago(m.created_at)+"</small></div>"}).join("");
var kl=t.license_key?ALL.filter(function(l){return l.key==t.license_key})[0]:null,tt=(s.open&&TT=="key")?"key":"chat";
var p='<div class="th"><div class="row">'+(TF=="open"?"":'<button class="bt sm back" data-a="tback">'+ic("back")+'Back</button>')+'<b style="font-size:15px">'+esc(CATN[t.category]||t.category)+'</b>'+(TF=="open"?'<span class="m">· '+Object.keys(QN).length+' in the queue</span>':"")+'<span class="st s-'+(s.queued?"wn":!s.open?"ok":s.wait?"wn":"un")+'">'+(s.queued?"In queue #"+QN[t.id]+" · about "+tkEta(QN[t.id])+" min":!s.open?"Closed":s.wait?"Waiting for you":"Replied")+'</span></div>'
+'<div class="m" style="margin-top:6px">'+(t.license_key?'<a href="#" data-a="openkey" data-k="'+esc(t.license_key)+'" class="mono">'+esc(t.license_key)+"</a>":"no key")+(t.contact?" · "+esc(t.contact)+(w?' · <a href="'+w+'" target="_blank" rel="noopener">WhatsApp</a>':""):"")+(meta?"<br>"+esc(meta):"")+"</div>"
+(s.open?'<div class="tt"><button data-tt="chat" class="'+(tt=="chat"?"on":"")+'">'+ic("chat")+'Chat</button><button data-tt="key" class="'+(tt=="key"?"on":"")+'">'+ic("keys")+'Key</button></div>':"")+"</div>";
if(tt=="key"){var kt='';
if(t.license_key){var nn=now(),st=kl?(kl.revoked?"Disabled":!kl.expires?(kl.mins?"Not started":"Lifetime"):kl.expires<nn?"Expired":"Active"):"-";
kt+='<div class="ks"><div><span>Status</span><b class="'+(st=="Expired"||st=="Disabled"?"bdc":"okc")+'">'+st+'</b></div><div><span>Expires</span><b>'+(kl&&kl.expires?fmt(kl.expires):"-")+'</b></div><div><span>Phones</span><b>'+(kl?kl.devices+" / "+kl.max:"-")+'</b></div></div>';
kt+='<div class="kl"><span>Phones on this key</span><div id="kdev_'+id+'">'+kdevHtml(t.license_key)+'</div></div>';
kt+='<div class="kl"><span>Extend this key</span><div class="kc"><select id="te_'+id+'"><option value="1d">1 day</option><option value="7d">7 days</option><option value="30d">30 days</option><option value="1h">1 hour</option><option value="6h">6 hours</option></select><button class="bt pri" data-a="textend" data-t="'+id+'">Extend &amp; send</button></div></div>'}
kt+='<div class="kl"><span>New key</span><div class="kc"><select id="tn_'+id+'"><option value="1d">1 day</option><option value="7d">7 days</option><option value="30d">30 days</option><option value="1h">1 hour</option></select><button class="bt" data-a="tnew" data-t="'+id+'">Create &amp; send</button></div></div>';
if(t.license_key)kt+='<div class="kx"><button class="bt sm" data-a="tkeyagain" data-t="'+id+'">Send key again</button>'+(t.device?'<button class="bt sm" data-a="tauth" data-t="'+id+'">Authorize this phone</button>':'')+'</div>';
else kt+='<div class="kl"><span>Customer key</span><div class="kc"><input id="tl_'+id+'" placeholder="VID-XXXX-XXXX-XXXX-XXXX"><button class="bt" data-a="tlink" data-t="'+id+'">Link</button></div></div>';
p+='<div class="kp">'+kt+'<div class="m" style="margin-top:12px">The customer gets the key and all details in the chat. You will be taken back to Chat after sending.</div></div>'}
else{p+='<div class="chat" id="chat">'+ch+"</div>";
if(s.open)p+='<div class="rp"><div class="qr">'+CANNED.map(function(q,i){return'<button class="chip" data-a="qr" data-i="'+i+'">'+esc(q[0])+"</button>"}).join("")+'</div><textarea id="r_'+id+'" placeholder="Write a reply  (Ctrl+Enter to send)"></textarea><input type="file" accept="image/*" id="f_'+id+'" hidden><div class="ra"><button class="bt pri" data-a="tsend" data-t="'+id+'">Send reply</button><button class="bt ic" data-a="tphoto" data-t="'+id+'" id="pb_'+id+'" title="Photo"><svg class="i"><use href="#i-img"/></svg></button><button class="bt" data-a="tdone" data-t="'+id+'" title="Close this ticket. The next one in the queue opens by itself">Close &amp; next</button><button class="bt" data-a="tclose" data-t="'+id+'" title="Close this request and wipe all its messages">Close &amp; clear</button><button class="bt bad" data-a="tdel" data-t="'+id+'">Delete</button></div></div>';
else if(s.queued)p+='<div class="rp"><div class="m" style="margin-bottom:8px">This customer waits in the queue (#'+QN[t.id]+'). The ticket opens by itself when the open one is closed. You can also open it now.</div><div class="row"><button class="bt pri" data-a="topen" data-t="'+id+'">Open now (skip the queue)</button><button class="bt" data-a="tdone" data-t="'+id+'">Cancel ticket</button><button class="bt bad" data-a="tdel" data-t="'+id+'" style="margin-left:auto">Delete</button></div></div>';
else p+='<div class="rp"><div class="row"><button class="bt" data-a="topen" data-t="'+id+'">Reopen</button><button class="bt" data-a="tclr" data-t="'+id+'" title="Wipe all messages of this request">Clear chat</button><button class="bt bad" data-a="tdel" data-t="'+id+'" style="margin-left:auto">Delete</button></div></div>'}
var cc=$("chat"),stick=!cc||cc.scrollHeight-cc.scrollTop-cc.clientHeight<60,same=cc&&cc.getAttribute("data-t")==t.id;
$("tpane").innerHTML=p;if(tt=="key"){if(t.license_key)kdevLoad(t);return}$("chat").setAttribute("data-t",t.id);var r=$("r_"+t.id);if(r&&DRAFT[t.id])r.value=DRAFT[t.id];photoUi(t.id);if(stick||!same)$("chat").scrollTop=$("chat").scrollHeight}

/* ---------- LIVE CHAT (own flow, WhatsApp style, full view) ---------- */
var LC={list:[],sel:null,filter:"active",msgs:[],seen:{},last:0,chat:null,meta:{},max:3,avg:8,kopen:true,prevUnread:null,kd:null,kfor:"",pendId:0,qopen:false,busy:false,full:false,draft:{},photo:"",typingAt:0,cst:"",tick:0};
var LCN=0,LCLAST=null,TKQ=null,TKI={avg:10,max:1},LCIMG={};
function hm(t){return new Date(t).toLocaleTimeString([],{hour:"2-digit",minute:"2-digit"})}
function dkey(t){var d=new Date(t);return d.getFullYear()+"-"+d.getMonth()+"-"+d.getDate()}
function dlabel(t){if(dkey(t)==dkey(now()))return"Today";if(dkey(t)==dkey(now()-86400000))return"Yesterday";return new Date(t).toLocaleDateString([],{day:"numeric",month:"short",year:"numeric"})}
function lcWhen(t){return dkey(t)==dkey(now())?hm(t):new Date(t).toLocaleDateString([],{day:"numeric",month:"short"})}
function lcTitle(c){var l=c.license_key?find(c.license_key):null;if(l&&l.note)return l.note;if(c.license_key)return c.license_key;return"Guest "+String(c.device||"").slice(0,6)}
function lcAv(c){var s=String(c.device||c.id||""),h=0;for(var i=0;i<s.length;i++)h=(h*31+s.charCodeAt(i))%360;return'<span class="av" style="background:hsl('+h+',38%,40%)">'+esc(lcTitle(c).charAt(0).toUpperCase())+"</span>"}
function lcLink(s){return s.replace(/(https?:\/\/[^\s<]+)/g,'<a href="$1" target="_blank" rel="noopener">$1</a>')}
function lcCur(){return LC.list.filter(function(c){return c.id==LC.sel})[0]||null}
function setPane(p){var w=$("lcwrap");if(w)w.setAttribute("data-pane",p)}
function lcQueueInfo(){var o={};LC.list.filter(function(c){return c.status=="wait"}).sort(function(a,b){return a.created_at-b.created_at}).forEach(function(c,i){o[c.id]={pos:i+1,eta:Math.max(1,Math.ceil((i+1)*LC.avg/LC.max))}});return o}

function lcEnter(){
 LC.kopen=window.innerWidth>1250;var w=$("lcwrap");w.classList.toggle("kopen",LC.kopen);
 if(!LC.sel)setPane("list");
 lcLoadList().then(function(){if(LC.sel)return lcPull(true)});
}
function lcFull(on){LC.full=on;var w=$("lcwrap");if(w)w.classList.toggle("full",on);var b=$("lcfullb");if(b)b.innerHTML=ic("full")+'<span class="lbl2">'+(on?"Exit full view":"Full view")+"</span>"}
function lcLoadList(){return api("clist").then(function(d){
 SKEW=d.now-Date.now();LC.list=d.chats;LC.max=d.lc_max||3;LC.avg=d.avg_min||8;
 var tot=0;d.chats.forEach(function(c){if(c.status!="done"&&(c.id!=LC.sel||document.hidden))tot+=c.unread});
 if(LC.prevUnread!==null&&tot>LC.prevUnread)ping("New live chat message");LC.prevUnread=tot;
 var u=0;d.chats.forEach(function(c){if(c.status!="done"&&c.unread)u++});LCN=u;drawNav();
 var sel=$("lcmax");if(sel&&document.activeElement!==sel)sel.value=String(LC.max);var lo=$("lcon");if(lo&&document.activeElement!==lo)lo.checked=d.lc_on!==false;lcSwUi();
 lcList();lcHead()}).catch(function(){})}
function lcSwUi(){var o=$("lcon");if(!o)return;$("lcont").textContent=o.checked?"Support is open":"Support is closed";$("lconh").textContent=o.checked?"Customers can write to you":"Customers only see Closed"}
function lcList(){
 var q=lcQueueInfo(),L=LC.list.filter(function(c){var act=c.status!="done";return LC.filter=="all"||(LC.filter=="active"?act:!act)});
 L.sort(function(a,b){var ra=a.status=="wait"?0:a.status=="live"?1:2,rb=b.status=="wait"?0:b.status=="live"?1:2;if(ra!=rb)return ra-rb;if(ra==0)return a.created_at-b.created_at;return b.last_at-a.last_at});
 var h=L.map(function(c){
  var pv=c.last_sender=="admin"?"You: ":"",txt=(c.last_img&&!c.last_text)?"Photo":(c.last_text||"");
  var tag=c.status=="wait"&&q[c.id]?'<span class="lt2 lcw">Waiting #'+q[c.id].pos+" · about "+q[c.id].eta+" min</span>":c.status=="done"?'<span class="lt2 lcd">Closed</span>':"";
  return'<button class="lci'+(LC.sel==c.id?" on":"")+'" data-l="sel" data-id="'+esc(c.id)+'">'+lcAv(c)+'<span class="lcb"><span class="lt"><b>'+esc(lcTitle(c))+"</b><small>"+(c.last_at?lcWhen(c.last_at):"")+'</small></span><span class="ls"><span class="pv2">'+esc(pv+txt)+"</span>"+(c.unread?'<span class="ub">'+c.unread+"</span>":"")+"</span>"+tag+"</span></button>"}).join("");
 $("lcl").innerHTML=h||'<div class="empty">'+(LC.filter=="done"?"No closed chats.":"No customers are chatting right now.")+"</div>";
 Array.prototype.forEach.call(document.querySelectorAll("[data-lf]"),function(b){b.className=b.getAttribute("data-lf")==LC.filter?"on":""});
 var w=LC.list.filter(function(c){return c.status=="wait"}).length,l=LC.list.filter(function(c){return c.status=="live"}).length;
 $("lcstat").textContent=l+" live · "+w+" waiting"}

function lcSelect(id){
 LC.sel=id;LC.msgs=[];LC.seen={};LC.last=0;LC.chat=null;LC.meta={};LC.kd=null;LC.kfor="";LC.photo="";LC.qopen=false;LC.cst="";
 lcBuildFrame();setPane("chat");lcList();lcPull(true)}
function lcBuildFrame(){
 var c=lcCur();if(!c){$("lcmain").innerHTML='<div class="lcempty">Pick a chat on the left.<br><span class="m">Customers who write to Support in the app appear here.</span></div>';return}
 $("lcmain").innerHTML='<div class="lch"><button class="bt ic lcbk" data-l="back" title="Back">'+ic("back")+'</button><span id="lcav">'+lcAv(c)+'</span><div class="lcht"><b id="lcn"></b><small id="lcsub"></small></div><span class="sp" style="flex:1"></span>'
 +'<button class="bt sm" data-l="key" title="Customer and key">'+ic("keys")+'<span class="lbl2">Key</span></button>'
 +'<button class="bt sm" data-l="full" id="lcfullb" title="Full view">'+ic("full")+'<span class="lbl2">'+(LC.full?"Exit full view":"Full view")+"</span></button>"
 +'<button class="bt sm" data-l="done" id="lcdoneb">Close chat</button>'
 +'<details class="mn"><summary class="bt sm ic">'+ic("more")+'</summary><div class="mnb"><button class="bt sm" data-l="clear">Clear messages</button><button class="bt sm bad" data-l="del">Delete chat</button></div></details></div>'
 +'<div class="lcm" id="lcm"><div id="lcmi"></div><div class="mrow in" id="lctyp" hidden><div class="bb typ"><i></i><i></i><i></i></div></div></div><div class="lcq" id="lcq" hidden></div><div class="lcc" id="lcc"></div>';
 lcHead();lcComposer()}
function lcHead(){
 var c=lcCur(),ch=LC.chat,m=LC.meta;if(!$("lcn")||(!c&&!ch))return;var o=ch||c,st=(ch&&ch.status)||c.status,q=c?lcQueueInfo()[c.id]:null,sub;
 if(st=="done")sub="Closed";else if(m.user_typing)sub="typing...";else if(st=="wait"&&q)sub="Waiting in queue #"+q.pos+" · about "+q.eta+" min";else if(m.user_online)sub="online";else sub=c&&c.user_seen?"last seen "+ago(c.user_seen):"offline";
 $("lcn").textContent=lcTitle(o);$("lcsub").textContent=sub;$("lcav").innerHTML=lcAv(o);
 var d=$("lcdoneb");if(d)d.hidden=st=="done";
 var t=$("lctyp");if(t)t.hidden=!m.user_typing}
function lcComposer(){
 var box=$("lcc");if(!box)return;var c=lcCur(),st=(LC.chat&&LC.chat.status)||(c&&c.status)||"live";LC.cst=st;
 if(st=="done"){box.className="lcclosed";box.innerHTML='<div class="m" style="margin-bottom:8px">This chat is closed.</div><div class="row" style="justify-content:center"><button class="bt pri" data-l="reopen">Reopen chat</button><button class="bt" data-l="clear">Clear messages</button><button class="bt bad" data-l="del">Delete</button></div>';$("lcq").hidden=true;return}
 box.className="lcc";
 box.innerHTML='<input type="file" accept="image/*" id="lcf" hidden><button class="bt ic" data-l="photo" id="lcpb" title="Photo">'+ic("img")+'</button><button class="bt ic" data-l="quick" title="Quick replies">'+ic("bolt")+'</button><textarea id="lci" rows="1" placeholder="Type a message"></textarea><button class="lcsend" data-l="send" title="Send (Enter)">'+ic("send")+"</button>";
 $("lci").value=LC.draft[LC.sel]||"";lcAutosize();lcPhotoUi();lcQuick()}
function lcQuick(){var q=$("lcq");if(!q)return;if(!LC.qopen||LC.cst=="done"){q.hidden=true;return}q.hidden=false;q.innerHTML=CANNED.map(function(x,i){return'<button class="chip" data-l="qr" data-i="'+i+'">'+esc(x[0])+"</button>"}).join("")}
function lcPhotoUi(){var b=$("lcpb");if(b){b.className="bt ic"+(LC.photo?" pri":"");b.title=LC.photo?"Photo added - tap to remove":"Photo"}}
function lcAutosize(){var t=$("lci");if(!t)return;t.style.height="auto";t.style.height=Math.min(120,t.scrollHeight)+"px"}

function lcBub(m){
 if(m.sender=="sys")return'<div class="sysm"><span>'+esc(m.text)+"</span></div>";
 var out=m.sender=="admin",h='<div class="mrow '+(out?"out":"in")+'"><div class="bb">';
 if(m.img)h+='<div class="mimg" id="lim_'+m.id+'"><div class="m ph">Loading photo...</div></div>';
 if(m.text)h+=lcLink(esc(m.text));
 return h+'<span class="mt">'+hm(m.created_at)+(out?'<i class="tk" data-mid="'+m.id+'">'+ic("tick")+"</i>":"")+"</span></div></div>"}
function lcAppend(arr,first){
 var box=$("lcm"),mi=$("lcmi");if(!box||!mi)return;
 var stick=first||box.scrollHeight-box.scrollTop-box.clientHeight<90,added=0;
 arr.forEach(function(m){
  if(LC.seen[m.id])return;LC.seen[m.id]=1;
  var prev=LC.msgs[LC.msgs.length-1];
  if(!prev||dkey(prev.created_at)!=dkey(m.created_at))mi.insertAdjacentHTML("beforeend",'<div class="dsep"><span>'+dlabel(m.created_at)+"</span></div>");
  LC.msgs.push(m);mi.insertAdjacentHTML("beforeend",lcBub(m));added++;
  if(m.img)lcLoadImg(m.id)});
 if(added&&stick)box.scrollTop=box.scrollHeight}
function lcTicks(){var ur=LC.meta.user_read||0;Array.prototype.forEach.call(document.querySelectorAll("#lcm .tk"),function(el){if(!el.classList.contains("rd")&&+el.getAttribute("data-mid")<=ur){el.classList.add("rd");el.innerHTML=ic("ticks")}})}
function lcLoadImg(mid){if(LCIMG[mid]){lcShowImg(mid);return}api("cimg",{id:mid}).then(function(d){if(d.img){LCIMG[mid]=d.img;lcShowImg(mid)}}).catch(function(){})}
function lcShowImg(mid){var e=$("lim_"+mid);if(e)e.innerHTML='<img alt="photo" data-l="zoom" data-m="'+mid+'" src="data:image/jpeg;base64,'+LCIMG[mid]+'">'}
function lcZoom(mid){if(!LCIMG[mid])return;var d=document.createElement("div");d.id="lbx";d.innerHTML='<img alt="photo" src="data:image/jpeg;base64,'+LCIMG[mid]+'">';d.onclick=function(){d.remove()};document.body.appendChild(d)}

function lcPull(read){
 var id=LC.sel;if(!id)return Promise.resolve();
 return api("cchat",{id:id,since:LC.last,read:!document.hidden&&read!==false}).then(function(d){
  if(LC.sel!=id)return;
  SKEW=d.now-Date.now();var first=LC.last==0;
  LC.chat=d.chat;LC.meta={user_typing:d.user_typing,user_online:d.user_online,user_read:d.user_read};
  if(d.messages.length)LC.last=d.messages[d.messages.length-1].id;
  lcAppend(d.messages,first);lcTicks();lcHead();
  if(d.chat.status!=LC.cst)lcComposer();
  var kf=d.chat.id+"|"+d.chat.license_key;if(LC.kfor!=kf){LC.kfor=kf;lcKeyReload()}
 }).catch(function(e){if(/not found/i.test(e.message)){LC.sel=null;lcBuildFrame();setPane("list");lcLoadList()}})}
function lcSend(){
 var ta=$("lci");if(!ta||LC.busy||!LC.sel)return;var text=ta.value.trim(),img=LC.photo||"";if(!text&&!img)return;
 var id=LC.sel,pid="pd"+(++LC.pendId),box=$("lcm");LC.busy=true;
 var tp=$("lctyp");if(tp)tp.insertAdjacentHTML("beforebegin",'<div class="mrow out pend" id="'+pid+'"><div class="bb">'+(img?"[photo] ":"")+lcLink(esc(text))+'<span class="mt">'+ic("tick")+"</span></div></div>");
 if(box)box.scrollTop=box.scrollHeight;
 ta.value="";LC.draft[id]="";LC.photo="";lcPhotoUi();lcAutosize();
 api("csend",{id:id,text:text,image:img}).then(function(){var e=$(pid);if(e)e.remove();LC.busy=false;return lcPull(true).then(lcLoadList)}).catch(function(e){var el=$(pid);if(el)el.remove();LC.busy=false;var t2=$("lci");if(t2){t2.value=text;LC.draft[id]=text;lcAutosize()}LC.photo=img;lcPhotoUi();bad(e)})}

/* key panel inside the chat: the same things as the Keys tab, right next to the conversation */
function lcKeyReload(){
 var c=LC.chat;if(!c){lcKey();return}var k=c.license_key;if(!k){LC.kd=null;lcKey();return}
 api("info",{license_key:k}).then(function(d){SKEW=d.now-Date.now();LC.kd={key:k,license:d.license,devices:d.devices};lcKey()}).catch(function(){LC.kd=null;lcKey()})}
function lcOpts(sel){return(sel?'<option value="1d">1 day</option><option value="7d">7 days</option><option value="30d">30 days</option><option value="1h">1 hour</option><option value="6h">6 hours</option>':'<option value="1d">1 day</option><option value="7d">7 days</option><option value="30d">30 days</option><option value="1h">1 hour</option>')}
function lcKey(){
 var el=$("lcside");if(!el)return;var c=LC.chat;if(!c){el.innerHTML="";return}
 var inf={};try{inf=JSON.parse(c.info||"{}")}catch(e){}
 var h='<div class="ds" style="display:flex;align-items:center;gap:8px"><b style="font-size:14px">Customer</b><span style="flex:1"></span><button class="bt sm ic" data-l="kclose" title="Hide">'+ic("x")+"</button></div>"
 +'<div class="ds"><div class="facts"><div><span>Phone</span><b>'+esc(inf.model||"-")+"</b></div><div><span>Android / app</span><b>"+esc((inf.android||"-")+" / "+(inf.app||"-"))+"</b></div><div><span>Last error</span><b>"+esc(inf.code||inf.err||"-")+"</b></div><div><span>Chat started</span><b>"+esc(fmt(c.created_at))+'</b></div><div style="grid-column:span 2"><span>Device ID</span><b class="mono" style="font-size:11px;word-break:break-all">'+esc(c.device)+"</b></div></div></div>";
 var k=c.license_key;
 if(!k){
  h+='<div class="ds"><h3>Key</h3><div class="m" style="margin-bottom:8px">No key is linked to this chat.</div><div class="kc"><input id="lk_link" placeholder="VID-XXXX-XXXX-XXXX-XXXX"><button class="bt" data-l="klink">Link</button></div></div>'
  +'<div class="ds"><h3>New key for this customer</h3><div class="kc"><select id="lk_new">'+lcOpts(false)+'</select><button class="bt pri" data-l="knew">Create &amp; send</button></div></div>';
  el.innerHTML=h;return}
 var d=(LC.kd&&LC.kd.key==k)?LC.kd:null,l=d?d.license:find(k);
 if(!l){h+='<div class="ds"><h3>Key</h3><a href="#" data-a="openkey" data-k="'+esc(k)+'" class="mono">'+esc(k)+'</a><div class="m" style="margin-top:6px">Loading key...</div></div>';el.innerHTML=h;return}
 var s=status(l),n=now();
 h+='<div class="ds"><h3>Key</h3><div class="row" style="justify-content:space-between"><a href="#" data-a="openkey" data-k="'+esc(k)+'" class="mono" style="font-weight:700">'+esc(k)+'</a><span class="st s-'+s[1]+'">'+s[0]+'</span></div>'
 +'<div class="ks" style="margin-top:10px"><div><span>Expires</span><b>'+(l.expires?esc(fmt(l.expires)):(l.mins?"Starts at first login":"Never"))+'</b></div><div><span>Time left</span><b>'+(l.revoked?"Locked":l.expires?(l.expires>n?esc(left(l.expires-n)):"Ended"):l.mins?esc(dur(l.mins)):"Lifetime")+'</b></div><div><span>Phones</span><b>'+(l.devices!=null?l.devices:"-")+" / "+l.max+"</b></div></div></div>";
 h+='<div class="ds"><h3>Phones on this key</h3>'+((d&&d.devices&&d.devices.length)?d.devices.map(function(x){return'<div class="dev"><div><div class="mono">'+esc(String(x.device).slice(0,12))+'...</div><div class="m">last seen '+ago(x.last_seen)+(x.device==c.device?" · this chat":"")+'</div></div><button class="bt sm bad" data-l="kdev" data-d="'+esc(x.device)+'">Sign out</button></div>'}).join(""):'<div class="m">'+(d?"No phones registered.":"Loading...")+"</div>")+"</div>";
 h+='<div class="ds"><h3>Extend this key</h3><div class="kc"><select id="lk_ext">'+lcOpts(true)+'</select><button class="bt pri" data-l="kext">Extend &amp; send</button></div></div>'
 +'<div class="ds"><h3>New key</h3><div class="kc"><select id="lk_new">'+lcOpts(false)+'</select><button class="bt" data-l="knew">Create &amp; send</button></div></div>'
 +'<div class="ds"><h3>Actions</h3><div class="kx" style="margin-top:0"><button class="bt sm" data-l="kagain">Send key again</button><button class="bt sm" data-l="kauth">Authorize this phone</button><button class="bt sm" data-l="kreset">Reset phones</button>'+(l.revoked?'<button class="bt sm" data-l="krest">Restore key</button>':'<button class="bt sm bad" data-l="kexp">Expire now</button>')+'<button class="bt sm" data-a="openkey" data-k="'+esc(k)+'">Open key manager</button></div></div>';
 el.innerHTML=h}
function lcSay(text){return api("csend",{id:LC.chat.id,text:text})}
function lcDone(msg){toast(msg);return load().then(function(){return lcKeyReload()}).then(function(){return lcPull(true)}).then(lcLoadList)}

document.addEventListener("click",function(e){
 var b=e.target.closest&&e.target.closest("[data-l]");if(!b)return;
 var a=b.getAttribute("data-l"),c=LC.chat,k=c?c.license_key:"";
 if(a=="sel"){lcSelect(b.getAttribute("data-id"));return}
 if(a=="back"){LC.sel=null;lcBuildFrame();setPane("list");lcList();return}
 if(a=="key"){if(window.innerWidth<=860){setPane("key");lcKey();return}LC.kopen=!LC.kopen;$("lcwrap").classList.toggle("kopen",LC.kopen);return}
 if(a=="kclose"){if(window.innerWidth<=860){setPane("chat");return}LC.kopen=false;$("lcwrap").classList.remove("kopen");return}
 if(a=="full"){lcFull(!LC.full);return}
 if(a=="zoom"){lcZoom(b.getAttribute("data-m"));return}
 if(a=="send"){lcSend();return}
 if(a=="photo"){if(LC.photo){LC.photo="";lcPhotoUi()}else{var f=$("lcf");if(f)f.click()}return}
 if(a=="quick"){LC.qopen=!LC.qopen;lcQuick();return}
 if(a=="qr"){var ta=$("lci");if(ta){ta.value=CANNED[+b.getAttribute("data-i")][1];LC.draft[LC.sel]=ta.value;lcAutosize();ta.focus()}return}
 if(a=="clearall"){if(!confirm("Delete ALL closed chats and their messages? This cannot be undone."))return;api("cclear-closed",{}).then(function(){if(lcCur()&&lcCur().status=="done"){LC.sel=null;lcBuildFrame();setPane("list")}toast("Closed chats cleared");return lcLoadList()}).catch(bad);return}
 if(!c)return;
 if(a=="done"){api("cdone",{id:c.id}).then(function(){toast("Chat closed. The next waiting customer is connected.");return lcPull(true).then(lcLoadList)}).catch(bad);return}
 if(a=="reopen"){api("cdone",{id:c.id,reopen:true}).then(function(){return lcPull(true).then(lcLoadList)}).catch(bad);return}
 if(a=="clear"){if(!confirm("Clear all messages of this chat? This cannot be undone."))return;api("cclear",{id:c.id}).then(function(){LC.msgs=[];LC.seen={};LC.last=0;lcBuildFrame();toast("Messages cleared");return lcPull(true).then(lcLoadList)}).catch(bad);return}
 if(a=="del"){if(!confirm("Delete this chat and its messages?"))return;api("cdelete",{id:c.id}).then(function(){LC.sel=null;lcBuildFrame();setPane("list");return lcLoadList()}).catch(bad);return}
 if(a=="klink"){var lk=$("lk_link").value.trim().toUpperCase();if(!lk)return;api("csetkey",{id:c.id,license_key:lk}).then(function(){LC.kfor="";toast("Key linked");return lcPull(true)}).catch(bad);return}
 if(a=="kdev"){var dv=b.getAttribute("data-d");if(!confirm("Sign out this phone from the key?"))return;api("removedev",{license_key:k,device:dv}).then(function(){return lcDone("Phone signed out")}).catch(bad);return}
 if(a=="kext"&&k){var se=$("lk_ext"),dd=splitDur(se.value),addTxt=se.options[se.selectedIndex].text;if(!confirm("Extend the key "+k+" by "+addTxt+" and send the details to this customer?"))return;var oldExp;api("info",{license_key:k}).then(function(d0){oldExp=d0.license.expires;return api("extend",{license_key:k,amount:dd.amount,unit:dd.unit})}).then(function(){return api("info",{license_key:k})}).then(function(d){SKEW=d.now-Date.now();return lcSay(keyMsg("Your Vidro key has been extended!",d.license,"",oldExp,addTxt,""))}).then(function(){return lcDone("Key extended and details sent in the chat")}).catch(bad);return}
 if(a=="knew"){var sn=$("lk_new"),nd=splitDur(sn.value),nTxt=sn.options[sn.selectedIndex].text;if(!confirm("Create a new key ("+nTxt+") and send it in this chat?"))return;api("create",{amount:nd.amount,unit:nd.unit,count:1,max_devices:1,note:("Live chat "+c.id).slice(0,80)}).then(function(r){var nk=r.keys[0];return api("csetkey",{id:c.id,license_key:nk}).then(function(){return api("info",{license_key:nk})}).then(function(d){SKEW=d.now-Date.now();return lcSay(keyMsg("Here is your new Vidro key!",d.license,""))})}).then(function(){LC.kfor="";return lcDone("New key created and sent in the chat")}).catch(bad);return}
 if(a=="kagain"&&k){api("info",{license_key:k}).then(function(d){SKEW=d.now-Date.now();return lcSay(keyMsg("Here is your Vidro key again.",d.license))}).then(function(){return lcDone("Key details sent in the chat")}).catch(bad);return}
 if(a=="kauth"&&k){if(!confirm("Authorize this phone for "+k+"?\n\nIf the key already has its maximum phones, the oldest phone is removed.\nYou can undo it with Sign out."))return;api("authorize",{license_key:k,device:c.device}).then(function(){return lcSay("Your phone is approved. Open Vidro and tap Activate.")}).then(function(){return lcDone("Phone authorized and the customer was told")}).catch(bad);return}
 if(a=="kreset"&&k){if(!confirm("Remove all phones from "+k+"? The next phone that activates becomes the new one."))return;api("reset",{license_key:k}).then(function(){return lcDone("Phones reset")}).catch(bad);return}
 if(a=="kexp"&&k){if(!confirm("Expire the key "+k+" now? The app locks within about 2 minutes."))return;api("revoke",{license_key:k}).then(function(){return lcDone("Key expired")}).catch(bad);return}
 if(a=="krest"&&k){api("restore",{license_key:k}).then(function(){return lcDone("Key restored")}).catch(bad);return}
});
document.addEventListener("input",function(e){var t=e.target;if(t.id!="lci")return;LC.draft[LC.sel]=t.value;lcAutosize();var n=Date.now();if(t.value&&LC.chat&&n-LC.typingAt>3000){LC.typingAt=n;api("ctyping",{id:LC.chat.id}).catch(function(){})}});
document.addEventListener("keydown",function(e){
 if(e.key=="Escape"&&LC.full&&VIEW=="live"){lcFull(false);return}
 if(e.key=="Enter"&&!e.shiftKey&&e.target&&e.target.id=="lci"){e.preventDefault();lcSend()}});
document.addEventListener("change",function(e){var c=e.target;
 if(c.id=="lcf"){if(c.files&&c.files[0])shrinkPhoto(c.files[0]).then(function(b){LC.photo=b;lcPhotoUi();toast("Photo added - press send")}).catch(function(){toast("Could not read this photo")});c.value="";return}
 if(c.id=="lcon"){lcSwUi();api("setsettings",{lc_on:c.checked?1:0}).then(function(){toast(c.checked?"Support is OPEN":"Support is CLOSED for customers")}).catch(function(x){c.checked=!c.checked;lcSwUi();bad(x)});return}
 if(c.id=="lcmax"){api("setsettings",{lc_max:c.value}).then(function(){toast("Live chats at once: "+c.value);return lcLoadList()}).catch(bad);return}
 if(c.id=="tkmax"){api("setsettings",{tk_max:c.value}).then(function(){toast("Tickets handled at once: "+c.value);return loadTickets()}).catch(bad)}});
document.addEventListener("click",function(e){var f=e.target.closest&&e.target.closest("[data-lf]");if(f){LC.filter=f.getAttribute("data-lf");lcList()}});
setInterval(function(){if(VIEW!="live"||$("app").hidden||document.hidden)return;LC.tick++;if(LC.tick%2==0)lcLoadList();if(LC.sel)lcPull(true)},2500);

/* ---------- phone reset tool ---------- */
function showCustomer(d,dv,code){var l=d.license,s=status(l),reg=dv&&d.devices&&d.devices.some(function(x){return x.device==dv});
var h='<div class="res"><div class="row" style="justify-content:space-between"><span class="mono" style="font-weight:700">'+esc(l.key)+'</span><span class="st s-'+s[1]+'">'+s[0]+'</span></div><div class="m">'+esc(l.note||"No note")+" · "+esc(timeLine(l))+'</div><div class="m">Phones '+l.devices+" of "+l.max+(code?" · request code "+esc(code):(dv?(reg?" · this phone is already registered":" · this phone is NEW (not registered)"):""))+"</div>";
(d.devices||[]).forEach(function(x){h+='<div class="dev"><div class="mono">'+esc(x.device)+'</div><div class="m">seen '+ago(x.last_seen)+"</div></div>"});
h+='<div class="row" style="margin-top:10px">'+((code||(dv&&!reg))?'<button class="bt pri" data-a="authorize" data-k="'+esc(l.key)+'" data-d="'+esc(dv||"")+'" data-c="'+esc(code||"")+'">Authorize this phone</button>':"")+'<button class="bt" data-a="recovery" data-k="'+esc(l.key)+'" data-into="supres">Recovery code</button><button class="bt" data-a="reset" data-k="'+esc(l.key)+'">Reset phones</button>'+(l.revoked?'<button class="bt" data-a="restore" data-k="'+esc(l.key)+'">Restore key</button>':"")+"</div></div>";
$("supres").innerHTML=h}
function findCustomer(){var t=$("sup").value;
if(/^\s*\d{4}[\s-]?\d{4}\s*$/.test(t)){api("request",{code:t}).then(function(d){showCustomer(d,d.device,d.code)}).catch(function(e){$("supres").innerHTML='<div class="m" style="color:var(--bd);margin-top:10px">'+esc(e.message)+"</div>"});return}
var k=(t.match(/VID(?:-[A-Za-z0-9]{4}){4}/i)||[])[0],dv=(t.match(/\b[0-9a-f]{32}\b/i)||[])[0];
if(!k)k=($("supkey").value.match(/VID(?:-[A-Za-z0-9]{4}){4}/i)||[])[0];
if(!k){$("supres").innerHTML='<div class="m" style="color:var(--bd);margin-top:10px">Type the customer key in the Key box (or ask them to send it).</div>';return}
api("info",{license_key:k.toUpperCase()}).then(function(d){showCustomer(d,dv&&dv.toLowerCase())}).catch(function(e){$("supres").innerHTML='<div class="m" style="color:var(--bd);margin-top:10px">'+esc(e.message)+"</div>"})}

/* ---------- actions ---------- */
function after(msg,k){toast(msg);return load().then(function(){if(DK){return api("info",{license_key:DK}).then(function(d){DINFO=d;drawDrawer()}).catch(function(){})}})}
function keyMsg(title,l,extra,oldExp,addTxt,end){var n=now(),st=l.revoked?"Disabled":!l.expires?(l.mins?"Starts when you activate it":"Lifetime"):l.expires<n?"Expired":"Active",lines=[title,"","KEY: "+l.key,""];if(addTxt)lines.push("Time added: "+addTxt);if(oldExp!==undefined)lines.push("Old expiry: "+(oldExp?fmt(oldExp)+(oldExp<n?" (expired)":""):"not started yet"));lines.push("New expiry: "+(l.expires?fmt(l.expires):l.mins?"starts at first activation":"never (lifetime)"));if(l.expires&&l.expires>n)lines.push("Time left: "+left(l.expires-n));else if(!l.expires&&l.mins)lines.push("Valid for: "+dur(l.mins));lines.push("Phones allowed: "+l.max,"Status: "+st);if(extra)lines.push("",extra);if(end)lines.push("",end);return lines.join("\n")}
function splitDur(v){return{amount:parseInt(v,10),unit:v.slice(-1)=="m"?"minute":v.slice(-1)=="h"?"hour":"day"}}
function selKeys(){return Object.keys(SEL).filter(function(k){return SEL[k]})}
document.addEventListener("click",function(e){
var v=e.target.closest&&e.target.closest("[data-v]");if(v){go(v.getAttribute("data-v"));return}
var tb=e.target.closest&&e.target.closest("[data-tab]");if(tb){TAB=tb.getAttribute("data-tab");drawKeys();return}
var tt=e.target.closest&&e.target.closest("[data-tt]");if(tt){TT=tt.getAttribute("data-tt");drawSupport();return}
var tf=e.target.closest&&e.target.closest("[data-tf]");if(tf){TF=tf.getAttribute("data-tf");drawSupport();return}
var ch=e.target.closest&&e.target.closest("[data-p]");if(ch){var i=ch.getAttribute("data-p"),p=PRESETS[i];$("amt").value=p[1]||1;$("unit").value=p[2];hint();Array.prototype.forEach.call($("chips").children,function(c){c.className="chip"+(c.getAttribute("data-p")==i?" on":"")});return}
if(e.target.id=="veil"){closeKey();return}
var b=e.target.closest&&e.target.closest("[data-a]");if(!b)return;
var a=b.getAttribute("data-a"),k=b.getAttribute("data-k"),t=b.getAttribute("data-t");
if(a=="chk")return;
if(a=="refresh"){load();if(VIEW=="support")loadTickets();if(VIEW=="live")lcLoadList();if(VIEW=="devices")loadDeviceLogs();if(VIEW=="free")loadFree();return}
if(a=="devrefresh"){loadDeviceLogs();return}
if(a=="freerefresh"){loadFree();return}
if(a=="freesave"){api("free-set",{free_enabled:$("fe").value,free_ads:$("fads").value,free_cap:$("fcap").value,free_min_sec:$("fmin").value,free_minutes:$("fdur").value,free_game_id:$("fgid").value,free_placement:$("fpl").value,free_test:$("ftest").value}).then(function(){toast("Saved");loadFree()}).catch(bad);return}
if(a=="freedevreset"){if(!confirm("Reset the ad limit for this phone? Its running free key is ended and it can watch the ads again right now."))return;api("free-reset-device",{device:b.getAttribute("data-d")}).then(function(){toast("Phone reset. It can watch ads again");loadFree();load()}).catch(bad);return}
if(a=="freeresettoday"){if(!confirm("Reset today's key limit? The daily counter starts again from 0 (keys already given keep working)."))return;api("free-reset-today",{}).then(function(){toast("Today's limit reset");loadFree()}).catch(bad);return}
if(a=="freereset"){if(!confirm("End this free key now? The phone can then watch the ads again for a new key."))return;api("free-reset",{id:b.getAttribute("data-id")}).then(function(){toast("Done");loadFree();load()}).catch(bad);return}
if(a=="theme"){var cur=document.documentElement.getAttribute("data-theme")||(matchMedia("(prefers-color-scheme:dark)").matches?"dark":"light"),nx=cur=="dark"?"light":"dark";document.documentElement.setAttribute("data-theme",nx);try{localStorage.setItem("theme",nx)}catch(x){}return}
if(a=="npwshow"){var q=$("npw"),sh=q.type=="password";q.type=sh?"text":"password";b.textContent=sh?"Hide":"Show";return}
if(a=="setpw"){var np=$("npw").value;if(np.length<6){toast("Use at least 6 characters");return}if(!confirm("Change the admin password? Use the new one next time you sign in."))return;api("setpw",{new_password:np}).then(function(){PW=np;try{sessionStorage.setItem("pw",np);if(localStorage.getItem("pwr")!==null)localStorage.setItem("pwr",np)}catch(e){}$("npw").value="";toast("Password changed")}).catch(bad);return}
if(a=="logout"){try{sessionStorage.removeItem("pw");localStorage.removeItem("pwr")}catch(x){}PW="";$("pw").value="";closeKey();showApp(false);return}
if(a=="copy"||a=="copyall"){copy(k);return}
if(a=="export"){exportCsv();return}
if(a=="stat"){var f=b.getAttribute("data-f");if(f=="support"||f=="live"){go(f);return}TAB=f;go("keys");return}
if(a=="quick"){var q=QUICK[b.getAttribute("data-i")];makeKeys({note:"",amount:q[1]||1,unit:q[2],max_devices:1,count:1},$("qres"));return}
if(a=="openkey"){e.preventDefault();openKey(k);return}
if(a=="closekey"){closeKey();return}
if(a=="bclear"){SEL={};drawKeys();return}
if(a=="bcopy"){copy(selKeys().join("\n"));return}
if(a=="bulk"){var ks=selKeys(),op=b.getAttribute("data-b"),body={keys:ks,action:op};
 if(op=="delete"&&!confirm("Delete "+ks.length+" keys for good?"))return;
 if(op=="revoke"&&!confirm("Expire "+ks.length+" keys now?"))return;
 if(op=="reset"&&!confirm("Remove all phones from "+ks.length+" keys?"))return;
 if(op=="extend"){var d=splitDur($("bx").value);body.amount=d.amount;body.unit=d.unit}
 api("bulk",body).then(function(r){if(op=="delete")SEL={};toast(r.n+" keys updated");return load()}).catch(bad);return}
if(a=="savekey"){api("update",{license_key:k,note:$("dn").value,max_devices:$("dp").value}).then(function(){return after("Saved")}).catch(bad);return}
if(a=="cmsg"){copy(custMsg(k,find(k)));return}
if(a=="recovery"){var into=b.getAttribute("data-into")||"drec";api("recovery",{license_key:k,hours:48}).then(function(r){$(into).innerHTML=recBox(k,r);toast("Recovery code ready")}).catch(bad);return}
if(a=="removedev"){if(!confirm("Sign out this phone? It is locked at its next check."))return;api("removedev",{license_key:k,device:b.getAttribute("data-d")}).then(function(){return after("Phone signed out")}).then(function(){if(TSEL&&TT=="key")kdevLoad(TK.filter(function(x){return x.id==TSEL})[0])}).catch(bad);return}
if(a=="delete"&&!confirm("Delete "+k+" for good?"))return;
if(a=="revoke"&&!confirm("Expire "+k+" now? The customer is locked out within about 2 minutes."))return;
if(a=="reset"&&!confirm("Remove all registered phones from "+k+"? They are signed out at their next check."))return;
if(a=="delete"||a=="revoke"||a=="restore"||a=="reset"||a=="extend"||a=="authorize"){
 var bd={license_key:k};if(a=="authorize"){bd.device=b.getAttribute("data-d");bd.code=b.getAttribute("data-c")}
 if(a=="extend"){var dd=splitDur($("dx").value);bd.amount=dd.amount;bd.unit=dd.unit}
 api(a,bd).then(function(){if(a=="delete")closeKey();var m={extend:"Time added",revoke:"Key expired",reset:"Phones cleared",authorize:"Phone authorized. Customer can Activate now",restore:"Key restored",delete:"Key deleted"}[a];
  if(a=="authorize"&&bd.code)$("supres").innerHTML='<div class="res"><b>Done.</b> Phone authorized for '+esc(k)+". Tell the customer to tap Activate in the app.</div>";
  return after(m).then(function(){if((a=="reset"||a=="restore"||a=="authorize")&&$("sup").value&&!bd.code)findCustomer()})}).catch(bad);return}
/* support */
if(a=="tsel"){TSEL=t;TT="chat";drawSupport();return}
if(a=="tback"){TSEL=null;TT="chat";drawSupport();return}
if(a=="alerts"){try{Notification.requestPermission().then(function(p){toast(p=="granted"?"Alerts on while this page is open":"Alerts blocked in browser settings")})}catch(x){toast("Not supported in this browser")}return}
if(a=="trefresh"){loadTickets();return}
if(a=="qr"){var r=$("r_"+TSEL);if(r){r.value=CANNED[b.getAttribute("data-i")][1];r.focus();DRAFT[TSEL]=r.value}return}
if(a=="timg"){var mid=b.getAttribute("data-m");api("mimg",{id:mid}).then(function(d){$("im_"+mid).innerHTML=d.img?'<img alt="photo" style="max-width:100%;border-radius:8px;margin-top:6px" src="data:image/jpeg;base64,'+d.img+'">':"No photo"}).catch(bad);return}
var tk=TK.filter(function(x){return x.id==t})[0];
if(a=="tphoto"){if(PHOTO[t]){delete PHOTO[t];photoUi(t)}else{$("f_"+t).click()}return}
if(a=="tsend"){var rr=$("r_"+t).value.trim(),ph=PHOTO[t]||"";if(!rr&&!ph)return;api("treply",{id:t,reply:rr,image:ph}).then(function(){DRAFT[t]="";delete PHOTO[t];$("r_"+t).value="";toast(ph?"Reply and photo sent":"Reply sent");return loadTickets()}).catch(bad);return}
if(a=="textend"&&tk&&tk.license_key){var sel=$("te_"+t),dd=splitDur(sel.value),addTxt=sel.options[sel.selectedIndex].text.replace("Extend +","");if(!confirm("Extend the existing key "+tk.license_key+" by "+addTxt+" and send the details to this customer?"))return;var oldExp;api("info",{license_key:tk.license_key}).then(function(d0){oldExp=d0.license.expires;return api("extend",{license_key:tk.license_key,amount:dd.amount,unit:dd.unit})}).then(function(){return api("info",{license_key:tk.license_key})}).then(function(d){SKEW=d.now-Date.now();return api("treply",{id:t,reply:keyMsg("Your Vidro key has been extended!",d.license,"",oldExp,addTxt,"")})}).then(function(){toast("Key extended and full details sent in chat");load();TT="chat";return loadTickets()}).catch(bad);return}
if(a=="tkeyagain"&&tk&&tk.license_key){api("info",{license_key:tk.license_key}).then(function(d){SKEW=d.now-Date.now();return api("treply",{id:t,reply:keyMsg("Here is your Vidro key again.",d.license)})}).then(function(){toast("Key details sent in chat");TT="chat";return loadTickets()}).catch(bad);return}
if(a=="tnew"&&tk){var ns=$("tn_"+t),nd=splitDur(ns.value),nTxt=ns.options[ns.selectedIndex].text.replace("New key ","");if(!confirm("Create a new key ("+nTxt+") and send it in this chat?"))return;api("create",{amount:nd.amount,unit:nd.unit,count:1,max_devices:1,note:("Support "+(tk.contact||t)).slice(0,80)}).then(function(r){var k=r.keys[0];return api("tsetkey",{id:t,license_key:k}).then(function(){return api("info",{license_key:k})}).then(function(d){SKEW=d.now-Date.now();return api("treply",{id:t,reply:keyMsg("Here is your new Vidro key!",d.license,"")})})}).then(function(){toast("New key created and sent in chat");load();TT="chat";return loadTickets()}).catch(bad);return}
if(a=="tlink"){var lk=$("tl_"+t).value.trim().toUpperCase();if(!lk)return;api("tsetkey",{id:t,license_key:lk}).then(function(){toast("Key linked");return loadTickets()}).catch(bad);return}
if(a=="tauth"&&tk){if(!confirm("Authorize this phone for "+tk.license_key+"?\n\nIf the key already has its maximum phones, the oldest phone is removed.\nYou can undo it later with Sign out (Key tab)."))return;api("authorize",{license_key:tk.license_key,device:tk.device}).then(function(){return api("treply",{id:t,reply:"Your phone is approved. Open Vidro and tap Activate."})}).then(function(){return api("tdone",{id:t})}).then(function(){toast("Phone authorized and customer told");load();return loadTickets()}).catch(bad);return}
if(a=="tdone"||a=="topen"){api("tdone",{id:t,reopen:a=="topen"}).then(loadTickets).catch(bad);return}
if(a=="tclose"){if(!confirm("Close this request and clear all its messages? This cannot be undone."))return;api("tclear",{id:t,close:true}).then(function(){toast("Closed and cleared");return loadTickets()}).catch(bad);return}
if(a=="tclr"){if(!confirm("Clear all messages of this request? This cannot be undone."))return;api("tclear",{id:t}).then(function(){toast("Chat cleared");return loadTickets()}).catch(bad);return}
if(a=="tclearall"){if(!confirm("Delete ALL closed requests and their messages? This cannot be undone."))return;api("tclear-closed",{}).then(function(){TSEL=null;toast("Closed requests cleared");return loadTickets()}).catch(bad);return}
if(a=="tdel"){if(!confirm("Delete this request and its messages?"))return;api("tdelete",{id:t}).then(function(){TSEL=null;return loadTickets()}).catch(bad)}
});
document.addEventListener("change",function(e){var c=e.target;if(/^f_/.test(c.id)){var tid=c.id.slice(2);if(c.files&&c.files[0])shrinkPhoto(c.files[0]).then(function(b){PHOTO[tid]=b;photoUi(tid)}).catch(function(){toast("Could not read this photo")});c.value="";return}
if(c.id=="selall"){filtered().forEach(function(l){SEL[l.key]=c.checked});drawKeys();return}
if(c.getAttribute&&c.getAttribute("data-a")=="chk"){SEL[c.getAttribute("data-k")]=c.checked;drawKeys()}});
document.addEventListener("keydown",function(e){
if(e.key=="Escape"&&DK)closeKey();
if(e.key=="/"&&!/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)&&!$("app").hidden){e.preventDefault();if(VIEW!="keys")go("keys");$("q").focus()}
if(e.key=="Enter"&&(e.ctrlKey||e.metaKey)&&document.activeElement&&/^r_/.test(document.activeElement.id)){var b=document.querySelector('[data-a="tsend"]');if(b)b.click()}});
$("q").oninput=drawKeys;$("devq").oninput=drawDeviceLogs;$("fq").oninput=function(){drawFree(false)};$("sort").onchange=function(){SORT=this.value;drawKeys()};
$("amt").oninput=hint;$("unit").onchange=hint;
$("mk").onclick=function(){makeKeys({note:$("note").value,amount:$("amt").value,unit:$("unit").value,max_devices:$("dev").value,count:$("cnt").value},$("made"))};
$("find").onclick=findCustomer;
$("go").onclick=function(){PW=$("pw").value;load()};
$("pws").onclick=function(){var p=$("pw"),s=p.type=="password";p.type=s?"text":"password";this.textContent=s?"Hide":"Show"};
try{if(localStorage.getItem("pwr")!==null)$("rem").checked=true}catch(e){}
$("pw").onkeydown=function(e){if(e.key=="Enter")$("go").onclick()};
try{var th=localStorage.getItem("theme");if(th)document.documentElement.setAttribute("data-theme",th)}catch(e){}
hint();
if(PW)load();
setInterval(poll,8000);
setInterval(function(){if($("app").hidden||document.hidden)return;if(VIEW=="keys"&&document.activeElement.tagName!="SELECT")drawKeys();if(VIEW=="dash")drawDash();drawDrawerLive()},10000);
setInterval(function(){if(!$("app").hidden&&!document.hidden&&(VIEW=="keys"||VIEW=="dash"||VIEW=="devices"))load()},60000);
</script></body></html>`;
