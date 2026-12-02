CREATE TABLE IF NOT EXISTS licenses (license_key TEXT PRIMARY KEY, note TEXT NOT NULL DEFAULT '', days INTEGER NOT NULL DEFAULT 30, max_devices INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL, activated_at INTEGER, expires_at INTEGER, revoked INTEGER NOT NULL DEFAULT 0, duration_min INTEGER);
CREATE TABLE IF NOT EXISTS devices (license_key TEXT NOT NULL, device TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, PRIMARY KEY (license_key, device));
CREATE TABLE IF NOT EXISTS recovery (code TEXT PRIMARY KEY, license_key TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER, used_device TEXT);
CREATE TABLE IF NOT EXISTS requests (code TEXT PRIMARY KEY, license_key TEXT NOT NULL, device TEXT NOT NULL, created_at INTEGER NOT NULL);

CREATE TABLE IF NOT EXISTS tickets (id TEXT PRIMARY KEY, license_key TEXT NOT NULL DEFAULT '', device TEXT NOT NULL, category TEXT NOT NULL, message TEXT NOT NULL DEFAULT '', contact TEXT NOT NULL DEFAULT '', info TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'open', reply TEXT NOT NULL DEFAULT '', replied_at INTEGER);

CREATE TABLE IF NOT EXISTS device_events (id INTEGER PRIMARY KEY AUTOINCREMENT, license_key TEXT NOT NULL, device TEXT NOT NULL, device_name TEXT NOT NULL DEFAULT 'Android device', outcome TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_device_events_created ON device_events(created_at DESC);
