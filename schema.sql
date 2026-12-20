CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  username TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sites (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  url TEXT NOT NULL UNIQUE,
  hostname TEXT NOT NULL,
  category TEXT NOT NULL DEFAULT 'Suspected Ponzi',
  notes TEXT NOT NULL DEFAULT '',
  paused INTEGER NOT NULL DEFAULT 0,
  scammed INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'pending',
  is_active INTEGER,
  http_status INTEGER,
  response_time_ms INTEGER,
  resolved_ip TEXT,
  final_url TEXT,
  page_title TEXT,
  server_header TEXT,
  ssl_valid INTEGER,
  ssl_issuer TEXT,
  ssl_expires_at TEXT,
  ssl_days_remaining INTEGER,
  domain_registered_at TEXT,
  issues_json TEXT NOT NULL DEFAULT '[]',
  last_error TEXT,
  last_checked_at TEXT,
  last_status_change_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS checks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  site_id INTEGER NOT NULL,
  status TEXT NOT NULL,
  is_active INTEGER NOT NULL,
  http_status INTEGER,
  response_time_ms INTEGER,
  resolved_ip TEXT,
  final_url TEXT,
  page_title TEXT,
  ssl_valid INTEGER,
  issues_json TEXT NOT NULL DEFAULT '[]',
  error_summary TEXT,
  checked_at TEXT NOT NULL,
  FOREIGN KEY (site_id) REFERENCES sites(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_checks_site_time ON checks(site_id, id DESC);

CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  site_id INTEGER NOT NULL,
  site_name TEXT NOT NULL,
  site_url TEXT NOT NULL,
  event_type TEXT NOT NULL,
  severity TEXT NOT NULL,
  summary TEXT NOT NULL,
  details TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  FOREIGN KEY (site_id) REFERENCES sites(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_incidents_time ON incidents(id DESC);
