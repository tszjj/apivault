-- 0001_init: 初始表结构（对应技术需求 §4.2 DDL）

CREATE TABLE schema_migrations (
  version    INTEGER PRIMARY KEY,
  applied_at TEXT NOT NULL
);

CREATE TABLE services (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  name         TEXT NOT NULL,
  name_key     TEXT NOT NULL UNIQUE,
  website      TEXT NOT NULL DEFAULT '',
  console_url  TEXT NOT NULL DEFAULT '',
  docs_url     TEXT NOT NULL DEFAULT '',
  notes        TEXT NOT NULL DEFAULT '',
  created_at   TEXT NOT NULL,
  updated_at   TEXT NOT NULL
);

CREATE TABLE service_tags (
  service_id INTEGER NOT NULL REFERENCES services(id) ON DELETE CASCADE,
  tag        TEXT NOT NULL,
  PRIMARY KEY (service_id, tag)
);
CREATE INDEX idx_service_tags_tag ON service_tags(tag);

CREATE TABLE endpoints (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  service_id  INTEGER NOT NULL REFERENCES services(id) ON DELETE CASCADE,
  name        TEXT NOT NULL,
  method      TEXT NOT NULL CHECK (method IN ('GET','POST','PUT','PATCH','DELETE','HEAD','OPTIONS')),
  url         TEXT NOT NULL,
  params_desc TEXT NOT NULL DEFAULT '',
  notes       TEXT NOT NULL DEFAULT '',
  created_at  TEXT NOT NULL,
  updated_at  TEXT NOT NULL,
  UNIQUE (service_id, method, url)
);
CREATE INDEX idx_endpoints_service ON endpoints(service_id);

CREATE TABLE credentials (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  service_id  INTEGER NOT NULL REFERENCES services(id) ON DELETE CASCADE,
  type        TEXT NOT NULL CHECK (type IN ('key','bearer','basic')),
  name        TEXT NOT NULL,
  ciphertext  BLOB NOT NULL,
  nonce       BLOB NOT NULL,
  key_version INTEGER NOT NULL DEFAULT 1,
  expires_at  TEXT,
  notes       TEXT NOT NULL DEFAULT '',
  created_at  TEXT NOT NULL,
  updated_at  TEXT NOT NULL
);
CREATE INDEX idx_credentials_service ON credentials(service_id);
CREATE INDEX idx_credentials_expires ON credentials(expires_at);

CREATE TABLE mcp_tokens (
  id               INTEGER PRIMARY KEY AUTOINCREMENT,
  name             TEXT NOT NULL,
  token_prefix     TEXT NOT NULL UNIQUE,
  token_hash       BLOB NOT NULL,
  allow_cred_read  INTEGER NOT NULL DEFAULT 0,
  allow_cred_write INTEGER NOT NULL DEFAULT 0,
  created_at       TEXT NOT NULL,
  last_used_at     TEXT,
  revoked_at       TEXT
);

CREATE TABLE audit_logs (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  ts          TEXT NOT NULL,
  source_type TEXT NOT NULL CHECK (source_type IN ('admin','mcp','system')),
  source_name TEXT NOT NULL DEFAULT '',
  action      TEXT NOT NULL,
  object_type TEXT NOT NULL DEFAULT '',
  object_id   TEXT NOT NULL DEFAULT '',
  summary     TEXT NOT NULL DEFAULT '',
  status      TEXT NOT NULL DEFAULT 'ok',
  duration_ms INTEGER NOT NULL DEFAULT 0,
  request_id  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_audit_ts ON audit_logs(ts);
CREATE INDEX idx_audit_source ON audit_logs(source_type, source_name);

CREATE TABLE sessions (
  id_hash      TEXT PRIMARY KEY,
  created_at   TEXT NOT NULL,
  expires_at   TEXT NOT NULL,
  last_seen_at TEXT NOT NULL
);

CREATE TABLE settings (
  key        TEXT PRIMARY KEY,
  value      TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
