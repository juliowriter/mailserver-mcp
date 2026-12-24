CREATE TABLE mail_servers (
  id            TEXT PRIMARY KEY,
  settings      TEXT NOT NULL,              -- JSON
  enabled       INTEGER NOT NULL DEFAULT 0,
  tested_at     INTEGER NOT NULL DEFAULT 0,
  test_ok       INTEGER NOT NULL DEFAULT 0, -- for the current hosts, ports and TLS
  created_at    INTEGER NOT NULL,
  updated_at    INTEGER NOT NULL
);

CREATE TABLE mail_server_domains (
  domain        TEXT PRIMARY KEY,           -- lowercase, punycode
  server_id     TEXT NOT NULL REFERENCES mail_servers (id) ON DELETE CASCADE
);

-- Which mail server a stored password belongs to. Rows from before this
-- column can't be tied to a server, so their owners sign in again.
ALTER TABLE grants ADD COLUMN server TEXT NOT NULL DEFAULT '';
ALTER TABLE portal_sessions ADD COLUMN server TEXT NOT NULL DEFAULT '';
