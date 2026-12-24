CREATE TABLE portal_sessions (
  hash          BLOB PRIMARY KEY,
  mailbox       TEXT NOT NULL,
  secret        BLOB NOT NULL,              -- encrypted password
  wrapped       BLOB NOT NULL,              -- its key, locked with the cookie
  expires_at    INTEGER NOT NULL
);

CREATE TABLE admins (
  id            TEXT PRIMARY KEY,
  name          TEXT NOT NULL UNIQUE COLLATE NOCASE,
  role          TEXT NOT NULL,              -- owner | domain | viewer
  domains       TEXT NOT NULL DEFAULT '',   -- space separated, domain admins only
  created_at    INTEGER NOT NULL,
  used_at       INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE admin_passkeys (
  id            BLOB PRIMARY KEY,
  admin_id      TEXT NOT NULL REFERENCES admins (id) ON DELETE CASCADE,
  data          TEXT NOT NULL,              -- JSON, public key only
  created_at    INTEGER NOT NULL
);

CREATE TABLE admin_invites (
  hash          BLOB PRIMARY KEY,
  admin_id      TEXT NOT NULL REFERENCES admins (id) ON DELETE CASCADE,
  expires_at    INTEGER NOT NULL
);

CREATE TABLE admin_sessions (
  hash          BLOB PRIMARY KEY,
  admin_id      TEXT NOT NULL REFERENCES admins (id) ON DELETE CASCADE,
  expires_at    INTEGER NOT NULL,
  confirmed_at  INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE admin_log (
  id            INTEGER PRIMARY KEY,
  at            INTEGER NOT NULL,
  admin         TEXT NOT NULL,
  action        TEXT NOT NULL,
  target        TEXT NOT NULL,
  detail        TEXT NOT NULL
);
