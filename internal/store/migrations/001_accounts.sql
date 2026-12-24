CREATE TABLE clients (
  id            TEXT PRIMARY KEY,
  name          TEXT NOT NULL,
  kind          TEXT NOT NULL,              -- metadata | registered
  redirect_uris TEXT NOT NULL,              -- JSON array
  created_at    INTEGER NOT NULL,
  fetched_at    INTEGER NOT NULL,
  used_at       INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE grants (
  id            TEXT PRIMARY KEY,
  mailbox       TEXT NOT NULL,
  client_id     TEXT NOT NULL,
  client_name   TEXT NOT NULL,
  scopes        TEXT NOT NULL,
  secret        BLOB,                       -- encrypted password; NULL once revoked
  created_at    INTEGER NOT NULL,
  used_at       INTEGER NOT NULL,
  revoked_at    INTEGER,
  revoked_why   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX grants_mailbox ON grants (mailbox);
CREATE INDEX grants_client ON grants (client_id);

CREATE TABLE codes (
  hash          BLOB PRIMARY KEY,
  grant_id      TEXT NOT NULL REFERENCES grants (id) ON DELETE CASCADE,
  redirect_uri  TEXT NOT NULL,
  challenge     TEXT NOT NULL,
  wrapped       BLOB,
  expires_at    INTEGER NOT NULL,
  used_at       INTEGER
);

CREATE TABLE tokens (
  hash          BLOB PRIMARY KEY,
  grant_id      TEXT NOT NULL REFERENCES grants (id) ON DELETE CASCADE,
  kind          TEXT NOT NULL,              -- access | refresh
  wrapped       BLOB,
  expires_at    INTEGER NOT NULL,
  replaced_at   INTEGER                     -- refresh tokens only
);
CREATE INDEX tokens_grant ON tokens (grant_id);
