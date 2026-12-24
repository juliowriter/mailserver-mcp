CREATE TABLE settings (
  key           TEXT PRIMARY KEY,
  value         TEXT NOT NULL
);

CREATE TABLE policies (
  level         TEXT PRIMARY KEY,           -- '' for global, a domain or a mailbox
  settings      TEXT NOT NULL,              -- JSON
  updated_at    INTEGER NOT NULL
);

CREATE TABLE blocked_mailboxes (
  mailbox       TEXT PRIMARY KEY,
  blocked_at    INTEGER NOT NULL
);

-- '' | allowed | blocked | waiting
ALTER TABLE clients ADD COLUMN status TEXT NOT NULL DEFAULT '';

CREATE TABLE sends (
  id            TEXT PRIMARY KEY,
  grant_id      TEXT NOT NULL,
  mailbox       TEXT NOT NULL,
  client_name   TEXT NOT NULL,
  idem_key      TEXT,                       -- cleared after 24 hours
  fingerprint   TEXT NOT NULL,
  state         TEXT NOT NULL,
  folder        TEXT NOT NULL DEFAULT '',
  uidvalidity   INTEGER NOT NULL DEFAULT 0,
  uid           INTEGER NOT NULL DEFAULT 0,
  message_id    TEXT NOT NULL DEFAULT '',
  draft_hash    TEXT NOT NULL DEFAULT '',   -- of the draft, never its text
  created_at    INTEGER NOT NULL,
  expires_at    INTEGER NOT NULL DEFAULT 0,
  counted_at    INTEGER,                    -- when it counted against the limit
  ended_at      INTEGER
);
CREATE UNIQUE INDEX sends_key ON sends (grant_id, idem_key) WHERE idem_key IS NOT NULL;
CREATE INDEX sends_mailbox ON sends (mailbox, state);

CREATE TABLE activity (
  id            INTEGER PRIMARY KEY,
  at            INTEGER NOT NULL,           -- milliseconds
  mailbox       TEXT NOT NULL,
  domain        TEXT NOT NULL,
  client_id     TEXT NOT NULL,
  client_name   TEXT NOT NULL,
  grant_id      TEXT NOT NULL,
  tool          TEXT NOT NULL,
  folder        TEXT NOT NULL,
  count         INTEGER NOT NULL,
  recipients    TEXT NOT NULL,              -- space separated, sends only
  result        TEXT NOT NULL,
  took_ms       INTEGER NOT NULL
);
CREATE INDEX activity_at ON activity (at);
CREATE INDEX activity_mailbox ON activity (mailbox, at);
CREATE INDEX activity_domain ON activity (domain, at);
