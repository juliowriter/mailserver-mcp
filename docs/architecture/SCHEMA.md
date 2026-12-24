# Database Schema

Every table in the SQLite database. Reference this when changing storage or reading a backup.

---

## Conventions

- Times are Unix seconds, except `activity.at`, which is in milliseconds.
- Secrets are stored only as hashes or encrypted. See [Password storage](../accounts/ABOUT.md#password-storage).
- A migration is a new numbered file in `internal/store/migrations/`. Never change a released one. The database's `user_version` is the number of applied files, and an older binary refuses a newer database.

## Tables

| Table | Holds | Notes |
| --- | --- | --- |
| `clients` | Apps that connected | `kind` is `metadata` (identified by an HTTPS address) or `registered`; `status` is empty, `allowed`, `blocked` or `waiting` |
| `grants` | One agent's access to one mailbox | `secret` is the encrypted password, `NULL` once ended; `server` is the fingerprint of the mail server it is for |
| `codes` | One-time authorization codes | Stored as hashes; `wrapped` is the password key, locked with the code |
| `tokens` | Access and refresh tokens | Stored as hashes; `wrapped` is the password key, locked with the token; `replaced_at` detects reuse |
| `settings` | Single values: global policy, pause, new apps, activity retention | JSON or plain text by key |
| `policies` | Policies of domains and mailboxes | `level` is a domain or an address; `settings` is JSON |
| `blocked_mailboxes` | Mailboxes where agents are switched off |  |
| `sends` | Every `send_message` | Location and hash of the draft, never its text; states in [SENDING.md](../agents/SENDING.md) |
| `activity` | One row for each tool call | Never subjects or text; `at` is in milliseconds |
| `portal_sessions` | Signed-in mailbox users | The password is encrypted with a key that needs the cookie; `server` as in `grants` |
| `admins` | Dashboard accounts | `role` is `owner`, `domain` or `viewer` |
| `admin_passkeys` | Public keys of passkeys |  |
| `admin_invites` | Setup links, as hashes | Valid for 15 minutes |
| `admin_sessions` | Signed-in admins | `confirmed_at` is the last use of the passkey for a sensitive change |
| `admin_log` | What admins changed |  |
| `mail_servers` | Mail servers added in the dashboard | `settings` is the JSON form of `config.Server`; `test_ok` counts for the current hosts only |
| `mail_server_domains` | Which server holds a domain | The primary key stops two servers from sharing one |

## Columns

| Table | Columns |
| --- | --- |
| `clients` | `id`, `name`, `kind`, `redirect_uris`, `created_at`, `fetched_at`, `used_at`, `status` |
| `grants` | `id`, `mailbox`, `client_id`, `client_name`, `scopes`, `secret`, `created_at`, `used_at`, `revoked_at`, `revoked_why`, `server` |
| `codes` | `hash`, `grant_id`, `redirect_uri`, `challenge`, `wrapped`, `expires_at`, `used_at` |
| `tokens` | `hash`, `grant_id`, `kind`, `wrapped`, `expires_at`, `replaced_at` |
| `settings` | `key`, `value` |
| `policies` | `level`, `settings`, `updated_at` |
| `blocked_mailboxes` | `mailbox`, `blocked_at` |
| `sends` | `id`, `grant_id`, `mailbox`, `client_name`, `idem_key`, `fingerprint`, `state`, `folder`, `uidvalidity`, `uid`, `message_id`, `draft_hash`, `created_at`, `expires_at`, `counted_at`, `ended_at` |
| `activity` | `id`, `at`, `mailbox`, `domain`, `client_id`, `client_name`, `grant_id`, `tool`, `folder`, `count`, `recipients`, `result`, `took_ms` |
| `portal_sessions` | `hash`, `mailbox`, `secret`, `wrapped`, `expires_at`, `server` |
| `admins` | `id`, `name`, `role`, `domains`, `created_at`, `used_at` |
| `admin_passkeys` | `id`, `admin_id`, `data`, `created_at` |
| `admin_invites` | `hash`, `admin_id`, `expires_at` |
| `admin_sessions` | `hash`, `admin_id`, `expires_at`, `confirmed_at` |
| `admin_log` | `id`, `at`, `admin`, `action`, `target`, `detail` |
| `mail_servers` | `id`, `settings`, `enabled`, `tested_at`, `test_ok`, `created_at`, `updated_at` |
| `mail_server_domains` | `domain`, `server_id` |
