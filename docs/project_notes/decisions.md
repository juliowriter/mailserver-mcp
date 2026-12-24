# Architectural Decisions

Log of key design decisions and their rationale. Add new entries at the top.

---

## 2026-12 — Passwords Belong to One Mail Server

Once admins could change mail servers in the dashboard, a changed host could have collected stored passwords. The server's fingerprint is therefore part of the encryption, not only a comparison that some code path might forget. The price: everyone connects their agents again when a host changes.

## 2026-12 — Presets Only Fill In a Form

A preset is copied into the server's own settings and not looked up later, so an update of the presets can't silently send passwords to another host. Only values from a provider's own documentation are accepted.

## 2026-12 — Sending Is Off by Default

Anyone can email a user, and so anyone can put instructions in front of that user's agent. Drafts only is the default, `mail.send` is never ticked in advance, and approval shows the message that goes out.

## 2026-12 — No Tool Deletes Mail Permanently

Removing means moving to Trash, where the user can get a message back.

## 2026-12 — No Password Without a Client

The key for a stored password is locked with the client's token, so a stolen database and server key don't reveal it. The price: no background job can read mail, for example to announce new messages.

## 2026-12 — The Dashboard Can't Reach Mail

Admins see who did what, never what a message says. A test on the imports enforces it, so a later change can't add a path by accident.

## 2026-12 — SQLite and One Instance

One file, no database server, and simple backups. The price: no cluster mode.
