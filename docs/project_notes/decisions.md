# Architectural Decisions

Log of key design decisions and their rationale. Add new entries at the top.

---

## 2026-12 — Agents Read the HTML Version

Messages often have an HTML and a plain version, and a sender can put different texts into them. People see the HTML one, so agents get it too. Otherwise a sender could give an agent instructions that the person never sees. The price: text from HTML is sometimes laid out less neatly than the plain version.

## 2026-12 — A Retired Token Ends Access

After a retry, two pairs of tokens exist. Deleting the first pair would be simpler, but if a thief made the retry, the real app would lose its access and the thief would keep it. So the pair that isn't used is retired instead, and its use ends the grant.

## 2026-12 — Known Networks Have Their Own Limit

Shared sign-in limits protect the gateway from being blocked by the mail server, but let strangers lock people out. A network is remembered only together with one mailbox: otherwise anyone with a valid mailbox could skip the limit while guessing others. `/token` has no limit, because tokens can't be guessed and users of one AI provider share its addresses.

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
