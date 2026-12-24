# Mail Servers

How the gateway knows which server a mailbox is on. Read this before changing `internal/servers` or adding a server setting.

---

## Two sources

A mail server is either a `[[server]]` block in the [config file](../operations/SETUP.md#settings) or added in the dashboard. Mail code gets both from the registry in `internal/servers`, never from the config or the database directly. A server the registry returned never changes: an edit puts a new one in its place.

## In the dashboard

Owners add them under **Mail servers**. Enter a domain, and the settings are looked up in DNS; for a known provider everything is filled in. A new server starts switched off and can be switched on after a test passes. A login in the test also shows whether moving messages and special folders work. Its password is used once and not stored.

| Change | Effect |
| --- | --- |
| Name, folders, more domains | None for connected agents |
| Host, port or TLS mode | All access ends, because saved passwords belong to the old address. The server stays off until a new test passes |
| Removed domain or address | Access ends for those mailboxes |
| Switch off | Agents stay connected and get `mail_server_disabled` until you switch it on |
| Remove | All access ends |

The same rules apply to `[[server]]` blocks when the service restarts.

Domains where anyone can open a mailbox, such as `yahoo.com`, need a list of addresses. An exact domain wins over `["*"]` in the config file.

If sent messages show up twice, the provider saves its own copy: switch off "Save a copy in Sent".

## Fingerprints

A fingerprint is a hash of a server's hosts, ports and TLS modes. Each stored password is encrypted for one fingerprint, so it can't be decrypted for another server, even by someone who can write to the database.

`reconcile` in `internal/app` runs at start and after every change. It ends each grant and portal session whose mailbox may no longer sign in or whose fingerprint differs. The same comparison runs each time a password is used.

## Login names

With `username_format = "local_part"`, a server may hold only one domain. With two, `ana@a.example` and `ana@b.example` would be the same login, and one person could act as the other.
