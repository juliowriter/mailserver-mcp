# Architecture

One Go binary with no runtime dependencies. HTTP mode serves a whole mail server; stdio mode serves one person. Both share the same tools, policy and mail code.

```
AI agent ──HTTPS + token──▶ MCP tools ─────┐
Mailbox user ──HTTPS──▶ OAuth and portal ──┼─▶ policy + activity ─▶ mail layer ─▶ IMAP / SMTP
Mail admin ──HTTPS + passkey──▶ dashboard ─┘          │
                                                   SQLite
```

## Packages

| Package | Responsibility |
| --- | --- |
| `internal/config` | Load and validate the TOML file |
| `internal/servers` | The mail servers from the config file and the dashboard; the only place mail code gets them from |
| `internal/providers` | Settings of known providers, and detection through DNS |
| `internal/mcpserver` | Tool definitions, input and output types |
| `internal/rules` | Sending modes, scopes and limits, and how levels combine; no access to mail |
| `internal/policy` | Applies the rules; the only path from a tool to mail |
| `internal/approval` | Sends waiting for a person |
| `internal/mail` | `Mailbox` and `Sender` interfaces, message IDs |
| `internal/mail/imap`, `smtp`, `mime` | Protocol and message handling |
| `internal/oauth` | Authorization server and consent page |
| `internal/signin` | Password checks and limits on guessing |
| `internal/app` | Puts the HTTP service together |
| `internal/portal`, `internal/admin` | Web pages for users and admins |
| `internal/vault` | Key wrapping and password encryption |
| `internal/store`, `internal/audit` | SQLite storage and activity records |

## Tools

| Tool | Scope |
| --- | --- |
| `list_folders`, `search_messages`, `get_message`, `get_thread`, `get_attachment` | `mail.read` |
| `create_draft`, `update_draft` | `mail.draft` |
| `set_flags`, `move_messages`, `trash_messages` | `mail.organize` |
| `send_message` | `mail.send` |

Message IDs are opaque. Each holds a folder, UIDVALIDITY and UID, and is signed for one mailbox, so an ID from another user's mailbox is rejected.

## Password storage

1. Each grant gets a random 256-bit key that encrypts the mailbox password with AES-256-GCM.
2. That key is stored only in wrapped form. The wrapping key comes from HKDF over the client's token and the server key.
3. The database keeps token hashes, never tokens. Without a token presented by a client, nothing can be decrypted.
4. Refreshing a token wraps the key for the new tokens and drops the old copies. The replaced refresh token keeps its copy for 30 seconds, so a network retry succeeds.

A password also belongs to one mail server. The encryption covers a fingerprint of the hosts, ports and TLS modes the user signed in with, so the password can't be decrypted for any other. When a server changes, the gateway ends every grant and portal session that no longer matches, before anything is sent to the new address.

No background job needs a password. A mailbox is opened only while a client or a signed-in user is present.

## Drafts

IMAP can't edit a message in place. Updating a draft saves the new version and moves the old one to Trash. A draft an agent creates carries a signed header, which is how the gateway knows the agent may update it. The header is removed before sending.

## Sending

`send_message` runs these checks in order: the policy allows sending, the user granted `mail.send`, the number of recipients, the recipient domains, the idempotency key, and the hourly limit. The key and the limit are checked in one database transaction, so simultaneous calls can't pass both.

In approval mode the message becomes a draft in the user's own mailbox. The database keeps its location and a hash, never its text. The approval page shows the draft as it is now and sends back the hash of what it showed. Approving checks every rule again, reads the draft again, and fails if the hash differs. What goes out is byte for byte what was shown, apart from the date and headers that must not leave.

A send is never repeated automatically. If the connection drops at the moment of delivery, the result is `send_uncertain` and the same key can't send again.

## OAuth

One flow: authorization code with PKCE S256, for public clients. Clients identify themselves with a metadata document at an HTTPS address. The gateway fetches it with limits on size and time, and checks the address it connects to, so a name can't point it at an internal host. Tokens are random strings, bound to this gateway's `/mcp` address. Access tokens last an hour. Refresh tokens change on every use and end after 30 idle days.
