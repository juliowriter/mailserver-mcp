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
| `internal/mcpserver` | Tool definitions, input and output types |
| `internal/policy` | Scopes, sending rules, limits; the only path from a tool to mail |
| `internal/approval` | Sends waiting for a person |
| `internal/mail` | `Mailbox` and `Sender` interfaces, message IDs |
| `internal/mail/imap`, `smtp`, `mime` | Protocol and message handling |
| `internal/oauth` | Authorization server and consent page |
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

No background job needs a password. A mailbox is opened only while a client or a signed-in user is present.

## Drafts

IMAP can't edit a message in place. Updating a draft saves the new version and moves the old one to Trash. A draft an agent creates carries a signed header, which is how the gateway knows the agent may update it. The header is removed before sending.
