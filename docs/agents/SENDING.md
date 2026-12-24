# Sending and Drafts

The rules between an agent and an outgoing message. Read this before changing `internal/rules`, `internal/policy/send.go` or `internal/approval`.

---

## Modes

| Mode | Value | What happens |
| --- | --- | --- |
| Drafts only (default) | `drafts` | `send_message` isn't offered; people send drafts themselves |
| Approval | `approval` | The message waits up to 7 days until the user approves it in the portal |
| Direct | `direct` | The message goes out at once |

## Policy levels

A mailbox policy wins over its domain's, which wins over the one for everyone. Each can set the mode, the scopes, recipients for each message (at most 100), messages an hour (at most 1,000) and the recipient domains. An owner can lock a setting: lower levels can then only be stricter. Making a policy looser needs the passkey.

## Checks before a send

`send_message` runs these checks in order: the policy allows sending, the user granted `mail.send`, the number of recipients, the recipient domains, the idempotency key, and the hourly limit. The key and the limit are checked in one database transaction, so simultaneous calls can't pass both. In direct mode the recipients are checked once more, as read from the finished message.

An idempotency key is kept as long as the record of its send, which is 30 days after the send ended. Repeating a call within that time returns its state and never sends again.

Addresses must be plain. Quoted names and the characters `%`, `!` and `|` before the `@` are refused, because some mail servers read them as an address on another server.

Invisible characters are removed from the subject, text and names an agent writes. Otherwise a tricked agent could carry data out in a message that looks harmless.

In approval mode the message becomes a draft in the user's own mailbox. The database keeps its location and a hash, never its text. The approval page shows the draft as it is now and sends back the hash of what it showed. Approving checks every rule again, reads the draft again, and fails if the hash differs. The page also shows a formatted version with a different text, a separate address for replies, and a warning if someone put invisible characters into the draft. What goes out is byte for byte what was shown, apart from the date and headers that must not leave.

A send is never repeated automatically. If the connection drops at the moment of delivery, the result is `send_uncertain` and the same key can't send again.

## States

| State | Meaning |
| --- | --- |
| `started` | Accepted, not finished |
| `waiting` | Waits for approval |
| `sent` | The mail server took it |
| `failed` | Certainly not sent |
| `uncertain` | May have been sent; never repeated |
| `rejected` | The user said no |
| `expired` | Nobody approved it in 7 days |
| `cancelled` | The agent's access ended first |

## Drafts

IMAP can't edit a message in place. Updating a draft saves the new version and moves the old one to Trash. A draft an agent creates carries a header signed over its recipients, subject, text and files. An agent can update only a draft with a valid header, so not one the user edited since. The header is removed before sending.
