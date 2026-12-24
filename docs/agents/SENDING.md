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

`send_message` runs these checks in order: the policy allows sending, the user granted `mail.send`, the number of recipients, the recipient domains, the idempotency key, and the hourly limit. The key and the limit are checked in one database transaction, so simultaneous calls can't pass both.

In approval mode the message becomes a draft in the user's own mailbox. The database keeps its location and a hash, never its text. The approval page shows the draft as it is now and sends back the hash of what it showed. Approving checks every rule again, reads the draft again, and fails if the hash differs. What goes out is byte for byte what was shown, apart from the date and headers that must not leave.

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

IMAP can't edit a message in place. Updating a draft saves the new version and moves the old one to Trash. A draft an agent creates carries a signed header, which is how the gateway knows the agent may update it. The header is removed before sending.
