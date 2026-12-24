# Agents

What a connected agent can do with a mailbox, and the rules for sending.

## Documents

| Document | Description |
|----------|-------------|
| [API.md](API.md) | The 11 MCP tools with scopes, inputs and size limits; every error code |
| [SENDING.md](SENDING.md) | Sending modes, policy levels and locks, checks before a send, approval, states of a send, drafts |

## Quick Reference

- **Packages**: `internal/mcpserver` (tools), `internal/rules` and `internal/policy` (rules), `internal/approval` (waiting messages)
- **Defaults**: drafts only, 10 recipients for each message, 20 messages an hour
- **Never possible**: deleting mail permanently, or using a message ID from another mailbox
- **New tool**: add it to `ToolScopes` in `internal/rules/rules.go`, or it can't run
