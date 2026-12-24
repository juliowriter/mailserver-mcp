# Architecture

How the parts fit together. Read this first when a change touches more than one package.

---

## Overview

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
| `internal/web` | Templates, styles, security headers and limits shared by the web pages |
| `internal/plain` | Cleans untrusted text for display |
| `internal/check` | The connection test behind `check`, `servers test` and the dashboard |
| `internal/testmail` | In-memory IMAP and SMTP servers for tests |
| `cmd/mailserver-mcp` | Commands |
| `plugins/snappymail` | Webmail plugin (PHP) |

## What happens in a tool call

1. `internal/oauth` checks the token, finds the grant and decrypts the mailbox password with it.
2. `internal/policy` (`Gate`) looks up the policy, compares the tool's scope with the policy and the grant, and only then opens the mailbox.
3. The tool in `internal/mcpserver` works through `mail.Mailbox`. It never sees a password or a connection.
4. `internal/audit` records the call: who, which tool, folder, count and result.

## Rules a test enforces

| Rule | Test |
| --- | --- |
| Tools never import the IMAP or SMTP packages | `internal/mcpserver` |
| The dashboard never imports the mail layer, not even indirectly | `TestNoImportOfMail` in `internal/admin` |
| Every dashboard route is tried with every role | `TestRolesOnEveryRoute` in `internal/app` |
| Passwords, tokens, subjects and text are never stored or logged | `TestNothingSecretIsStored` in `internal/app` |
| A changed mail server receives no login | `TestMovedServerGetsNoPassword` in `internal/app` |

## Background work

Two timers in `internal/app` (`maintain`). Every 2 seconds, connections close for grants that the command line ended. Every 15 seconds, expired tokens, sessions, sends and old activity are removed. Nothing in the background can open a mailbox.
