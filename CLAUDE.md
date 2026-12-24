# Mailserver MCP

An MCP gateway in Go. It lets the users of any IMAP and SMTP server connect AI agents to their own mailbox. Public, open-source repository.

## Tech Stack

Go 1.27, official MCP Go SDK, go-imap v2, go-smtp, SQLite (`modernc.org/sqlite`, no CGO), go-webauthn, `html/template` pages without a build step, a SnappyMail plugin in PHP, GoReleaser.

## Build & Test

```bash
go build -o bin/ ./cmd/mailserver-mcp      # build
go test ./...                              # unit tests, no external services
golangci-lint run                          # lint
test/integration/run.sh dovecot            # needs Docker; also: stalwart
```

Releases: push a tag `v*`. See `docs/operations/RELEASING.md`.

## Knowledge Base

Navigate `docs/` for detailed context before executing tasks.

| Category | Path | Covers |
|----------|------|--------|
| Architecture | `docs/architecture/` | Packages, path of a tool call, rules that tests enforce, all database tables, migrations |
| Accounts | `docs/accounts/` | Sign-in and its limits, password encryption, OAuth endpoints, token lifetimes, what ends access |
| Agents | `docs/agents/` | The 11 MCP tools, inputs, limits, error codes, sending modes, policies, approval, drafts |
| Mail Servers | `docs/mail-servers/` | Servers from the config file and the dashboard, fingerprints, provider presets, detection through DNS |
| Web Pages | `docs/web-pages/` | User portal, admin dashboard, routes and roles, passkey confirmation, demo |
| Operations | `docs/operations/` | Settings, commands, backup, logs, webmail plugin, checks and releases, troubleshooting |

### Retrieval Protocol

1. Read this file to identify which categories are relevant to the task
2. Read `INDEX.md` of each relevant category
3. Read the specific documents identified by the INDEX
4. Execute the task
5. Update docs if anything changed (new tool, setting, table, route, provider, etc.)

The format is described in `docs/KNOWLEDGE-BASE-SPEC.md`.

## Project Notes

- [Architectural decisions](docs/project_notes/decisions.md): key design choices and rationale
- [Bugs and lessons](docs/project_notes/bugs.md): fixed problems worth remembering

## Critical Gotchas

- **Public repository**: no real server addresses, customer names, mailboxes or credentials, not even in tests or commit messages. Use `example.com`
- **Mail servers**: get them only from `internal/servers`, and take the server from `mail.Account`, never look it up again. The password belongs to that server
- **Dashboard**: must never import `internal/mail`, not even indirectly. Pass functions in from `internal/app`
- **`fresh()`** writes all form fields into the page. Never use it for a form with a password
- **Secrets**: never log or store passwords, tokens, subjects or message text
- **Sending rules**: each needs a test proving that it blocks
- **New tool**: needs an entry in `ToolScopes`. **New dashboard route**: needs an entry in `TestRolesOnEveryRoute`
- **Migrations**: add a new file, never change a released one
- **Tests with dashboard servers** trust the test certificate through `testmail.TrustAsSystem` in `TestMain`
