# Architecture

How the code is organized, and what the database holds.

## Documents

| Document | Description |
|----------|-------------|
| [ABOUT.md](ABOUT.md) | Diagram, every package and its job, the path of a tool call, rules that tests enforce, background work |
| [SCHEMA.md](SCHEMA.md) | All SQLite tables with their columns, settings stored as JSON, and how migrations work |

## Quick Reference

- **Entry point**: `cmd/mailserver-mcp/main.go`; the HTTP service is put together in `internal/app/app.go`
- **Database**: SQLite in `data_dir/mailserver-mcp.db`; server key in `data_dir/server.key`
- **Migrations**: `internal/store/migrations/NNN_name.sql`, applied at start
