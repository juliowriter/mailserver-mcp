# Contributing

Issues and pull requests are welcome. For anything larger than a fix, open an issue first.

```bash
go test ./...                     # unit tests, no external services
golangci-lint run
test/integration/run.sh dovecot   # needs Docker; also: stalwart
```

## Rules the tests enforce

- MCP tools never import the IMAP or SMTP packages. Every call goes through `internal/policy`.
- The admin dashboard never imports the mail layer.
- Passwords, tokens, subjects and bodies are never logged.

Every sending rule needs a test proving that it blocks. Contributions are accepted under Apache-2.0.
