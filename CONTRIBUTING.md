# Contributing

Issues and pull requests are welcome. For anything larger than a fix, open an issue first.

```bash
go test ./...                     # unit tests, no external services
golangci-lint run
test/integration/run.sh dovecot   # needs Docker; also: stalwart
```

The documentation starts at [CLAUDE.md](CLAUDE.md), which lists every topic under `docs/`. Update the page a change affects in the same pull request.

## Rules the tests enforce

- MCP tools never import the IMAP or SMTP packages. Every call goes through `internal/policy`.
- The admin dashboard never imports the mail layer.
- Passwords, tokens, subjects and bodies are never logged.

Every sending rule needs a test proving that it blocks. Contributions are accepted under Apache-2.0.

## Trying the web pages

`MSM_DEMO=/tmp/demo.txt go test -run TestDemo -timeout 0 ./internal/app` starts everything with sample mail and data. The file receives, line by line: the address, a setup link for an owner, a mailbox address, its password, and a link to the consent page. Delete the file to stop.
