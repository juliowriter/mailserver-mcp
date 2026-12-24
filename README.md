# Mailserver MCP

**Let every user on your mail server connect an AI agent to their own mailbox, without giving that agent the power to send or destroy mail.**

> **Pre-release.** This project is being built in the open. The login and encryption code has not had an outside review yet. Don't put it in front of real mailboxes until 1.0.

Mailserver MCP is a single Go binary that a mail admin installs next to any standard IMAP and SMTP server. Users sign in with the mailbox password they already have. Agents such as Claude and ChatGPT connect over the [Model Context Protocol](https://modelcontextprotocol.io) and only ever receive a token.

- **An agent can't send mail unless the admin and the user both allow it.** Drafts only is the default.
- **An agent can never permanently delete mail.** There is no tool for it.
- **Admins see activity, never subjects, bodies or attachments.**

## Status

| Step | Contents | State |
| --- | --- | --- |
| 1. Mail core | IMAP, SMTP and MIME, read and draft tools, `stdio`, `check` | in progress |
| 2. Accounts | HTTP mode, OAuth, encrypted storage, several servers | planned |
| 3. Policy | Organize and send tools, sending modes, limits, activity records | planned |
| 4. Web | User portal, approvals, admin dashboard, roles | planned |
| 5. Release | Packages, SnappyMail plugin, documentation | planned |

## Documentation

- [Architecture](docs/architecture.md)
- [Security policy and threat model](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## Author

Built by [Julio Rocha](https://github.com/juliowriter). Licensed under [Apache-2.0](LICENSE).
