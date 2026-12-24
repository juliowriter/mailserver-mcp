# Mailserver MCP

**Let every user on your mail server connect an AI agent to their own mailbox, without giving that agent the power to send or destroy mail.**

> **Pre-release.** Every planned feature is in, but the login and encryption code has not had an outside review yet. Try it with test mailboxes, and wait for 1.0 before opening it to real users.

Mailserver MCP is a single Go binary for any standard IMAP and SMTP server: your own, or one at a mail provider. Users sign in with the mailbox password they already have. Agents such as Claude and ChatGPT connect over the [Model Context Protocol](https://modelcontextprotocol.io) and only ever receive a token.

- **An agent can't send mail unless the admin and the user both allow it.** Drafts only is the default.
- **An agent can never permanently delete mail.** There is no tool for it.
- **Admins see activity, never subjects, bodies or attachments.**

| A person approves each message | An admin sees who did what |
| --- | --- |
| ![Approval page showing a message, its recipient and an attachment](docs/images/approval.png) | ![Dashboard with call counts and recent activity](docs/images/dashboard.png) |

## Install

You need a Linux server, a name such as `mcp.example.com` pointing to it, and a mail server that offers IMAP and SMTP over TLS.

1. Download the package for your system from [Releases](https://github.com/juliowriter/mailserver-mcp/releases) and install it:

   ```bash
   sudo apt install ./mailserver-mcp_*_linux_amd64.deb    # Debian, Ubuntu
   sudo dnf install ./mailserver-mcp_*_linux_amd64.rpm    # Fedora, RHEL, AlmaLinux
   ```

2. Set your address in `/etc/mailserver-mcp/config.toml`. If you run the mail server yourself, set it there too and test it. `check` says what is wrong and how to fix it:

   ```bash
   sudo -u mailserver-mcp mailserver-mcp check
   ```

   If your mail is at a provider, remove the `[[server]]` block. You add the provider in the dashboard after step 4.

3. Put HTTPS in front. With nginx, start from [this example](packaging/nginx/mailserver-mcp.conf). With Caddy, one line is enough: `caddy reverse-proxy --from mcp.example.com --to 127.0.0.1:8090`.

4. Start it and create your admin account. The command prints a link where you create a passkey:

   ```bash
   sudo systemctl enable --now mailserver-mcp
   sudo -u mailserver-mcp mailserver-mcp admin create "Your name"
   ```

Docker users can start from [this Compose file](packaging/docker/compose.yaml), which includes automatic HTTPS.

**If you run fail2ban on your own mail server, exempt the gateway's address in your IMAP and SMTP jails.** Every user's login reaches the mail server from that one address.

### Mail at a provider

In the dashboard, open **Mail servers**, add your domain and run the test. For these providers the settings are filled in for you: Fastmail, Hostinger, IONOS (US, UK, Germany), mailbox.org, Migadu, Namecheap Private Email, OVHcloud and Zoho Mail (US, paid). Any other provider with IMAP and SMTP over TLS works too; you enter the host names yourself.

Gmail and Outlook don't accept mail passwords from apps like this one. Use their own connectors in your AI app.

## Connect an agent

In Claude or ChatGPT, add a custom connector with the address `https://mcp.example.com/mcp`. A page opens where you sign in with your mail password and choose what the agent may do. You can end its access at any time at `https://mcp.example.com/portal`.

For a local agent and a single mailbox there is no need for a server. Run `mailserver-mcp stdio -h` for the settings. In this mode an agent can read, draft and organize, but not send.

## Who decides what an agent may send

| Mode | What happens |
| --- | --- |
| Drafts only (default) | The agent writes drafts; the person sends them from their usual mail app |
| Approval | The message waits until the person approves it in the portal |
| Direct | The message goes out at once, within the limits |

Admins set the mode for everyone, a domain or a mailbox. Sending also needs the user's own permission, which is never ticked in advance, and stays within limits: 10 recipients for each message and 20 messages an hour by default.

## Honest limits

- An attacker who controls the running process can capture passwords as they are used. The stored ones are safe even if the database and server key are stolen. [How that works](docs/accounts/ABOUT.md#password-storage).
- The gateway can't stop a model from believing instructions hidden in an email. It limits what the model can do next.
- What an agent reads goes to its AI provider.
- One instance with SQLite. There is no cluster mode.

## Documentation

- [Settings, commands and daily operation](docs/operations/SETUP.md)
- [Mail servers and provider settings](docs/mail-servers/INDEX.md)
- [Sending rules](docs/agents/SENDING.md), [tools and error codes](docs/agents/API.md)
- [Webmail plugin for SnappyMail](docs/operations/WEBMAIL.md)
- [Troubleshooting](docs/operations/TROUBLESHOOTING.md)
- [Architecture](docs/architecture/ABOUT.md)
- [Security policy and threat model](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## Author

Built by [Julio Rocha](https://github.com/juliowriter). Licensed under [Apache-2.0](LICENSE).
