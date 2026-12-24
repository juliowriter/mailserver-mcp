# Settings and Commands

The config file, every command, admin roles, backup and logs. For mail servers in the dashboard, see [Mail servers](../mail-servers/ABOUT.md).

---

The file `/etc/mailserver-mcp/config.toml` holds addresses and storage. Everything about what agents may do is in the dashboard. A mail server can be in either place, but each domain in only one: if both claim it, the service refuses to start and names them. Restart the service after changing the file; dashboard changes apply to the next call.

## Settings

| Setting | Meaning | Default |
| --- | --- | --- |
| `public_url` | Address users and agents open, with `https://` | required |
| `listen` | Address and port for the reverse proxy | `127.0.0.1:8090` |
| `data_dir` | Database and server key | required |
| `trusted_proxies` | Proxies whose `X-Forwarded-For` is believed. Without it, every user behind the proxy shares one login limit | none |
| `admin_listen`, `admin_url` | Serve the dashboard on its own address, for example inside a VPN | same as the rest, under `/admin` |

One `[[server]]` block for each mail server. You can leave them all out and use the dashboard:

| Setting | Meaning | Default |
| --- | --- | --- |
| `domains` | Domains it holds, or `["*"]` | required |
| `imap_host`, `smtp_host` | Host names | required |
| `imap_port`, `smtp_port` | Ports | `993`, `465` |
| `imap_tls`, `smtp_tls` | `implicit` or `starttls` | by port |
| `name` | Name shown in the dashboard | the IMAP host |
| `username_format` | `email`, or `local_part` if the server wants the login name without the domain. That needs a block with exactly one domain | `email` |
| `access_mode`, `addresses` | `domain` lets in everyone in the domains; `listed` only the given addresses | `domain` |
| `save_sent` | Copy sent mail to Sent. Set `false` if the server does it | `true` |
| `ca_file` | Certificate of a private authority. Verification can't be turned off | system roots |
| `folders` | `sent`, `drafts` and `trash` names, if the server doesn't mark them | found by name |

Other settings:

| Setting | Meaning | Default |
| --- | --- | --- |
| `[oauth] allow_dynamic_registration` | Let clients register themselves. Turn it on only if a client needs it | `false` |
| `[webmail] key_file`, `url` | See [Webmail plugin](WEBMAIL.md) | none |

## Commands

Run these as the service's user: `sudo -u mailserver-mcp mailserver-mcp …`

| Command | Purpose |
| --- | --- |
| `check` | Test DNS, TLS, IMAP and SMTP for the servers in the config file |
| `servers list`, `servers test <id>` | Show or test the mail servers from both places |
| `providers` | List the providers with known settings. `MAILSERVER_MCP_PROVIDER` uses one for `stdio` and `check` |
| `admin create <name>` | Create an admin, or recover one who lost the passkey |
| `grants list`, `grants revoke <id>` | Show or end agents' access |
| `policy export`, `policy import` | Move policies between servers as a JSON file |
| `backup <file>` | Copy the database while the service runs |

## Admin roles

| Role | Can do |
| --- | --- |
| Owner | Everything, including mail servers and other admins |
| Domain admin | Users, policies and activity of assigned domains |
| Viewer | See everything, change nothing |

A mailbox policy wins over its domain's, which wins over the one for everyone. An owner can lock a setting: domains and mailboxes can then only be stricter.

## Backup

Back up `data_dir`, or use `backup` for the database. Keep `server.key` somewhere else than the database copy. If the key is lost, users sign in again and no mail is affected.

## Logs

The service writes JSON lines to the journal, one for each tool call, with user, agent, tool, folder, message count and result. Passwords, tokens, subjects and message text are never logged. The gateway limits failed sign-ins by itself. For blocking repeat offenders at the firewall as well, the packages include a fail2ban filter and a jail, which is off until you enable it in `/etc/fail2ban/jail.d/mailserver-mcp.conf`.

## Checking a download

```bash
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/juliowriter/mailserver-mcp/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com checksums.txt
sha256sum --ignore-missing -c checksums.txt
```
