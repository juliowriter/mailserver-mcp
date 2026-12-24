# Operations

Configuring, releasing and troubleshooting the service.

## Documents

| Document | Description |
|----------|-------------|
| [SETUP.md](SETUP.md) | Every setting in `config.toml`, all commands, admin roles, backup, logs, checking a download |
| [WEBMAIL.md](WEBMAIL.md) | SnappyMail plugin: installation, shared key, what the key reveals |
| [RELEASING.md](RELEASING.md) | Automated checks, how to publish a version, what a release contains, upgrades |
| [TROUBLESHOOTING.md](TROUBLESHOOTING.md) | Refused logins, blocked ports, duplicate Sent copies, a service that doesn't start |

## Quick Reference

- **Config**: `/etc/mailserver-mcp/config.toml`; data in `/var/lib/mailserver-mcp`
- **Service**: `systemctl status mailserver-mcp`, `journalctl -u mailserver-mcp`
- **First help**: `sudo -u mailserver-mcp mailserver-mcp check`
- **Health**: `GET /healthz`
