# Mail Servers

Where the gateway finds mail servers, and the settings of known providers.

## Documents

| Document | Description |
|----------|-------------|
| [ABOUT.md](ABOUT.md) | Config file and dashboard servers, testing, what each change does to connected agents, fingerprints |
| [PROVIDERS.md](PROVIDERS.md) | The 11 presets, how detection through DNS works, how to add a provider, providers left out and why |

## Quick Reference

- **Packages**: `internal/servers` (the registry), `internal/providers` (presets and detection), `internal/check` (the test)
- **IDs**: `config:<first domain>` for the config file, `s_…` for the dashboard
- **One domain, one server**: if both places claim a domain, the service refuses to start and names them
- **New host, port or TLS mode**: all access ends, and a dashboard server stays off until a test passes
