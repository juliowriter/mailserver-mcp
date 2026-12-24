# Troubleshooting

Common problems and what they mean. Start with `mailserver-mcp check`, or the test on the server's page in the dashboard.

---

| Problem | Cause and fix |
| --- | --- |
| The password works in webmail but is refused here | Many providers want an app password outside their own webmail. Create one in the provider's settings. The SMTP answer can be clearer than the IMAP one, for example `password_mismatch` |
| The SMTP test times out | Many hosting companies block outgoing 465 and 587. Ask yours to open them |
| "Too many attempts" | See the limits in [Accounts](../accounts/INDEX.md). Wait 15 minutes. Behind a proxy, check `trusted_proxies`, or all users may share one limit |
| Every user is refused at once | The mail server may have blocked the gateway. Exempt its address in fail2ban |
| Sent messages show up twice | The provider saves its own copy. Turn off saving to Sent for this server (`save_sent = false`) |
| `folder_missing` | The gateway found no Drafts, Sent or Trash folder. Create it, or set its name for this mail server |
| `mail_server_disabled` | An owner switched the mail server off in the dashboard |
| All agents were disconnected | A host, port or TLS mode changed, or the upgrade from `v0.9.0-rc.1`. People connect them again once |
| "two mail servers hold the domain" at start | The message names both servers. Remove the domain from the config file and start again |
| "the database was made by a newer version" | An older version was installed. Install the newer one again, or restore a backup |
| One agent was disconnected, and the log says "refresh token used twice" | Two programs used the same token, for example after copying an app's data to a second computer. Connect each one by itself |
| An admin lost the passkey | `mailserver-mcp admin create "Same name"` makes a new setup link |
