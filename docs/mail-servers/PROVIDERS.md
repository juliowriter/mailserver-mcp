# Provider Presets

Which providers fill in their own settings, and how to add one. The values are in `internal/providers/presets.toml`.

---

## Presets

All use IMAP on 993 and SMTP on 465 with TLS from the start, and the whole address as login name.

| ID | Provider | IMAP and SMTP host | App password | Gateway saves the Sent copy |
| --- | --- | --- | --- | --- |
| `namecheap-privateemail` | Namecheap Private Email | mail.privateemail.com | required | yes |
| `fastmail` | Fastmail | imap.fastmail.com, smtp.fastmail.com | required | yes |
| `hostinger` | Hostinger Email | imap.hostinger.com, smtp.hostinger.com | optional | yes |
| `ionos-us` | IONOS (US and Canada) | imap.ionos.com, smtp.ionos.com | none | yes |
| `ionos-uk` | IONOS (UK) | imap.ionos.co.uk, smtp.ionos.co.uk | none | yes |
| `ionos-de` | IONOS (Germany) | imap.ionos.de, smtp.ionos.de | none | yes |
| `mailbox-org` | mailbox.org | imap.mailbox.org, smtp.mailbox.org | optional | yes |
| `migadu` | Migadu | imap.migadu.com, smtp.migadu.com | optional | yes |
| `ovhcloud-eu` | OVHcloud (Europe) | imap.mail.ovh.net, smtp.mail.ovh.net | none | yes |
| `ovhcloud-ca` | OVHcloud (Americas and Asia-Pacific) | imap.mail.ovh.ca, smtp.mail.ovh.ca | none | yes |
| `zoho-us` | Zoho Mail (US, paid) | imappro.zoho.com, smtppro.zoho.com | optional | no |

Namecheap was tested with a real mailbox: it refuses the webmail password with `password_mismatch`, accepts an app password, and doesn't save sent mail itself. For the others, the values come from the provider's documentation and the servers answer, but no login has been tested yet.

## Detection

`providers.Detect` looks up the MX records of a domain and compares them with `mx_suffixes`, by whole labels: `evilprivateemail.com` doesn't match `privateemail.com`. Several presets may match, and then the admin chooses. Without a match, the domain's own SRV records are used. The lookup stops after 5 seconds, and the admin can always type the settings.

Google and Microsoft are recognized and refused, because they don't accept mail passwords from apps like this one.

`public.txt` lists domains where anyone can open a mailbox. In the dashboard, such a domain needs a list of allowed addresses.

## Adding a provider

1. Take every value from the provider's own documentation, not from someone else's guide.
2. Add the preset with `docs_url` and `verified_on`.
3. Test it: `MAILSERVER_MCP_PROVIDER=<id> mailserver-mcp check`. Many hosting companies block outgoing 465, so run it where that port is open.
4. With a real mailbox, send one message without saving a copy, and look in Sent. That settles `save_sent`.
5. Run `go test ./internal/providers`.
