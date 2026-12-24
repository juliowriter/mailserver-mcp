# OAuth Endpoints

How an agent gets a token. The code is in `internal/oauth`.

---

## Flow

One flow: authorization code with PKCE S256, for public clients. Clients identify themselves with a metadata document at an HTTPS address. The gateway fetches it with limits on size and time, and checks the address it connects to, so a name can't point it at an internal host. Tokens are random strings, bound to this gateway's `/mcp` address. Access tokens last an hour. Refresh tokens change on every use and end after 30 idle days.

## Refreshing

A refresh token works once. For 30 seconds after that, it can be used again, because the answer may have been lost; the app then holds only the second pair. From the first use of either pair, `AddTokens` in `internal/store` retires every other refresh token of the grant. If a retired or older one comes in, someone else holds a copy, and the grant ends.

## Apps

The consent page shows the app's address and where it returns to before the name, which the app chooses itself. Apps that nobody connected are deleted after a day, unless an admin allowed or blocked them. An owner can require approval for new apps under **Agents**; until then, the service logs a warning at start.

## Endpoints

| Endpoint | Purpose |
| --- | --- |
| `GET /.well-known/oauth-protected-resource/mcp` | Tells a client which authorization server to use |
| `GET /.well-known/oauth-authorization-server` | Endpoints and supported features |
| `GET /authorize`, `POST /authorize` | Consent page: sign in and choose permissions |
| `POST /token` | `authorization_code` and `refresh_token` |
| `POST /revoke` | Ends the grant of a token |
| `POST /register` | Client registration. Exists only with `allow_dynamic_registration = true` |
| `/mcp` | The tools. Without a valid token: 401 with a link to the metadata |

## Scopes

`mail.read`, `mail.draft`, `mail.organize` and `mail.send`. The user ticks them on the consent page; `mail.send` is never ticked in advance.
