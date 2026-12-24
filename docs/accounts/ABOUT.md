# Sign-In and Password Storage

What happens to a mailbox password. Read this before changing `internal/signin`, `internal/vault`, `internal/oauth` or the portal's sign-in.

---

## Signing in

The consent page and the portal use the same service, `internal/signin`. The mail server decides whether a password is right; the gateway has no user accounts of its own.

- Attempts are counted before the mail server sees them, so guessing here can't get the gateway blocked there.
- A successful sign-in, or a mail server that doesn't answer, doesn't use up the limits of the mailbox and the mail server.
- After a good sign-in, the network and mailbox are remembered together for 30 days, only in memory. That pair has a limit of its own, 5 in 15 minutes, in place of those of the mailbox and the mail server. So strangers can't lock out people who signed in before. It never applies to another mailbox, and the limit for each address stays.
- An unknown domain, an address that isn't allowed and a wrong password give the same answer, never sooner than 2 seconds.
- Agents that are already connected don't count and keep working.

## Password storage

1. Each grant gets a random 256-bit key that encrypts the mailbox password with AES-256-GCM.
2. That key is stored only in wrapped form. The wrapping key comes from HKDF over the client's token and the server key.
3. The database keeps token hashes, never tokens. Without a token presented by a client, nothing can be decrypted.
4. Refreshing a token wraps the key for the new tokens and drops the old copies. The replaced refresh token keeps its copy for 30 seconds, so a network retry succeeds.

A password also belongs to one mail server. The encryption covers a fingerprint of the hosts, ports and TLS modes the user signed in with, so the password can't be decrypted for any other. When a server changes, the gateway ends every grant and portal session that no longer matches, before anything is sent to the new address.

No background job needs a password. A mailbox is opened only while a client or a signed-in user is present.

## What ends an agent's access

| Cause | Where |
| --- | --- |
| The user or an admin revokes it | Portal, dashboard, `grants revoke` |
| The app gives its token back | `/revoke` |
| The mail server refuses the stored password | Next tool call |
| The mailbox moves to another server, or may no longer sign in | At once, or at the next start after a config change |
| A replaced or retired refresh token is used, see [Refreshing](API.md#refreshing) | `/token` |
| 30 days without use | Background work |

Ending access destroys the encrypted password, closes open connections and cancels messages waiting for approval.
