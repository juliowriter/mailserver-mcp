# Accounts

How people sign in, how agents get tokens, and how mailbox passwords are kept.

## Documents

| Document | Description |
|----------|-------------|
| [ABOUT.md](ABOUT.md) | Sign-in checks and limits, password storage, what ends an agent's access |
| [API.md](API.md) | OAuth endpoints, token lifetimes, how clients identify themselves |

## Quick Reference

- **Packages**: `internal/signin`, `internal/oauth`, `internal/vault`
- **Limits in 15 minutes**: 10 attempts for each address, 5 for each mailbox, 50 wrong passwords for each mail server
- **Lifetimes**: code 60 seconds, access token 1 hour, refresh token 30 idle days, portal and dashboard session 8 hours
- **No password without a client**: the key to a stored password is locked with the client's token
