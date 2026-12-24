# Bugs and Lessons

Fixed problems worth remembering. Add an entry when the cause was not obvious.

---

## 2026-12 — Small HTML Mail Could Use Gigabytes

The HTML parser follows browsers and repeats unclosed formatting tags such as `<b>` in every later paragraph. 80 KB of HTML took 1.4 GB. **Lesson:** a size limit on the input doesn't limit the memory of a parser. Tests for hostile input need a limit on memory too.

## 2026-12 — A Repeated Call Could Send Twice

Idempotency keys were forgotten after 24 hours, but a message waits for approval for up to 7 days, and agents repeat the call to ask for its state. **Lesson:** a key must live at least as long as the thing it protects.

## 2026-12 — Closing a Connection Looked Like a Wrong Password

When an agent's connections were closed during a login, the error said that the password was wrong, which ends the agent's access. **Lesson:** return a login error only when the server gave one.

## 2026-12 — Wrong Advice After a Refused SMTP Login

The connection test gave advice about the connection when the server had refused the password. **Lesson:** choose advice by the kind of error, not by the step that failed.

## 2026-12 — Domains With Accents Never Matched

Domains from the config file were not converted to punycode, but the domain of a user's address was. **Lesson:** both sides of a comparison need the same normal form.
