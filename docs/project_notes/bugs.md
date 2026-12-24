# Bugs and Lessons

Fixed problems worth remembering. Add an entry when the cause was not obvious.

---

## 2026-12 — Wrong Advice After a Refused SMTP Login

The connection test gave advice about the connection when the server had refused the password. **Lesson:** choose advice by the kind of error, not by the step that failed.

## 2026-12 — Domains With Accents Never Matched

Domains from the config file were not converted to punycode, but the domain of a user's address was. **Lesson:** both sides of a comparison need the same normal form.
