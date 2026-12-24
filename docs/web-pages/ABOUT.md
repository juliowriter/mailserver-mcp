# Portal and Dashboard

The web pages, who may open them, and how to change them.

---

## Portal

For mailbox users, at `/portal`. They sign in with their mail password. Signing in again ends the earlier session of the same browser.

| Page | Purpose |
| --- | --- |
| `/portal` | Messages waiting for approval |
| `/portal/send/{id}` | Review one message with its attachments, then approve or reject it |
| `/portal/agents` | Connected agents; end their access |
| `/portal/activity` | What the agents did |

`GET /api/webmail/pending` gives the [webmail plugin](../operations/WEBMAIL.md) the number of waiting messages. It exists only when a webmail key is set.

## Dashboard

For mail admins, at `/admin` or on its own address (`admin_listen`). Admins sign in with a passkey. The dashboard never shows subjects, text or attachments.

| Who | Routes |
| --- | --- |
| Nobody signed in yet | `GET /admin/login`, `POST /admin/login/begin`, `POST /admin/login/finish`, `GET /admin/setup`, `POST /admin/setup/begin`, `POST /admin/setup/finish` |
| Every admin | `POST /admin/confirm/begin`, `POST /admin/confirm/finish`, `POST /admin/logout`, `GET /admin`, `GET /admin/users`, `GET /admin/users/{mailbox}`, `GET /admin/servers`, `GET /admin/servers/{id}`, `GET /admin/policies`, `GET /admin/activity`, `POST /admin/activity/export` |
| Owners and viewers | `GET /admin/agents`, `GET /admin/health`, `GET /admin/admins` |
| Owners and domain admins | `POST /admin/users/{mailbox}/block`, `POST /admin/users/{mailbox}/revoke`, `GET /admin/policies/edit`, `POST /admin/policies/edit` |
| Owners | `POST /admin/pause`, `POST /admin/agents/status`, `POST /admin/agents/new`, `GET /admin/servers/new`, `POST /admin/servers/save`, `GET /admin/servers/{id}/edit`, `POST /admin/servers/{id}/test`, `POST /admin/servers/{id}/enable`, `POST /admin/servers/{id}/delete`, `POST /admin/activity/retention`, `POST /admin/health`, `POST /admin/admins/invite`, `POST /admin/admins/remove` |

Domain admins see and change only their own domains.

## Passkey confirmation

Some changes ask for the passkey again: loosening a policy, exporting activity, inviting an admin, and saving, switching on or removing a mail server. A handler calls `fresh`, which shows the question and then sends the same form again.

`fresh` puts every form field into the page. **Never call it from a form that holds a password.** The connection test for mail servers has its own request for that reason.

## Changing a page

- Templates are in `internal/web/templates/`, styles in `internal/web/static/`.
- A new dashboard route goes into `routes` and into `TestRolesOnEveryRoute`.
- Check each page at phone width too.
- `TestDemo` runs everything with sample data. See [CONTRIBUTING.md](../../CONTRIBUTING.md#trying-the-web-pages).
