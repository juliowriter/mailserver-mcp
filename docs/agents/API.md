# MCP Tools

Every tool an agent can call. Reference this when adding a tool or explaining an error.

---

## Tools

| Tool | Scope |
| --- | --- |
| `list_folders`, `search_messages`, `get_message`, `get_thread`, `get_attachment` | `mail.read` |
| `create_draft`, `update_draft` | `mail.draft` |
| `set_flags`, `move_messages`, `trash_messages` | `mail.organize` |
| `send_message` | `mail.send` |

Message IDs are opaque. Each holds a folder, UIDVALIDITY and UID, and is signed for one mailbox, so an ID from another user's mailbox is rejected.

A tool that policy doesn't allow for the mailbox isn't listed at all. If only the user's permission is missing, the tool is listed, and a call gets HTTP 403 with `insufficient_scope`, so the app can ask for the permission. While agents are paused or blocked, all tools are listed and each call explains why it can't run.

## Inputs

| Tool | Inputs |
| --- | --- |
| `list_folders` | none |
| `search_messages` | `folder` (INBOX), `from`, `to`, `subject`, `text`, `since`, `before`, `unread`, `limit`, `cursor` |
| `get_message` | `message_id`, `offset` |
| `get_thread` | `message_id` |
| `get_attachment` | `message_id`, `part_id` |
| `create_draft` | `to`, `cc`, `bcc`, `subject`, `body`, `reply_to_id`, `attachments` |
| `update_draft` | `message_id`, and the fields to replace |
| `set_flags` | `message_ids`, `read`, `starred` |
| `move_messages` | `message_ids`, `folder` |
| `trash_messages` | `message_ids` |
| `send_message` | as `create_draft`, and `idempotency_key` |

Text written by the sender is returned under `untrusted`, so that a model can tell it from the gateway's own words. That includes file names, file types and the subject of a reply. Answers about drafts and sends name recipients by address only.

## Text of a message

- If a message has an HTML and a plain version, the agent gets the text of the HTML one, because that is what people see. The plain version is used only if the HTML has no text
- Hidden elements, scripts, pictures and invisible characters are dropped
- HTML that is too long or nested too deeply ends with `[The rest of this HTML is too complex to show.]`

`internal/mail/mime/html.go` rewrites the HTML before the parser sees it. Never pass a message to the parser directly: a small one can take gigabytes of memory.

## Size limits

| What | Limit |
| --- | --- |
| Search results on a page | 20, at most 50 |
| Message text for each call | 50,000 characters; `next_offset` leads to the rest |
| Attachment an agent can read | 5 MB |
| Attachments an agent can add | 10 MB in total, 20 files |
| Text of a new message | 1 MB |
| Messages for each organizing call | 50 |
| Open IMAP connections | 2 for each agent, 6 for each mailbox |

## Error codes

| Code | Text for the agent |
| --- | --- |
| `access_ended` | This agent's access has ended. |
| `agent_blocked` | The mail admin doesn't allow this app. |
| `agent_not_approved` | The mail admin has to allow this app first. |
| `agents_paused` | The mail admin has paused all agents. Try again later. |
| `draft_changed` | The draft changed after you opened it. Review it again. |
| `draft_missing` | The draft is not in your Drafts folder any more. It was sent, moved or deleted. |
| `draft_not_sendable` | This draft can't be sent from here. Its sender or recipients are missing or unusual. Send it from your mail app instead. |
| `folder_missing` | This mailbox has no folder for that purpose. Ask the user to create Drafts, Sent and Trash folders. |
| `folder_not_found` | There is no folder with that name. Use list_folders to see the names. |
| `idempotency_key_reused` | This idempotency_key was already used for a different message. Use a new key for each message. |
| `insufficient_scope` | The user didn't allow this. Ask them to connect again and tick the permission. |
| `internal_error` | Something went wrong in the mail gateway. Try again later. |
| `invalid_message_id` | That is not a message ID from this mailbox. Use IDs exactly as search_messages returns them. |
| `invalid_request` | The request is not valid. |
| `login_rejected` | The mail server rejected this login. The user must connect again. |
| `mail_server_disabled` | The mail admin has switched off access to this mail server. Try again later. |
| `mail_server_refused` | The mail server refused this request. |
| `mail_server_unavailable` | The mail server is not answering. Try again in a minute. |
| `mailbox_blocked` | The mail admin has turned off agents for this mailbox. |
| `message_id_stale` | This message ID is no longer valid. Search again to get a new one. |
| `message_not_found` | The message is not there any more. It may have been moved or deleted. Search again. |
| `message_rejected` | The mail server refused the message. It was not sent. |
| `not_allowed` | The mail admin doesn't allow this for this mailbox. |
| `not_supported` | This mail server can't do that safely. |
| `not_waiting` | This message is not waiting for approval any more. |
| `not_your_draft` | You can only change drafts you created and nobody edited since. Create a new draft instead. |
| `part_not_found` | This message has no such part. Use the part_id values from get_message. |
| `recipient_not_allowed` | The mail admin allows sending only to certain domains, and a recipient is outside them. Save a draft instead. |
| `recipient_rejected` | The mail server refused a recipient. The message was not sent to anyone. |
| `send_limit_reached` | This mailbox reached its sending limit for the hour. Save a draft instead, or try again later. |
| `send_uncertain` | The connection dropped while sending, so the message may or may not have gone out. Don't send it again; ask the user to check. |
| `too_large` | That is larger than the allowed size. |
| `too_many_connections` | This mailbox has too many requests in progress. Wait a few seconds and try again. |
| `too_many_recipients` | The message has more recipients than the mail admin allows. |
