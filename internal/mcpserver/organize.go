package mcpserver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/juliowriter/mailserver-mcp/internal/mail"
	"github.com/juliowriter/mailserver-mcp/internal/mail/mime"
	"github.com/juliowriter/mailserver-mcp/internal/policy"
	"github.com/juliowriter/mailserver-mcp/internal/rules"
)

const maxBatch = 50

type flagsIn struct {
	MessageIDs []string `json:"message_ids" jsonschema:"50 at most"`
	Read       *bool    `json:"read,omitempty" jsonschema:"true marks as read, false as unread"`
	Starred    *bool    `json:"starred,omitempty"`
}

type moveIn struct {
	MessageIDs []string `json:"message_ids" jsonschema:"50 at most"`
	Folder     string   `json:"folder" jsonschema:"a name from list_folders"`
}

type trashIn struct {
	MessageIDs []string `json:"message_ids" jsonschema:"50 at most"`
}

type countOut struct {
	Changed int    `json:"changed" jsonschema:"how many messages were changed"`
	Note    string `json:"note,omitempty"`
}

func decodeAll(a *policy.Access, ids []string, rec *policy.Record) ([]mail.Ref, error) {
	if len(ids) == 0 {
		return nil, mail.Invalid("message_ids is empty.")
	}
	if len(ids) > maxBatch {
		return nil, mail.Invalid("Too many messages; 50 at most in one call.")
	}
	refs := make([]mail.Ref, len(ids))
	for i, id := range ids {
		r, err := a.IDs.Decode(id)
		if err != nil {
			return nil, err
		}
		refs[i] = r
	}
	rec.Folder = refs[0].Folder
	return refs, nil
}

const movedNote = "The messages have new IDs now. Search again to use them."

func (t *tools) addOrganize() {
	add(t, "set_flags", "Mark messages", "Mark messages as read or unread, or star them.", writes,
		func(ctx context.Context, a *policy.Access, rec *policy.Record, in flagsIn) (*mcp.CallToolResult, countOut, error) {
			if in.Read == nil && in.Starred == nil {
				return nil, countOut{}, mail.Invalid("Set read, starred or both.")
			}
			refs, err := decodeAll(a, in.MessageIDs, rec)
			if err != nil {
				return nil, countOut{}, err
			}
			rec.Count, err = a.Box.SetFlags(ctx, refs, in.Read, in.Starred)
			return nil, countOut{Changed: rec.Count}, err
		})
	add(t, "move_messages", "Move messages", "Move messages to another folder.", writes,
		func(ctx context.Context, a *policy.Access, rec *policy.Record, in moveIn) (*mcp.CallToolResult, countOut, error) {
			refs, err := decodeAll(a, in.MessageIDs, rec)
			if err != nil {
				return nil, countOut{}, err
			}
			rec.Count, err = a.Box.Move(ctx, refs, in.Folder)
			return nil, countOut{Changed: rec.Count, Note: movedNote}, err
		})
	add(t, "trash_messages", "Move to Trash", "Move messages to Trash. The user can still get them back; nothing is deleted permanently.", destroys,
		func(ctx context.Context, a *policy.Access, rec *policy.Record, in trashIn) (*mcp.CallToolResult, countOut, error) {
			refs, err := decodeAll(a, in.MessageIDs, rec)
			if err != nil {
				return nil, countOut{}, err
			}
			rec.Count, err = a.Box.Trash(ctx, refs)
			return nil, countOut{Changed: rec.Count, Note: movedNote}, err
		})
}

type sendIn struct {
	draftIn
	Key string `json:"idempotency_key" jsonschema:"any unique text for this message, such as a UUID. Repeat the same key when you retry, so the message can't go out twice"`
}

type sendOut struct {
	Status     string    `json:"status" jsonschema:"sent, waiting, rejected, expired or cancelled"`
	Note       string    `json:"note"`
	Recipients []Address `json:"recipients,omitempty"`
	Warning    string    `json:"warning,omitempty"`
}

var statusNotes = map[string]string{
	rules.SendSent:      "The message was sent.",
	rules.SendWaiting:   "Not sent yet. The user has to approve it in the mailbox portal. Tell them it is waiting there. To check later, repeat this call with the same key.",
	rules.SendRejected:  "The user decided not to send this message. Don't send it again unless they ask.",
	rules.SendExpired:   "Nobody approved the message within 7 days, so it was not sent. It is still in Drafts.",
	rules.SendCancelled: "The message was not sent, because the agent's access ended.",
}

func (t *tools) addSend() {
	const name = "send_message"
	if !t.allowed[name] {
		return
	}
	yes := true
	mcp.AddTool(t.server, &mcp.Tool{Name: name, Title: "Send a message",
		Description: "Send a message from the user's address. Use only when the user asked for it. Depending on the mail admin's settings it goes out at once or waits until the user approves it; the status says which.",
		Annotations: &mcp.ToolAnnotations{Title: "Send a message", DestructiveHint: &yes, OpenWorldHint: &yes, IdempotentHint: true},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in sendIn) (*mcp.CallToolResult, sendOut, error) {
		var to []Address
		out, err := t.gate.Send(ctx, t.caller, func(ctx context.Context, a *policy.Access) (*policy.Message, error) {
			if in.Key == "" || len(in.Key) > 200 {
				return nil, mail.Invalid("idempotency_key is required and at most 200 characters.")
			}
			b, err := json.Marshal(in)
			if err != nil {
				return nil, err
			}
			sum := sha256.Sum256(b)
			d, err := compose(ctx, a, t.caller.Grant, in.draftIn)
			if err != nil {
				return nil, err
			}
			raw, err := mime.Build(*d)
			if err != nil {
				return nil, err
			}
			m := &policy.Message{Raw: raw, MessageID: d.MessageID, Key: in.Key, Fingerprint: hex.EncodeToString(sum[:])}
			all := append(append(append([]mail.Address{}, d.To...), d.Cc...), d.Bcc...)
			to = people(all)
			for _, x := range all {
				m.Recipients = append(m.Recipients, x.Email)
			}
			return m, nil
		})
		if err != nil {
			return nil, sendOut{}, err
		}
		return nil, sendOut{Status: out.State, Note: statusNotes[out.State], Recipients: to, Warning: out.Warning}, nil
	})
}
