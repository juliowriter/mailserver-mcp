package app

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/juliowriter/mailserver-mcp/internal/mail"
	"github.com/juliowriter/mailserver-mcp/internal/rules"
	"github.com/juliowriter/mailserver-mcp/internal/store"
)

func ptr[T any](v T) *T { return &v }

func (e *env) policy(s rules.Settings) {
	e.t.Helper()
	if err := s.Check(); err != nil {
		e.t.Fatal(err)
	}
	if err := e.app.Store.SetGlobalPolicy(context.Background(), rules.Global{Settings: s}); err != nil {
		e.t.Fatal(err)
	}
}

func msg(key string, to ...string) map[string]any {
	return map[string]any{"to": to, "subject": "Hi", "body": "secret-text", "idempotency_key": key}
}

func (e *env) box() (mail.Mailbox, mail.Account) {
	acct := mail.Account{Address: alice, Password: "pw-" + alice, Server: &e.cfg.Servers[0]}
	return e.app.pool.Mailbox("portal", &e.cfg.Servers[0], acct), acct
}

func (e *env) waiting() []store.Send {
	e.t.Helper()
	w, err := e.app.Store.WaitingSends(context.Background(), alice)
	if err != nil {
		e.t.Fatal(err)
	}
	return w
}

// hold makes an agent ask to send one message and returns it.
func (e *env) hold(token string) store.Send {
	e.t.Helper()
	if got := e.call(token, "send_message", msg("k", "x@example.org")); !strings.Contains(got, `"status":"waiting"`) {
		e.t.Fatal(got)
	}
	return e.waiting()[0]
}

func has(t *testing.T, got, want string) {
	t.Helper()
	if !strings.Contains(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// Every rule that can stop a send, one by one.
func TestSendRulesBlock(t *testing.T) {
	all := []string{"mail.read", "mail.draft", "mail.send"}
	direct := rules.Settings{Mode: ptr(rules.Direct)}
	for name, c := range map[string]struct {
		scopes []string
		policy rules.Settings
		before func(e *env, token string)
		args   map[string]any
		want   string
	}{
		"drafts only by default": {all, rules.Settings{}, nil, msg("1", "x@example.org"), "unknown tool"},
		"scope not granted":      {[]string{"mail.read"}, direct, nil, msg("1", "x@example.org"), "Forbidden"},
		"scope off in policy":    {all, rules.Settings{Mode: ptr(rules.Direct), Scopes: ptr([]string{"mail.read"})}, nil, msg("1", "x@example.org"), "unknown tool"},
		"recipient domain":       {all, rules.Settings{Mode: ptr(rules.Direct), Recipients: ptr([]string{"example.org"})}, nil, msg("1", "x@example.org", "y@evil.example"), "recipient_not_allowed"},
		"recipient subdomain":    {all, rules.Settings{Mode: ptr(rules.Direct), Recipients: ptr([]string{"example.org"})}, nil, msg("1", "y@sub.example.org"), "recipient_not_allowed"},
		"recipient count":        {all, rules.Settings{Mode: ptr(rules.Direct), MaxRecipients: ptr(2)}, nil, msg("1", "a@example.org", "b@example.org", "c@example.org"), "too_many_recipients"},
		"hourly limit": {all, rules.Settings{Mode: ptr(rules.Direct), SendsPerHour: ptr(1)}, func(e *env, token string) {
			has(e.t, e.call(token, "send_message", msg("0", "x@example.org")), `"status":"sent"`)
		}, msg("1", "x@example.org"), "send_limit_reached"},
		"no recipients":   {all, direct, nil, map[string]any{"body": "x", "idempotency_key": "1"}, "invalid_request"},
		"no key":          {all, direct, nil, map[string]any{"body": "x", "to": []string{"x@example.org"}, "idempotency_key": ""}, "invalid_request"},
		"paused":          {all, direct, func(e *env, _ string) { _ = e.app.Store.SetPaused(context.Background(), true) }, msg("1", "x@example.org"), "agents_paused"},
		"mailbox blocked": {all, direct, func(e *env, _ string) { _ = e.app.Store.BlockMailbox(context.Background(), alice, true) }, msg("1", "x@example.org"), "mailbox_blocked"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := setup(t)
			e.policy(c.policy)
			_, tk := e.connect(alice, c.scopes...)
			sent := 0
			if c.before != nil {
				c.before(e, tk.Access)
				sent = len(e.mail.Sent())
			}
			has(t, e.call(tk.Access, "send_message", c.args), c.want)
			if n := len(e.mail.Sent()); n != sent {
				t.Errorf("%d messages went out", n-sent)
			}
			if len(e.waiting()) != 0 {
				t.Error("the message waits for approval")
			}
		})
	}
}

func TestDirectSend(t *testing.T) {
	e := setup(t)
	e.policy(rules.Settings{Mode: ptr(rules.Direct)})
	_, tk := e.connect(alice, "mail.read", "mail.send")
	args := msg("k1", "x@example.org")
	args["bcc"] = []string{"hidden@example.org"}
	has(t, e.call(tk.Access, "send_message", args), `"status":"sent"`)
	has(t, e.call(tk.Access, "send_message", args), `"status":"sent"`)
	args["body"] = "other"
	has(t, e.call(tk.Access, "send_message", args), "idempotency_key_reused")
	all := e.mail.Sent()
	if len(all) != 1 {
		t.Fatalf("%d messages sent, want 1", len(all))
	}
	m := all[0]
	raw := string(m.Data)
	if m.From != alice || len(m.To) != 2 || strings.Contains(raw, "hidden@") || strings.Contains(raw, "X-Mailserver") || !strings.Contains(raw, "From: <"+alice+">") {
		t.Errorf("envelope or headers: %+v\n%s", m, raw)
	}
	has(t, e.call(tk.Access, "search_messages", map[string]any{"folder": "Sent"}), "secret-text"[:0]+`"total":1`)
}

// Two calls at once with one key, or at the limit, must not both send.
func TestSendRace(t *testing.T) {
	e := setup(t)
	e.policy(rules.Settings{Mode: ptr(rules.Direct), SendsPerHour: ptr(3)})
	_, tk := e.connect(alice, "mail.send")
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() { e.call(tk.Access, "send_message", msg(fmt.Sprint(i%4), "x@example.org")) })
	}
	wg.Wait()
	if n := len(e.mail.Sent()); n < 1 || n > 3 {
		t.Errorf("%d messages sent with a limit of 3", n)
	}
}

func TestApproval(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.policy(rules.Settings{Mode: ptr(rules.Approval)})
	_, tk := e.connect(alice, "mail.read", "mail.send")
	w := e.hold(tk.Access)
	if len(e.mail.Sent()) != 0 {
		t.Fatal("sent without approval")
	}
	box, acct := e.box()
	r, err := e.app.sends.Open(ctx, box, alice, w.ID)
	if err != nil || r.Draft.Body != "secret-text" || r.Changed {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := e.app.sends.Open(ctx, box, bob, w.ID); err == nil {
		t.Error("another user can open it")
	}
	if _, err := e.app.sends.Approve(ctx, box, acct, w.ID, "wrong"); err == nil {
		t.Error("approved without a review")
	}
	if warn, err := e.app.sends.Approve(ctx, box, acct, w.ID, r.Hash); err != nil || warn != "" {
		t.Fatal(warn, err)
	}
	if _, err := e.app.sends.Approve(ctx, box, acct, w.ID, r.Hash); err == nil {
		t.Error("approved twice")
	}
	if len(e.mail.Sent()) != 1 {
		t.Errorf("%d sent", len(e.mail.Sent()))
	}
	has(t, e.call(tk.Access, "send_message", msg("k", "x@example.org")), `"status":"sent"`)
	has(t, e.call(tk.Access, "search_messages", map[string]any{"folder": "Drafts"}), `"total":0`)
	has(t, e.call(tk.Access, "search_messages", map[string]any{"folder": "Sent"}), `"total":1`)
}

// Approval must fail when anything changed since the user looked.
func TestApprovalBlocks(t *testing.T) {
	ctx := context.Background()
	for name, change := range map[string]func(e *env, w store.Send, access string){
		"draft changed": func(e *env, w store.Send, _ string) {
			box, _ := e.box()
			ref := mail.Ref{Folder: w.Folder, UIDValidity: w.UIDValidity, UID: w.UID}
			raw, err := box.Raw(ctx, ref, 1<<20)
			if err != nil {
				e.t.Fatal(err)
			}
			if _, err := box.SaveDraft(ctx, []byte(strings.Replace(string(raw), "secret-text", "other text", 1))); err != nil {
				e.t.Fatal(err)
			}
			_, _ = box.Trash(ctx, []mail.Ref{ref})
		},
		"draft gone": func(e *env, w store.Send, _ string) {
			box, _ := e.box()
			_, _ = box.Trash(ctx, []mail.Ref{{Folder: w.Folder, UIDValidity: w.UIDValidity, UID: w.UID}})
		},
		"expired":       func(e *env, _ store.Send, _ string) { e.forward(7*24*time.Hour + time.Second) },
		"rejected":      func(e *env, w store.Send, _ string) { _ = e.app.sends.Reject(ctx, alice, w.ID) },
		"agent revoked": func(e *env, w store.Send, _ string) { _ = e.app.OAuth.End(ctx, w.Grant, "test") },
		"drafts only":   func(e *env, _ store.Send, _ string) { e.policy(rules.Settings{}) },
		"paused":        func(e *env, _ store.Send, _ string) { _ = e.app.Store.SetPaused(ctx, true) },
		"domain not allowed": func(e *env, _ store.Send, _ string) {
			e.policy(rules.Settings{Mode: ptr(rules.Approval), Recipients: ptr([]string{"other.org"})})
		},
		"limit reached": func(e *env, _ store.Send, access string) {
			e.policy(rules.Settings{Mode: ptr(rules.Direct), SendsPerHour: ptr(2)})
			has(e.t, e.call(access, "send_message", msg("d1", "x@example.org")), `"sent"`)
			e.policy(rules.Settings{Mode: ptr(rules.Approval), SendsPerHour: ptr(1)})
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := setup(t)
			e.policy(rules.Settings{Mode: ptr(rules.Approval)})
			_, tk := e.connect(alice, "mail.read", "mail.send")
			w := e.hold(tk.Access)
			box, acct := e.box()
			r, err := e.app.sends.Open(ctx, box, alice, w.ID)
			if err != nil {
				t.Fatal(err)
			}
			change(e, w, tk.Access)
			before := len(e.mail.Sent())
			if _, err := e.app.sends.Approve(ctx, box, acct, w.ID, r.Hash); err == nil {
				t.Error("approved")
			}
			if len(e.mail.Sent()) != before {
				t.Error("the message went out")
			}
			if name == "draft changed" {
				if r, err = e.app.sends.Open(ctx, box, alice, w.ID); err != nil || !r.Changed || r.Draft.Body != "other text" {
					t.Fatalf("review after a change: %v %v", r, err)
				}
				if _, err := e.app.sends.Approve(ctx, box, acct, w.ID, r.Hash); err != nil {
					t.Errorf("a reviewed change can't be approved: %v", err)
				}
			}
		})
	}
}

func TestOrganizeAndActivity(t *testing.T) {
	e := setup(t)
	_, tk := e.connect(alice, "mail.read", "mail.organize")
	find := func(folder string) string {
		m := idForm.FindStringSubmatch(e.call(tk.Access, "search_messages", map[string]any{"folder": folder}))
		if m == nil {
			t.Fatalf("nothing in %s", folder)
		}
		return m[1]
	}
	id := find("INBOX")
	has(t, e.call(tk.Access, "set_flags", map[string]any{"message_ids": []string{id}, "read": true}), `"changed":1`)
	has(t, e.call(tk.Access, "set_flags", map[string]any{"message_ids": []string{id}}), "invalid_request")
	has(t, e.call(tk.Access, "trash_messages", map[string]any{"message_ids": []string{id}}), `"changed":1`)
	has(t, e.call(tk.Access, "move_messages", map[string]any{"message_ids": []string{find("Trash")}, "folder": "INBOX"}), `"changed":1`)
	has(t, e.call(tk.Access, "move_messages", map[string]any{"message_ids": []string{find("INBOX")}, "folder": "Nope"}), "folder_not_found")
	many := make([]string, 51)
	for i := range many {
		many[i] = id
	}
	has(t, e.call(tk.Access, "trash_messages", map[string]any{"message_ids": many}), "50 at most")

	as, err := e.app.Store.Activities(context.Background(), store.ActivityFilter{Mailbox: alice, Tool: "move_messages"})
	if err != nil || len(as) != 2 || as[0].Result != "folder_not_found" || as[1].Result != "ok" || as[1].Count != 1 {
		t.Errorf("%+v %v", as, err)
	}
	if as, _ := e.app.Store.Activities(context.Background(), store.ActivityFilter{Domains: []string{}}); len(as) != 0 {
		t.Error("no domains must match nothing")
	}
	e.forward(91 * 24 * time.Hour)
	if err := e.app.Maintain(context.Background()); err != nil {
		t.Fatal(err)
	}
	if as, _ := e.app.Store.Activities(context.Background(), store.ActivityFilter{}); len(as) != 0 {
		t.Error("old records were kept")
	}
}

func TestSendStoresNoContent(t *testing.T) {
	e := setup(t)
	e.policy(rules.Settings{Mode: ptr(rules.Approval)})
	_, tk := e.connect(alice, "mail.send")
	args := msg("k", "x@example.org")
	args["subject"] = "secret-subject"
	args["attachments"] = []any{map[string]any{"filename": "secret-name.txt", "content_base64": base64.StdEncoding.EncodeToString([]byte("secret-file"))}}
	has(t, e.call(tk.Access, "send_message", args), "waiting")
	all := e.stored()
	for _, s := range []string{"secret-subject", "secret-text", "secret-name", "secret-file"} {
		if strings.Contains(all, s) {
			t.Errorf("%s was stored", s)
		}
	}
	if !strings.Contains(all, "x@example.org") {
		t.Error("recipients of a send must be recorded")
	}
}

func TestNewClientsNeedApproval(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	old, tk := e.connect(alice)
	if err := e.app.Store.SetApprovesClients(ctx, true); err != nil {
		t.Fatal(err)
	}
	has(t, e.call(tk.Access, "list_folders", nil), "INBOX")
	c := e.register(redirect)
	form := with(e.params(c), "action", "allow", "email", alice, "password", "pw-"+alice, "grant", "mail.read")
	if status, _, body := e.post("/authorize", form); status != 403 || !strings.Contains(body, "allow this app first") {
		t.Fatalf("%d %s", status, body)
	}
	if err := e.app.Store.SetClientStatus(ctx, c, store.ClientAllowed); err != nil {
		t.Fatal(err)
	}
	if got := e.exchange(c, e.code(c, alice, "mail.read")); got.Access == "" {
		t.Error("an allowed client can't connect")
	}
	if err := e.app.Store.SetClientStatus(ctx, old, store.ClientBlocked); err != nil {
		t.Fatal(err)
	}
	has(t, e.call(tk.Access, "list_folders", nil), "agent_blocked")
}
