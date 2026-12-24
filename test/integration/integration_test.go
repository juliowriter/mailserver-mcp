//go:build integration

// Package integration runs the mail layer against real mail servers.
package integration

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/juliowriter/mailserver-mcp/internal/check"
	"github.com/juliowriter/mailserver-mcp/internal/config"
	"github.com/juliowriter/mailserver-mcp/internal/mail"
	"github.com/juliowriter/mailserver-mcp/internal/mail/imap"
	"github.com/juliowriter/mailserver-mcp/internal/mail/mime"
	"github.com/juliowriter/mailserver-mcp/internal/mail/smtp"
)

const password = "integration"

func server(t *testing.T) *config.Server {
	t.Helper()
	s := &config.Server{IMAPHost: "127.0.0.1", IMAPPort: 2993, IMAPTLS: "implicit", SMTPHost: "127.0.0.1", SMTPPort: 2587, SMTPTLS: "starttls", CAFile: os.Getenv("IT_CA")}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	return s
}

func account(name string) mail.Account {
	return mail.Account{Address: name + "@example.com", Password: password}
}

func TestCheck(t *testing.T) {
	a := account("alice")
	for _, r := range check.Server(context.Background(), server(t), &a) {
		t.Logf("%-8s %-28s %s", r.Level, r.Name, r.Detail)
		if r.Level == check.Fail {
			t.Errorf("%s: %s", r.Name, r.Detail)
		}
	}
}

func TestSendReceiveReplyAndTrash(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	srv, pool := server(t), imap.NewPool()
	defer pool.Close()
	alice, bob := account("alice"), account("bob")
	subject := fmt.Sprintf("Ação %d", time.Now().UnixNano())
	raw, err := mime.Build(mime.Draft{
		From: mail.Address{Email: alice.Address}, To: []mail.Address{{Name: "Bób", Email: bob.Address}}, Subject: subject, Body: "olá\n.\nfim", Date: time.Now(),
		Files: []mime.File{{Name: "relatório.txt", Type: "text/plain", Data: []byte(strings.Repeat("dado\n", 5000))}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := (&smtp.Sender{Server: srv, Account: alice}).Send(ctx, alice.Address, []string{bob.Address}, raw); err != nil {
		t.Fatal(err, errors.Unwrap(err))
	}

	box := pool.Mailbox("b", srv, bob)
	var page *mail.Page
	for page == nil || len(page.Messages) == 0 {
		if page, err = box.Search(ctx, mail.Query{Folder: "INBOX", Subject: strings.Fields(subject)[1], Limit: 5}); err != nil {
			t.Fatal(err, errors.Unwrap(err))
		}
		time.Sleep(300 * time.Millisecond)
	}
	got := page.Messages[0]
	if got.Subject != subject || !got.Unread || !got.HasAttachments {
		t.Errorf("summary: %+v", got)
	}
	m, err := box.Message(ctx, got.Ref)
	if err != nil {
		t.Fatal(err)
	}
	if m.Body != "olá\n.\nfim" || len(m.Attachments) != 1 || m.Attachments[0].Filename != "relatório.txt" {
		t.Errorf("message: %+v", m)
	}
	p, err := box.Part(ctx, got.Ref, m.Attachments[0].PartID, 1<<20)
	if err != nil || len(p.Data) != 25000 {
		t.Errorf("attachment: %v", err)
	}
	// The non-ASCII word must be searchable too.
	if pg, err := box.Search(ctx, mail.Query{Folder: "INBOX", Subject: "Ação", Limit: 5}); err != nil || pg.Total == 0 {
		t.Errorf("non-ASCII search: %+v %v", pg, err)
	}

	reply, _ := mime.Build(mime.Draft{From: mail.Address{Email: bob.Address}, To: m.From, Subject: "Re: " + subject, Body: "ok", InReplyTo: m.MessageID, References: []string{m.MessageID}, Date: time.Now()})
	ref, err := box.SaveDraft(ctx, reply)
	if err != nil {
		t.Fatal(err, errors.Unwrap(err))
	}
	if th, err := box.Thread(ctx, ref); err != nil || len(th) != 2 {
		t.Errorf("thread: %+v %v", th, err)
	}
	if again, _ := box.Search(ctx, mail.Query{Folder: "INBOX", Subject: strings.Fields(subject)[1], Limit: 5}); !again.Messages[0].Unread {
		t.Error("reading marked the message as read")
	}
	yes := true
	if n, err := box.SetFlags(ctx, []mail.Ref{got.Ref}, &yes, &yes); err != nil || n != 1 {
		t.Errorf("flags: %d %v", n, err)
	}
	if n, err := box.Trash(ctx, []mail.Ref{got.Ref, ref}); err != nil || n != 2 {
		t.Errorf("trash: %d %v", n, err)
	}
	if _, err := box.Message(ctx, got.Ref); !errors.Is(err, mail.ErrNotFound) {
		t.Errorf("after trashing: %v", err)
	}
	fs, err := box.Folders(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range fs {
		found = found || f.Role == mail.RoleTrash && f.Messages >= 2
	}
	if !found {
		t.Errorf("trash is empty: %+v", fs)
	}
}

func TestWrongPassword(t *testing.T) {
	a := account("alice")
	a.Password = "wrong"
	if err := imap.Login(context.Background(), server(t), a); !errors.Is(err, mail.ErrAuth) {
		t.Errorf("IMAP: %v (%v)", err, errors.Unwrap(err))
	}
	if err := (&smtp.Sender{Server: server(t), Account: a}).Check(context.Background()); !errors.Is(err, mail.ErrAuth) {
		t.Errorf("SMTP: %v (%v)", err, errors.Unwrap(err))
	}
}
