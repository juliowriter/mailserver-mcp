package imap

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	goimap "github.com/emersion/go-imap/v2"

	"github.com/juliowriter/mailserver-mcp/internal/config"
	"github.com/juliowriter/mailserver-mcp/internal/mail"
	"github.com/juliowriter/mailserver-mcp/internal/testmail"
)

const (
	alice = "alice@example.com"
	pass  = "correct horse"
	plain = "From: Bob <bob@example.org>\nTo: alice@example.com\nSubject: =?utf-8?q?Ol=C3=A1?= %d\nMessage-ID: <m%d@x>\nDate: Mon, 02 Jan 2023 15:04:05 +0000\n\nHello %d\n"
	multi = `From: Bob <bob@example.org>
To: alice@example.com
Subject: With file
Message-ID: <multi@x>
References: <m1@x>
In-Reply-To: <m1@x>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary=B

--B
Content-Type: multipart/alternative; boundary=A

--A
Content-Type: text/plain; charset=iso-8859-1
Content-Transfer-Encoding: quoted-printable

Ol=E1
--A
Content-Type: text/html

<p>html version</p>
--A--
--B
Content-Type: application/pdf; name="r.pdf"
Content-Disposition: attachment; filename="r.pdf"
Content-Transfer-Encoding: base64

aGVsbG8=
--B--
`
)

func setup(t *testing.T, o testmail.Options) (*testmail.Server, *Pool, *Box) {
	t.Helper()
	s := testmail.Start(t, o)
	u := s.AddUser(t, alice, pass)
	for i := 1; i <= 5; i++ {
		testmail.Deliver(t, u, "INBOX", fmt.Sprintf(plain, i, i, i))
	}
	testmail.Deliver(t, u, "INBOX", multi)
	testmail.Deliver(t, u, "Sent", "From: alice@example.com\nTo: bob@example.org\nSubject: Re: hi\nMessage-ID: <s1@x>\nReferences: <m1@x>\nDate: Mon, 02 Jan 2023 16:00:00 +0000\n\nreply\n", goimap.FlagSeen)
	p := NewPool()
	t.Cleanup(p.Close)
	return s, p, p.Mailbox("grant", s.Config, mail.Account{Address: alice, Password: pass})
}

func search(t *testing.T, b *Box, q mail.Query) *mail.Page {
	t.Helper()
	if q.Folder == "" {
		q.Folder = "INBOX"
	}
	if q.Limit == 0 {
		q.Limit = 50
	}
	p, err := b.Search(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestReading(t *testing.T) {
	_, _, b := setup(t, testmail.Options{})
	ctx := context.Background()

	p := search(t, b, mail.Query{Limit: 4})
	if len(p.Messages) != 4 || p.Total != 6 || !p.More || p.Messages[0].Subject != "With file" || !p.Messages[0].HasAttachments {
		t.Fatalf("first page: %+v", p)
	}
	if p.Messages[1].Subject != "Olá 5" || p.Messages[1].From[0].Email != "bob@example.org" {
		t.Errorf("headers: %+v", p.Messages[1])
	}
	p2 := search(t, b, mail.Query{Limit: 4, After: p.Messages[3].Ref})
	if len(p2.Messages) != 2 || p2.More || p2.Messages[1].Subject != "Olá 1" {
		t.Fatalf("second page: %+v", p2)
	}

	m, err := b.Message(ctx, p.Messages[0].Ref)
	if err != nil {
		t.Fatal(err)
	}
	if m.Body != "html version" || len(m.Attachments) != 1 || m.Attachments[0].Filename != "r.pdf" || m.InReplyTo[0] != "m1@x" {
		t.Errorf("message: %+v", m)
	}
	if again := search(t, b, mail.Query{Limit: 1}); !again.Messages[0].Unread {
		t.Error("reading marked the message as read")
	}
	part, err := b.Part(ctx, p.Messages[0].Ref, m.Attachments[0].PartID, 100)
	if err != nil || string(part.Data) != "hello" {
		t.Errorf("part: %+v %v", part, err)
	}
	if _, err = b.Part(ctx, p.Messages[0].Ref, "9", 100); !errors.Is(err, mail.ErrNoPart) {
		t.Errorf("missing part: %v", err)
	}
	if _, err = b.Part(ctx, p.Messages[0].Ref, m.Attachments[0].PartID, 3); !errors.Is(err, mail.ErrTooLarge) {
		t.Errorf("large part: %v", err)
	}

	th, err := b.Thread(ctx, p.Messages[0].Ref)
	if err != nil || len(th) != 3 {
		t.Fatalf("thread: %+v %v", th, err)
	}
	if th[1].Ref.Folder != "Sent" {
		t.Errorf("Sent folder left out or out of order: %+v", th)
	}

	fs, err := b.Folders(ctx)
	if err != nil {
		t.Fatal(err)
	}
	roles := map[string]mail.Role{}
	for _, f := range fs {
		roles[f.Name] = f.Role
	}
	if roles["INBOX"] != mail.RoleInbox || roles["Sent"] != mail.RoleSent || roles["Trash"] != mail.RoleTrash || roles["Work"] != "" {
		t.Errorf("roles: %v", roles)
	}
}

func TestStaleAndMissing(t *testing.T) {
	_, _, b := setup(t, testmail.Options{})
	ref := search(t, b, mail.Query{}).Messages[0].Ref
	bad := ref
	bad.UIDValidity++
	if _, err := b.Message(context.Background(), bad); !errors.Is(err, mail.ErrStale) {
		t.Errorf("changed UIDVALIDITY: %v", err)
	}
	bad = ref
	bad.UID = 9999
	if _, err := b.Message(context.Background(), bad); !errors.Is(err, mail.ErrNotFound) {
		t.Errorf("missing message: %v", err)
	}
	if _, err := b.Search(context.Background(), mail.Query{Folder: "Nope", Limit: 1}); !errors.Is(err, mail.ErrNoFolder) {
		t.Errorf("missing folder: %v", err)
	}
}

func TestMovingNeverLosesMail(t *testing.T) {
	for name, o := range map[string]testmail.Options{"move": {}, "uidplus only": {NoMove: true}} {
		t.Run(name, func(t *testing.T) {
			_, _, b := setup(t, o)
			ctx := context.Background()
			refs := search(t, b, mail.Query{}).Messages
			// Another client flagged a message as deleted. It must survive.
			if err := b.flagDeleted(refs[5].Ref); err != nil {
				t.Fatal(err)
			}
			if n, err := b.Trash(ctx, []mail.Ref{refs[0].Ref, refs[1].Ref}); err != nil || n != 2 {
				t.Fatalf("trash: %d %v", n, err)
			}
			if got := search(t, b, mail.Query{}).Total; got != 4 {
				t.Errorf("inbox holds %d messages, want 4", got)
			}
			if got := search(t, b, mail.Query{Folder: "Trash"}).Total; got != 2 {
				t.Errorf("trash holds %d messages, want 2", got)
			}
			if _, err := b.Move(ctx, []mail.Ref{refs[2].Ref}, "Nope"); !errors.Is(err, mail.ErrNoFolder) {
				t.Errorf("move to a missing folder: %v", err)
			}
		})
	}
	t.Run("neither", func(t *testing.T) {
		_, _, b := setup(t, testmail.Options{NoMove: true, NoUIDPlus: true})
		ref := search(t, b, mail.Query{}).Messages[0].Ref
		if _, err := b.Trash(context.Background(), []mail.Ref{ref}); !errors.Is(err, mail.ErrNotSupported) {
			t.Errorf("unsafe move was tried: %v", err)
		}
		if got := search(t, b, mail.Query{}).Total; got != 6 {
			t.Errorf("inbox holds %d messages, want 6", got)
		}
	})
}

func TestDraftsAndFlags(t *testing.T) {
	for name, o := range map[string]testmail.Options{"uidplus": {}, "no uidplus": {NoUIDPlus: true}} {
		t.Run(name, func(t *testing.T) {
			_, _, b := setup(t, o)
			ctx := context.Background()
			raw := []byte("From: alice@example.com\r\nSubject: d\r\nMessage-ID: <draft1@x>\r\n\r\nbody\r\n")
			ref, err := b.SaveDraft(ctx, raw)
			if err != nil || ref.Folder != "Drafts" {
				t.Fatalf("%+v %v", ref, err)
			}
			got, err := b.Raw(ctx, ref, 1<<20)
			if err != nil || string(got) != string(raw) {
				t.Errorf("raw: %q %v", got, err)
			}
			if found, err := b.FindDraft(ctx, "draft1@x"); err != nil || found != ref {
				t.Errorf("find: %+v %v", found, err)
			}
		})
	}
	_, _, b := setup(t, testmail.Options{})
	ref := search(t, b, mail.Query{}).Messages[0].Ref
	yes := true
	if n, err := b.SetFlags(context.Background(), []mail.Ref{ref}, &yes, &yes); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if m := search(t, b, mail.Query{}).Messages[0]; m.Unread || !m.Starred {
		t.Errorf("flags not set: %+v", m)
	}
}

func TestLoginErrors(t *testing.T) {
	s, p, _ := setup(t, testmail.Options{})
	ctx := context.Background()
	if err := Login(ctx, s.Config, mail.Account{Address: alice, Password: "wrong"}); !errors.Is(err, mail.ErrAuth) {
		t.Errorf("wrong password: %v", err)
	}
	s.SetOutage(true)
	err := Login(ctx, s.Config, mail.Account{Address: alice, Password: pass})
	if !errors.Is(err, mail.ErrUnavailable) {
		t.Errorf("outage looked like a wrong password: %v", err)
	}
	if strings.Contains(err.Error(), "internal") {
		t.Errorf("error shows the server's own text: %v", err)
	}
	s.SetOutage(false)
	untrusted := *s.Config
	untrusted.CAFile = ""
	c := &config.Server{IMAPHost: untrusted.IMAPHost, IMAPPort: untrusted.IMAPPort, IMAPTLS: "implicit", SMTPHost: "x"}
	if _, err := p.Mailbox("other", c, mail.Account{Address: alice, Password: pass}).Folders(ctx); !errors.Is(err, mail.ErrUnavailable) {
		t.Errorf("untrusted certificate accepted: %v", err)
	}
}

func TestPool(t *testing.T) {
	s, p, b := setup(t, testmail.Options{})
	ctx := context.Background()
	var wg sync.WaitGroup
	errs := make(chan error, 40)
	for g := range 5 {
		box := p.Mailbox(fmt.Sprint("g", g), s.Config, b.acct)
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := box.Search(ctx, mail.Query{Folder: "INBOX", Limit: 3})
				errs <- err
			}()
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	if n := p.Open(); n > PerMailbox || n == 0 {
		t.Errorf("%d connections, limit is %d", n, PerMailbox)
	}

	// A lost connection is replaced without the caller noticing.
	search(t, b, mail.Query{})
	s.DropConnections()
	time.Sleep(20 * time.Millisecond)
	search(t, b, mail.Query{})

	p.CloseKey("grant")
	for g := range 5 {
		p.CloseKey(fmt.Sprint("g", g))
	}
	if n := p.Open(); n != 0 {
		t.Errorf("%d connections counted after closing all", n)
	}
	for i := 0; s.Open() > 0; i++ {
		if i > 100 {
			t.Fatalf("server still has %d connections", s.Open())
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Idle connections close by themselves.
	search(t, b, mail.Query{})
	p.reapAt(time.Now().Add(idleTimeout + time.Second))
	if n := p.Open(); n != 0 {
		t.Errorf("%d idle connections kept", n)
	}
}

func TestPoolChecksPassword(t *testing.T) {
	s, p, b := setup(t, testmail.Options{})
	search(t, b, mail.Query{})
	other := p.Mailbox("grant", s.Config, mail.Account{Address: alice, Password: "wrong"})
	if _, err := other.Folders(context.Background()); !errors.Is(err, mail.ErrAuth) {
		t.Errorf("a connection was reused for a different password: %v", err)
	}
	search(t, b, mail.Query{})
	p.mu.Lock()
	defer p.mu.Unlock()
	if g := p.groups["grant"]; g == nil || strings.Contains(fmt.Sprintf("%+v", *g), b.acct.Password) {
		t.Error("the pool keeps the password")
	}
}
