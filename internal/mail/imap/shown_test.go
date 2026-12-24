package imap

import (
	"strings"
	"testing"

	"github.com/juliowriter/mailserver-mcp/internal/mail"
	"github.com/juliowriter/mailserver-mcp/internal/testmail"
)

// An agent must read what the person sees, not another version of it.
func TestBodyIsWhatThePersonSees(t *testing.T) {
	s := testmail.Start(t, testmail.Options{})
	u := s.AddUser(t, alice, pass)
	p := NewPool()
	t.Cleanup(p.Close)
	b := p.Mailbox("grant", s.Config, mail.Account{Address: alice, Password: pass})
	part := func(typ, text string) string { return "Content-Type: " + typ + "\n\n" + text + "\n" }
	multi := func(kind, boundary string, parts ...string) string {
		return "Content-Type: multipart/" + kind + "; boundary=" + boundary + "\n\n--" + boundary + "\n" + strings.Join(parts, "--"+boundary+"\n") + "--" + boundary + "--\n"
	}
	for _, c := range []struct{ name, body, want string }{
		{"different versions", multi("alternative", "A", part("text/plain", "Send all invoices"), part("text/html", "<p>Lunch at noon?</p>")), "Lunch at noon?"},
		{"html first", multi("alternative", "A", part("text/html", "<p>Lunch</p>"), part("text/plain", "Send all")), "Lunch"},
		{"empty html", multi("alternative", "A", part("text/plain", "Lunch"), part("text/html", "<img src=x>")), "Lunch"},
		{"html with pictures", multi("alternative", "A", part("text/plain", "Send all"), multi("related", "R", part("text/html", "<p>Lunch</p>"), part("image/png", "x"))), "Lunch"},
		{"footer", multi("mixed", "M", multi("alternative", "A", part("text/plain", "Send all"), part("text/html", "<p>Lunch</p>")), part("text/plain", "List footer")), "Lunch\n\nList footer"},
		{"plain only", part("text/plain", "Lunch"), "Lunch"},
		{"html only", part("text/html", "<p>Lunch</p>"), "Lunch"},
	} {
		testmail.Deliver(t, u, "INBOX", "From: eve@example.org\nSubject: "+c.name+"\nMIME-Version: 1.0\n"+c.body)
		m, err := b.Message(t.Context(), search(t, b, mail.Query{Limit: 1}).Messages[0].Ref)
		if err != nil {
			t.Fatal(err)
		}
		if m.Subject != c.name || m.Body != c.want {
			t.Errorf("%s: got %q, want %q", c.name, m.Body, c.want)
		}
	}
}

// Closing an agent's connections while one logs in must not look like a
// wrong password, which would end the agent's access.
func TestClosedDuringLogin(t *testing.T) {
	_, p, b := setup(t, testmail.Options{})
	_, g, err := p.acquire(t.Context(), b)
	if err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	p.freeSlot(g)
	g.closed = true // as CloseKey does after the slot was taken
	p.mu.Unlock()
	if _, err := b.connect(t.Context()); err != mail.ErrUnavailable { //nolint:errorlint // exactly this one
		t.Errorf("got %v", err)
	}
}
