package smtp

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/juliowriter/mailserver-mcp/internal/mail"
	"github.com/juliowriter/mailserver-mcp/internal/testmail"
)

func TestSend(t *testing.T) {
	s := testmail.Start(t, testmail.Options{MaxSize: 500})
	s.AddUser(t, "alice@example.com", "pw")
	ctx := context.Background()
	ok := &Sender{Server: s.Config, Account: mail.Account{Address: "alice@example.com", Password: "pw"}}
	const msg = "Subject: hi\r\n\r\n.dot\r\n"

	if n, err := ok.MaxSize(ctx); err != nil || n != 500 {
		t.Errorf("max size: %d %v", n, err)
	}
	if err := ok.Send(ctx, "alice@example.com", []string{"b@x.org", "c@x.org"}, []byte(msg)); err != nil {
		t.Fatal(err)
	}
	if got := s.Sent(); len(got) != 1 || len(got[0].To) != 2 || !strings.Contains(string(got[0].Data), "\n.dot") {
		t.Errorf("sent: %+v", got)
	}
	bad := &Sender{Server: s.Config, Account: mail.Account{Address: "alice@example.com", Password: "no"}}
	for name, c := range map[string]struct {
		s    *Sender
		to   string
		body string
		want error
	}{
		"password":  {bad, "b@x.org", msg, mail.ErrAuth},
		"recipient": {ok, "reject@x.org", msg, mail.ErrBadRecipient},
		"content":   {ok, "b@x.org", "Subject: refuse me\r\n\r\n", mail.ErrRejected},
		"size":      {ok, "b@x.org", msg + strings.Repeat("x", 600), mail.ErrTooLarge},
	} {
		err := c.s.Send(ctx, "alice@example.com", []string{c.to}, []byte(c.body))
		if !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		} else if strings.Contains(err.Error(), "internal") {
			t.Errorf("%s: error shows the server's own text", name)
		}
	}
	if len(s.Sent()) != 1 {
		t.Error("a refused message was sent")
	}
}
