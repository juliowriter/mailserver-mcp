package check

import (
	"strings"
	"testing"

	"github.com/juliowriter/mailserver-mcp/internal/mail"
	"github.com/juliowriter/mailserver-mcp/internal/testmail"
)

func TestRefusedLoginAdvice(t *testing.T) {
	s := testmail.Start(t, testmail.Options{})
	s.AddUser(t, "a@example.com", "right")
	failed := 0
	for _, r := range Server(t.Context(), s.Config, &mail.Account{Address: "a@example.com", Password: "wrong", Server: s.Config}) {
		if r.Level != Fail {
			continue
		}
		failed++
		if !strings.Contains(r.Fix, "app password") || strings.Contains(r.Fix, "465") {
			t.Errorf("%s: %s", r.Name, r.Fix)
		}
	}
	if failed != 2 {
		t.Errorf("%d failures, want IMAP and SMTP", failed)
	}
}
