package signin

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/juliowriter/mailserver-mcp/internal/config"
	"github.com/juliowriter/mailserver-mcp/internal/mail"
	"github.com/juliowriter/mailserver-mcp/internal/servers"
)

func service(t *testing.T, answer error) (*Service, *int) {
	t.Helper()
	c := config.Server{Domains: []string{"example.com"}, IMAPHost: "m", SMTPHost: "m"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	n := new(int)
	s := New(servers.New([]config.Server{c}), slog.New(slog.NewTextHandler(io.Discard, nil)), func(context.Context, *config.Server, mail.Account) error { *n++; return answer })
	s.Least = 0
	return s, n
}

func ip(i int) netip.Addr { return netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}) }

// Someone who tries many mailboxes from many addresses must not get the
// gateway blocked by the provider.
func TestManyMailboxesFromManyAddresses(t *testing.T) {
	s, n := service(t, mail.ErrAuth)
	var err error
	for i := range 60 {
		_, err = s.SignIn(t.Context(), ip(i), fmt.Sprintf("u%d@example.com", i), "x")
	}
	if *n != 50 || !errors.Is(err, ErrTooMany) {
		t.Errorf("%d logins, last error %v", *n, err)
	}
	s, n = service(t, nil)
	for i := range 60 {
		if _, err := s.SignIn(t.Context(), ip(i), fmt.Sprintf("u%d@example.com", i), "x"); err != nil {
			t.Fatalf("good sign-in %d refused: %v", *n, err)
		}
	}
}

func TestRefusalsTakeAsLong(t *testing.T) {
	s, n := service(t, mail.ErrAuth)
	s.Least = 80 * time.Millisecond
	for _, a := range []string{"a@example.com", "a@elsewhere.org"} {
		start := time.Now()
		if _, err := s.SignIn(t.Context(), ip(1), a, "x"); !errors.Is(err, ErrWrong) {
			t.Error(err)
		}
		if d := time.Since(start); d < s.Least {
			t.Errorf("%s refused after %s", a, d)
		}
	}
	if *n != 1 {
		t.Errorf("%d logins", *n)
	}
}
