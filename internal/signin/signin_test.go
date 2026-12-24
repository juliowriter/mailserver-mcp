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

// Strangers must not be able to lock out someone who signed in before.
func TestKnownNetworkIsNotLockedOut(t *testing.T) {
	s, _ := service(t, nil)
	right := func(_ context.Context, _ *config.Server, a mail.Account) error {
		if a.Password == "right" {
			return nil
		}
		return mail.ErrAuth
	}
	s.Check = right
	const alice, mallory = "alice@example.com", "mallory@example.com"
	home, evil := ip(1), ip(2)
	for _, a := range []struct {
		ip   netip.Addr
		mail string
	}{{home, alice}, {evil, mallory}} {
		if _, err := s.SignIn(t.Context(), a.ip, a.mail, "right"); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 200 { // both the mailbox and the server limit
		_, _ = s.SignIn(t.Context(), ip(100+i), alice, "x")
		_, _ = s.SignIn(t.Context(), ip(400+i), fmt.Sprintf("u%d@example.com", i), "x")
	}
	if _, err := s.SignIn(t.Context(), home, alice, "right"); err != nil {
		t.Errorf("a known user is locked out: %v", err)
	}
	// Being known for one mailbox is no help with another one.
	if _, err := s.SignIn(t.Context(), evil, alice, "right"); !errors.Is(err, ErrTooMany) {
		t.Errorf("a known network skipped the limit of another mailbox: %v", err)
	}
	if _, err := s.SignIn(t.Context(), evil, "bob@example.com", "right"); !errors.Is(err, ErrTooMany) {
		t.Errorf("a known network skipped the server limit: %v", err)
	}
	// A known network can't guess without end either.
	var err error
	for range 6 {
		_, err = s.SignIn(t.Context(), home, alice, "x")
	}
	if !errors.Is(err, ErrTooMany) {
		t.Errorf("a known network has no limit: %v", err)
	}
}

func TestKnownNetworkIsForgotten(t *testing.T) {
	s, _ := service(t, nil)
	s.remember("a")
	s.known["a"] = time.Now().Add(-knownFor)
	if s.isKnown("a") {
		t.Error("known after the time is over")
	}
	s.remember("b")
	if len(s.known) != 1 {
		t.Error("old entries stay in memory")
	}
}
