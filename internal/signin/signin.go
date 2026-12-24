// Package signin checks mailbox passwords against the mail server and slows
// down anyone who is guessing.
package signin

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"golang.org/x/net/idna"

	"github.com/juliowriter/mailserver-mcp/internal/config"
	"github.com/juliowriter/mailserver-mcp/internal/mail"
	"github.com/juliowriter/mailserver-mcp/internal/web"
)

// Errors with text for the person signing in.
var (
	ErrWrong   = errors.New("That address and password didn't work.")                                 //nolint:staticcheck // shown on a page
	ErrTooMany = errors.New("Too many attempts. Wait 15 minutes and try again.")                      //nolint:staticcheck // same
	ErrDown    = errors.New("The mail server isn't answering right now. Try again in a few minutes.") //nolint:staticcheck // same
)

// Service signs people in.
type Service struct {
	Config *config.Config
	Log    *slog.Logger
	// Check tests a password with the mail server.
	Check func(ctx context.Context, s *config.Server, a mail.Account) error
	// Blocked reports whether the admin blocked a mailbox. Optional.
	Blocked func(ctx context.Context, mailbox string) bool

	byIP, byAccount *web.Limiter
}

// New returns a service with the default limits.
func New(c *config.Config, log *slog.Logger, check func(context.Context, *config.Server, mail.Account) error) *Service {
	return &Service{Config: c, Log: log, Check: check,
		byIP: &web.Limiter{Max: 10, Window: 15 * time.Minute}, byAccount: &web.Limiter{Max: 20, Window: 15 * time.Minute}}
}

// Some servers give characters such as * and % a meaning inside a login name,
// so only plain ones are accepted.
var local = regexp.MustCompile(`^[a-z0-9._+=&'~#-]{1,64}$`)

// Normalize returns the canonical form of an address, or false.
func Normalize(address string) (string, bool) {
	l, d, ok := strings.Cut(strings.ToLower(strings.TrimSpace(address)), "@")
	if !ok || !local.MatchString(l) {
		return "", false
	}
	d, err := idna.Lookup.ToASCII(d)
	if err != nil || d == "" || len(d) > 253 {
		return "", false
	}
	return l + "@" + d, true
}

// SignIn checks a password. Attempts are counted before the mail server sees
// them, so guessing here can't get the gateway itself banned.
func (s *Service) SignIn(ctx context.Context, ip netip.Addr, address, password string) (mail.Account, error) {
	ipKey := web.IPKey(ip)
	mailbox, ok := Normalize(address)
	accountKey := mailbox
	if !ok {
		accountKey = "invalid"
	}
	if !s.byIP.Take(ipKey) {
		s.fail(ctx, ip, mailbox, "too many attempts from this address")
		return mail.Account{}, ErrTooMany
	}
	if ok && !s.byAccount.Take(accountKey) {
		s.fail(ctx, ip, mailbox, "too many attempts for this mailbox")
		return mail.Account{}, ErrTooMany
	}
	srv, known := s.Config.ServerFor(mailbox)
	if !ok || !known || password == "" || len(password) > 1024 || strings.ContainsRune(password, 0) {
		s.fail(ctx, ip, mailbox, "not a mailbox served here")
		return mail.Account{}, ErrWrong
	}
	acct := mail.Account{Address: mailbox, Password: password}
	if err := s.Check(ctx, srv, acct); err != nil {
		if errors.Is(err, mail.ErrAuth) {
			s.fail(ctx, ip, mailbox, "wrong password")
			return mail.Account{}, ErrWrong
		}
		s.byIP.Undo(ipKey)
		s.byAccount.Undo(accountKey)
		s.Log.ErrorContext(ctx, "mail server unavailable during sign-in", "error", err, "cause", errors.Unwrap(err))
		return mail.Account{}, ErrDown
	}
	s.byIP.Undo(ipKey)
	s.byAccount.Reset(accountKey)
	if s.Blocked != nil && s.Blocked(ctx, mailbox) {
		return mail.Account{}, ErrWrong
	}
	return acct, nil
}

// fail writes the line that the fail2ban filter matches.
func (s *Service) fail(ctx context.Context, ip netip.Addr, mailbox, why string) {
	s.Log.WarnContext(ctx, "login failed", "ip", ip.String(), "mailbox", mailbox, "reason", why)
}
