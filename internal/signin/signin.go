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
	"sync"
	"time"

	"golang.org/x/net/idna"

	"github.com/juliowriter/mailserver-mcp/internal/config"
	"github.com/juliowriter/mailserver-mcp/internal/mail"
	"github.com/juliowriter/mailserver-mcp/internal/servers"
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
	Servers *servers.Registry
	Log     *slog.Logger
	// Check tests a password with the mail server.
	Check func(ctx context.Context, s *config.Server, a mail.Account) error

	// Least is how long a refused sign-in takes. Without it, a quick answer
	// would show that an address isn't served here.
	Least time.Duration

	byIP, byAccount, byServer, byKnown *web.Limiter

	mu    sync.Mutex
	known map[string]time.Time // network and mailbox pairs, by last good sign-in
}

// knownFor is how long a network stays known for a mailbox. Only in memory.
const knownFor = 30 * 24 * time.Hour

func (s *Service) isKnown(pair string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	at, ok := s.known[pair]
	return ok && time.Since(at) < knownFor
}

func (s *Service) remember(pair string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.known == nil {
		s.known = map[string]time.Time{}
	}
	for k, at := range s.known {
		if time.Since(at) >= knownFor {
			delete(s.known, k)
		}
	}
	s.known[pair] = time.Now()
}

// New returns a service with the default limits.
func New(r *servers.Registry, log *slog.Logger, check func(context.Context, *config.Server, mail.Account) error) *Service {
	limit := func(n int) *web.Limiter { return &web.Limiter{Max: n, Window: 15 * time.Minute} }
	return &Service{Servers: r, Log: log, Check: check, Least: 2 * time.Second, byIP: limit(10), byAccount: limit(5), byServer: limit(50), byKnown: limit(5)}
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
// them, so guessing here can't get the gateway itself banned. The limit for
// each server stops someone who tries many mailboxes from many addresses;
// agents that are already connected don't count and keep working.
//
// Strangers could use up the limits of a mailbox and a server to lock people
// out. So someone who signed in to a mailbox before from the same network has a
// limit of their own for that mailbox. It never applies to other mailboxes.
func (s *Service) SignIn(ctx context.Context, ip netip.Addr, address, password string) (mail.Account, error) {
	start := time.Now()
	acct, err := s.signIn(ctx, ip, address, password)
	if errors.Is(err, ErrWrong) {
		select {
		case <-time.After(s.Least - time.Since(start)):
		case <-ctx.Done():
		}
	}
	return acct, err
}

func (s *Service) signIn(ctx context.Context, ip netip.Addr, address, password string) (mail.Account, error) {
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
	pair := ipKey + " " + accountKey
	trusted := ok && s.isKnown(pair)
	account := s.byAccount
	if trusted {
		account, accountKey = s.byKnown, pair
	}
	if ok && !account.Take(accountKey) {
		s.fail(ctx, ip, mailbox, "too many attempts for this mailbox")
		return mail.Account{}, ErrTooMany
	}
	srv, served := s.Servers.For(mailbox)
	if !ok || !served || srv.Disabled || password == "" || len(password) > 1024 || strings.ContainsRune(password, 0) {
		s.fail(ctx, ip, mailbox, "not a mailbox served here")
		return mail.Account{}, ErrWrong
	}
	serverKey := srv.Fingerprint()
	if !trusted && !s.byServer.Take(serverKey) {
		s.fail(ctx, ip, mailbox, "too many attempts for this mail server")
		return mail.Account{}, ErrTooMany
	}
	acct := mail.Account{Address: mailbox, Password: password, Server: srv}
	if err := s.Check(ctx, srv, acct); err != nil {
		if errors.Is(err, mail.ErrAuth) {
			s.fail(ctx, ip, mailbox, "wrong password")
			return mail.Account{}, ErrWrong
		}
		s.byIP.Undo(ipKey)
		account.Undo(accountKey)
		if !trusted {
			s.byServer.Undo(serverKey)
		}
		s.Log.ErrorContext(ctx, "mail server unavailable during sign-in", "error", err, "cause", errors.Unwrap(err))
		return mail.Account{}, ErrDown
	}
	s.byIP.Undo(ipKey)
	account.Reset(accountKey)
	if !trusted {
		s.byServer.Undo(serverKey)
	}
	s.remember(pair)
	return acct, nil
}

// fail writes the line that the fail2ban filter matches.
func (s *Service) fail(ctx context.Context, ip netip.Addr, mailbox, why string) {
	s.Log.WarnContext(ctx, "login failed", "ip", ip.String(), "mailbox", mailbox, "reason", why)
}
