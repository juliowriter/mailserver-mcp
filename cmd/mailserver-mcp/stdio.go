package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/juliowriter/mailserver-mcp/internal/config"
	"github.com/juliowriter/mailserver-mcp/internal/mail"
	"github.com/juliowriter/mailserver-mcp/internal/mail/imap"
	"github.com/juliowriter/mailserver-mcp/internal/mail/smtp"
	"github.com/juliowriter/mailserver-mcp/internal/mcpserver"
	"github.com/juliowriter/mailserver-mcp/internal/policy"
	"github.com/juliowriter/mailserver-mcp/internal/providers"
)

const envHelp = `Settings come from the environment:

  MAILSERVER_MCP_EMAIL       your address (required)
  MAILSERVER_MCP_PASSWORD    your mailbox password (required)
  MAILSERVER_MCP_PROVIDER    a name from "mailserver-mcp providers"; fills in the rest
  MAILSERVER_MCP_IMAP_HOST   mail server (required without PROVIDER)
  MAILSERVER_MCP_IMAP_PORT   993 by default
  MAILSERVER_MCP_IMAP_TLS    implicit (default) or starttls
  MAILSERVER_MCP_SMTP_HOST   same as IMAP by default
  MAILSERVER_MCP_SMTP_PORT   465 by default
  MAILSERVER_MCP_SMTP_TLS    implicit, or starttls (default on port 587)
  MAILSERVER_MCP_CA_FILE     certificate of a private authority
  MAILSERVER_MCP_SCOPES      what the agent may do: "mail.read mail.draft" by default.
                             mail.organize adds moving and marking. Sending needs
                             the HTTP service, where you can approve each message.
`

func env(name string) string { return os.Getenv("MAILSERVER_MCP_" + name) }

// envAccount reads the mailbox settings used by stdio and check.
func envAccount() (*config.Server, mail.Account, error) {
	acct := mail.Account{Address: strings.TrimSpace(env("EMAIL")), Password: env("PASSWORD")}
	s := &config.Server{Domains: []string{"*"}, IMAPHost: env("IMAP_HOST"), IMAPTLS: env("IMAP_TLS"), SMTPHost: env("SMTP_HOST"), SMTPTLS: env("SMTP_TLS"), CAFile: env("CA_FILE")}
	if id := env("PROVIDER"); id != "" {
		p, ok := providers.Get(id)
		if !ok {
			return nil, acct, fmt.Errorf("unknown provider %q; see: mailserver-mcp providers", id)
		}
		// A variable that is set wins, together with the defaults for it.
		if s.IMAPHost == "" && env("IMAP_PORT") == "" && s.IMAPTLS == "" {
			s.IMAPPort, s.IMAPTLS = p.IMAPPort, p.IMAPTLS
		}
		if s.SMTPHost == "" && env("SMTP_PORT") == "" && s.SMTPTLS == "" {
			s.SMTPPort, s.SMTPTLS = p.SMTPPort, p.SMTPTLS
		}
		if s.SMTPHost == "" {
			s.SMTPHost = p.SMTPHost
		}
		if s.IMAPHost == "" {
			s.IMAPHost = p.IMAPHost
		}
		if p.UsernameFormat == config.UserLocal {
			_, d, _ := strings.Cut(acct.Address, "@")
			s.UsernameFormat, s.Domains = p.UsernameFormat, []string{d}
		}
	}
	if s.SMTPHost == "" {
		s.SMTPHost = s.IMAPHost
	}
	for _, p := range []struct {
		name string
		to   *int
	}{{"IMAP_PORT", &s.IMAPPort}, {"SMTP_PORT", &s.SMTPPort}} {
		if v := env(p.name); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil {
				return nil, acct, fmt.Errorf("MAILSERVER_MCP_%s must be a number", p.name)
			}
			*p.to = n
		}
	}
	if s.IMAPHost == "" {
		return nil, acct, errors.New("set MAILSERVER_MCP_IMAP_HOST or MAILSERVER_MCP_PROVIDER")
	}
	acct.Server = s
	return s, acct, s.Validate()
}

// localKey returns a key that signs message IDs and drafts for one person. It
// is not derived from the password, because agents see the signatures.
func localKey() []byte {
	key := make([]byte, 32)
	dir, err := os.UserConfigDir()
	if err == nil {
		p := filepath.Join(dir, "mailserver-mcp", "key")
		if b, err := os.ReadFile(p); err == nil && len(b) == 32 {
			return b
		}
		_, _ = rand.Read(key)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err == nil {
			_ = os.WriteFile(p, key, 0o600)
		}
		return key
	}
	_, _ = rand.Read(key)
	return key
}

func runStdio(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("stdio", flag.ExitOnError)
	fs.Usage = func() { fmt.Fprintf(os.Stderr, "Usage: mailserver-mcp stdio\n\n%s", envHelp) }
	_ = fs.Parse(args)
	srv, acct, err := envAccount()
	if err != nil {
		return err
	}
	if !strings.Contains(acct.Address, "@") || acct.Password == "" {
		return errors.New("MAILSERVER_MCP_EMAIL and MAILSERVER_MCP_PASSWORD must be set")
	}
	scopes := strings.Fields(env("SCOPES"))
	if len(scopes) == 0 {
		scopes = []string{policy.ScopeRead, policy.ScopeDraft}
	}
	if slices.Contains(scopes, policy.ScopeSend) {
		return errors.New("stdio mode can't send mail; the agent writes drafts and you send them")
	}
	for _, s := range scopes {
		if !slices.Contains(policy.AllScopes, s) {
			return fmt.Errorf("unknown scope %q; use %s", s, strings.Join(policy.AllScopes, " "))
		}
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	pool := imap.NewPool()
	defer pool.Close()
	key := localKey()
	maxSize := sync.OnceValue(func() int64 {
		n, _ := (&smtp.Sender{Server: srv}).MaxSize(ctx)
		return n
	})
	gate := &policy.Gate{
		Rules: policy.Static{Mode: policy.DraftsOnly, Scopes: scopes, MaxRecipients: 10, SendsPerHour: 20},
		Log:   log,
		Open: func(_ context.Context, c policy.Caller) (*policy.Access, error) {
			return &policy.Access{
				Box: pool.Mailbox(c.Grant, srv, acct), IDs: mail.NewIDs(key, acct.Address), MarkKey: key,
				Address: mail.Address{Email: acct.Address}, MaxMessage: func(context.Context) int64 { return maxSize() },
			}, nil
		},
	}
	s, err := mcpserver.New(ctx, gate, policy.Caller{Grant: "stdio", Mailbox: acct.Address, ClientName: "stdio", Scopes: scopes}, version)
	if err != nil {
		return err
	}
	if err := s.Run(ctx, &mcp.StdioTransport{}); err != nil && ctx.Err() == nil {
		return err
	}
	return nil
}
