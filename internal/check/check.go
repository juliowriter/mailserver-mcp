// Package check tests a mail server the way the gateway will use it and
// explains what is wrong in terms an admin can act on.
package check

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"time"

	"github.com/juliowriter/mailserver-mcp/internal/config"
	"github.com/juliowriter/mailserver-mcp/internal/mail"
	"github.com/juliowriter/mailserver-mcp/internal/mail/imap"
	"github.com/juliowriter/mailserver-mcp/internal/mail/smtp"
)

// Level says how serious a result is.
type Level string

// Levels.
const (
	OK   Level = "ok"
	Warn Level = "warning"
	Fail Level = "failed"
)

// Result is one finding.
type Result struct {
	Name    string
	Level   Level
	Detail  string
	Fix     string
	Latency time.Duration
	Expires time.Time // certificate expiry, for TLS results
}

// loginFix is the advice after a refused login.
const loginFix = "Check the address and password. Many providers refuse the webmail password here and want an app password, which you create in their mail settings. Some servers want only the part before the @ as login name."

// Server runs every test for one mail server. With an account it also logs in
// and looks at the capabilities offered after login.
func Server(ctx context.Context, s *config.Server, acct *mail.Account) []Result {
	var out []Result
	for _, h := range slices.Compact([]string{s.IMAPHost, s.SMTPHost}) {
		out = append(out, dns(ctx, h))
	}
	out = append(out, imapTLS(ctx, s))
	r := timed("IMAP", func() (string, error) {
		caps, err := imap.Capabilities(ctx, s, acct)
		if err != nil {
			return "", err
		}
		if acct != nil {
			out = append(out, capabilities(caps)...)
			return "login accepted", nil
		}
		return "server answers; no login tested", nil
	})
	if r.Level == Fail && errors.Is(r.err, mail.ErrAuth) {
		r.Fix = loginFix
	} else if r.Level == Fail {
		r.Fix = fmt.Sprintf("Check that %s answers IMAP on port %d with imap_tls = %q, and that a firewall doesn't block this machine.", s.IMAPHost, s.IMAPPort, s.IMAPTLS)
	}
	out = append(out, r.Result)

	send := &smtp.Sender{Server: s}
	if acct != nil {
		send.Account = *acct
	}
	r = timed("SMTP", func() (string, error) {
		if err := send.Check(ctx); err != nil {
			return "", err
		}
		n, err := send.MaxSize(ctx)
		if err != nil || n == 0 {
			return "server answers", err
		}
		return fmt.Sprintf("server answers; messages up to %.1f MB", float64(n)/1e6), nil
	})
	if r.Level == Fail && errors.Is(r.err, mail.ErrAuth) {
		r.Fix = loginFix
	} else if r.Level == Fail {
		r.Fix = fmt.Sprintf("Check that %s answers on port %d with smtp_tls = %q. Many hosting providers block outgoing 465 and 587; ask yours to open them.", s.SMTPHost, s.SMTPPort, s.SMTPTLS)
	}
	return append(out, r.Result)
}

type timedResult struct {
	Result
	err error
}

func timed(name string, fn func() (string, error)) timedResult {
	start := time.Now()
	detail, err := fn()
	r := timedResult{Result{Name: name, Level: OK, Detail: detail, Latency: time.Since(start)}, err}
	if err != nil {
		r.Level, r.Detail = Fail, explain(err)
	}
	return r
}

// explain shows the underlying error. Only admins see it.
func explain(err error) string {
	var me *mail.Error
	if errors.As(err, &me) {
		if c := errors.Unwrap(me); c != nil {
			return c.Error()
		}
	}
	return err.Error()
}

func dns(ctx context.Context, host string) Result {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	start := time.Now()
	ips, err := net.DefaultResolver.LookupHost(ctx, host)
	r := Result{Name: "DNS " + host, Level: OK, Latency: time.Since(start)}
	if err != nil {
		r.Level, r.Detail, r.Fix = Fail, err.Error(), "Check the host name in the config and this machine's DNS."
		return r
	}
	r.Detail = fmt.Sprint(ips)
	return r
}

func imapTLS(ctx context.Context, s *config.Server) Result {
	r := Result{Name: "Certificate " + s.IMAPHost, Level: OK}
	if s.IMAPTLS != "implicit" {
		r.Detail = "checked during the IMAP test (STARTTLS)"
		return r
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	start := time.Now()
	c, err := (&tls.Dialer{Config: s.TLS(s.IMAPHost)}).DialContext(ctx, "tcp", net.JoinHostPort(s.IMAPHost, strconv.Itoa(s.IMAPPort)))
	r.Latency = time.Since(start)
	if err != nil {
		r.Level, r.Detail = Fail, err.Error()
		var unknown x509.UnknownAuthorityError
		var name x509.HostnameError
		var invalid x509.CertificateInvalidError
		switch {
		case errors.As(err, &unknown):
			r.Fix = "The certificate isn't from a public authority, or the server doesn't send its chain. For a private one, set ca_file."
		case errors.As(err, &name):
			r.Fix = "Use the host name the certificate was issued for."
		case errors.As(err, &invalid):
			r.Fix = "The certificate has expired or is not valid yet. Renew it and reload the mail server."
		default:
			r.Fix = "The connection failed before the certificate could be checked. See the IMAP result."
		}
		return r
	}
	defer c.Close()
	if tc, ok := c.(*tls.Conn); ok {
		r.Expires = tc.ConnectionState().PeerCertificates[0].NotAfter
		left := time.Until(r.Expires)
		r.Detail = fmt.Sprintf("valid until %s", r.Expires.Format(time.DateOnly))
		if left < 14*24*time.Hour {
			r.Level, r.Fix = Warn, "Renew the certificate soon, and reload the mail server afterwards."
		}
	}
	return r
}

func capabilities(caps []string) []Result {
	has := func(c string) bool { return slices.Contains(caps, c) || slices.Contains(caps, "IMAP4rev2") }
	var out []Result
	switch {
	case has("MOVE"):
		out = append(out, Result{Name: "Moving messages", Level: OK, Detail: "MOVE"})
	case has("UIDPLUS"):
		out = append(out, Result{Name: "Moving messages", Level: OK, Detail: "UIDPLUS (copy, then remove the original)"})
	default:
		out = append(out, Result{Name: "Moving messages", Level: Warn, Detail: "the server offers neither MOVE nor UIDPLUS",
			Fix: "Agents can read and draft, but moving mail, trashing it and changing drafts will not work safely, so those are refused."})
	}
	if has("SPECIAL-USE") {
		out = append(out, Result{Name: "Special folders", Level: OK, Detail: "SPECIAL-USE"})
	} else {
		out = append(out, Result{Name: "Special folders", Level: Warn, Detail: "the server doesn't mark Sent, Drafts and Trash",
			Fix: "Common names are tried. If yours differ, set them under [server.folders]."})
	}
	return out
}
