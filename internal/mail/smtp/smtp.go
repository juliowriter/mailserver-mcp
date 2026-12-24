// Package smtp submits mail with the user's own login, so the server's DKIM
// signing and limits still apply.
package smtp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"crypto/tls"

	"github.com/emersion/go-sasl"
	gosmtp "github.com/emersion/go-smtp"

	"github.com/juliowriter/mailserver-mcp/internal/config"
	"github.com/juliowriter/mailserver-mcp/internal/mail"
)

// Sender submits mail for one account.
type Sender struct {
	Server  *config.Server
	Account mail.Account
	Hello   string // name to greet the server with
}

var _ mail.Sender = (*Sender)(nil)

func (s *Sender) connect(ctx context.Context, login bool) (*gosmtp.Client, func(), error) {
	addr := net.JoinHostPort(s.Server.SMTPHost, strconv.Itoa(s.Server.SMTPPort))
	d := &net.Dialer{Timeout: 10 * time.Second}
	nc, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, mail.ErrUnavailable.With(fmt.Errorf("smtp connect: %w", err))
	}
	stop := context.AfterFunc(ctx, func() { _ = nc.Close() })
	fail := func(err error) (*gosmtp.Client, func(), error) {
		stop()
		_ = nc.Close()
		return nil, nil, err
	}
	conf := s.Server.TLS(s.Server.SMTPHost)
	var c *gosmtp.Client
	if s.Server.SMTPTLS == "starttls" {
		if c, err = gosmtp.NewClientStartTLS(nc, conf); err != nil {
			return fail(mail.ErrUnavailable.With(fmt.Errorf("smtp starttls: %w", err)))
		}
	} else {
		tc := tls.Client(nc, conf)
		if err := tc.HandshakeContext(ctx); err != nil {
			return fail(mail.ErrUnavailable.With(fmt.Errorf("smtp tls: %w", err)))
		}
		c = gosmtp.NewClient(tc)
	}
	if s.Hello != "" && s.Server.SMTPTLS != "starttls" {
		if err := c.Hello(s.Hello); err != nil {
			return fail(mail.ErrUnavailable.With(fmt.Errorf("smtp hello: %w", err)))
		}
	}
	if login {
		if err := c.Auth(sasl.NewPlainClient("", s.Server.Username(s.Account.Address), s.Account.Password)); err != nil {
			var se *gosmtp.SMTPError
			if errors.As(err, &se) && se.Code == 535 {
				return fail(mail.ErrAuth.With(err))
			}
			return fail(mail.ErrUnavailable.With(fmt.Errorf("smtp login: %w", err)))
		}
	}
	return c, func() { stop(); _ = c.Close() }, nil
}

// SavesSent reports whether the gateway must copy sent mail to Sent.
func (s *Sender) SavesSent() bool { return s.Server.SavesSent() }

// MaxSize asks the server for its message size limit.
func (s *Sender) MaxSize(ctx context.Context) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	c, done, err := s.connect(ctx, false)
	if err != nil {
		return 0, err
	}
	defer done()
	n, _ := c.MaxMessageSize()
	_ = c.Quit()
	return int64(n), nil
}

// Check connects and, with a password, logs in.
func (s *Sender) Check(ctx context.Context) error {
	c, done, err := s.connect(ctx, s.Account.Password != "")
	if err != nil {
		return err
	}
	defer done()
	return c.Quit()
}

// Send submits one message. It never retries.
func (s *Sender) Send(ctx context.Context, from string, to []string, raw []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	c, done, err := s.connect(ctx, true)
	if err != nil {
		return err
	}
	defer done()
	if limit, ok := c.MaxMessageSize(); ok && limit > 0 && len(raw) > limit {
		return mail.ErrTooLarge
	}
	if err := c.Mail(from, nil); err != nil {
		return refused(err, mail.ErrRejected)
	}
	for _, r := range to {
		if err := c.Rcpt(r, nil); err != nil {
			return refused(err, mail.ErrBadRecipient)
		}
	}
	w, err := c.Data()
	if err != nil {
		return refused(err, mail.ErrRejected)
	}
	if _, err := w.Write(raw); err != nil {
		// Without the closing dot the server discards what it received.
		return mail.ErrUnavailable.With(err)
	}
	if err := w.Close(); err != nil {
		var se *gosmtp.SMTPError
		if errors.As(err, &se) {
			return mail.ErrRejected.With(err)
		}
		return mail.ErrSendUncertain.With(err)
	}
	_ = c.Quit()
	return nil
}

func refused(err error, as *mail.Error) error {
	var se *gosmtp.SMTPError
	if errors.As(err, &se) {
		return as.With(err)
	}
	return mail.ErrUnavailable.With(err)
}
