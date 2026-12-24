package policy

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/juliowriter/mailserver-mcp/internal/mail"
)

// Message is a composed message, ready to send or to wait for approval.
type Message struct {
	Raw         []byte // as built, with the mark that ties it to its agent
	MessageID   string
	Recipients  []string
	Key         string // idempotency key
	Fingerprint string // identifies the request that used the key
}

// Outcome is the result of a send.
type Outcome struct {
	State   string // waiting, sent, ...
	ID      string
	Warning string
}

// Errors for sends that policy stops.
var (
	ErrRecipientDomain = &mail.Error{Code: "recipient_not_allowed", Message: "The mail admin allows sending only to certain domains, and a recipient is outside them. Save a draft instead."}
	ErrRecipientCount  = &mail.Error{Code: "too_many_recipients", Message: "The message has more recipients than the mail admin allows."}
	ErrSendLimit       = &mail.Error{Code: "send_limit_reached", Message: "This mailbox reached its sending limit for the hour. Save a draft instead, or try again later."}
	ErrServerOff       = &mail.Error{Code: "mail_server_disabled", Message: "The mail admin has switched off access to this mail server. Try again later."}
	ErrPaused          = &mail.Error{Code: "agents_paused", Message: "The mail admin has paused all agents. Try again later."}
	ErrBlockedMailbox  = &mail.Error{Code: "mailbox_blocked", Message: "The mail admin has turned off agents for this mailbox."}
	ErrBlockedClient   = &mail.Error{Code: "agent_blocked", Message: "The mail admin doesn't allow this app."}
	ErrClientWaiting   = &mail.Error{Code: "agent_not_approved", Message: "The mail admin has to allow this app first."}
)

// CheckRecipients applies the recipient rules to a message.
func CheckRecipients(eff Effective, to []string) error {
	if len(to) == 0 {
		return mail.Invalid("The message has no recipients.")
	}
	if len(to) > eff.MaxRecipients {
		return &mail.Error{Code: ErrRecipientCount.Code, Message: fmt.Sprintf("The message has %d recipients. The mail admin allows %d.", len(to), eff.MaxRecipients)}
	}
	if eff.Recipients == nil {
		return nil
	}
	for _, a := range to {
		if !slices.Contains(eff.Recipients, strings.ToLower(a[strings.LastIndexByte(a, '@')+1:])) {
			return ErrRecipientDomain
		}
	}
	return nil
}

// Send runs send_message. compose builds the message; it runs only when policy
// allows sending at all, and nothing leaves before the message itself passes.
func (g *Gate) Send(ctx context.Context, c Caller, compose func(ctx context.Context, a *Access) (*Message, error)) (Outcome, error) {
	var out Outcome
	err := g.run(ctx, c, "send_message", func(ctx context.Context, eff Effective, a *Access, rec *Record) error {
		if g.Submit == nil {
			return ErrNotAllow
		}
		m, err := compose(ctx, a)
		if err != nil {
			return err
		}
		rec.Recipients, rec.Count = m.Recipients, 1
		if err := CheckRecipients(eff, m.Recipients); err != nil {
			return err
		}
		out, err = g.Submit(ctx, eff, c, a, *m, rec)
		return err
	})
	return out, err
}

// MaySend checks whether an agent may send at all right now.
func (g *Gate) MaySend(ctx context.Context, c Caller) (Effective, error) {
	return g.check(ctx, c, "send_message")
}
