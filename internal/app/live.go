package app

import (
	"context"

	"github.com/juliowriter/mailserver-mcp/internal/policy"
	"github.com/juliowriter/mailserver-mcp/internal/rules"
	"github.com/juliowriter/mailserver-mcp/internal/servers"
	"github.com/juliowriter/mailserver-mcp/internal/store"
)

// live reads policies from the database on every call, so changes apply at
// once.
type live struct {
	store   *store.Store
	servers *servers.Registry
}

// For returns the policy for a caller, or why it may not act at all.
func (l live) For(ctx context.Context, c policy.Caller) (policy.Effective, error) {
	s, err := l.store.Standing(ctx, c.Mailbox, c.ClientID)
	if err != nil {
		return policy.Effective{}, err
	}
	if s.Paused {
		return policy.Effective{}, policy.ErrPaused
	}
	if s.MailboxBlocked {
		return policy.Effective{}, policy.ErrBlockedMailbox
	}
	if srv, ok := l.servers.For(c.Mailbox); !ok {
		return policy.Effective{}, policy.ErrNotAllow
	} else if srv.Disabled {
		return policy.Effective{}, policy.ErrServerOff
	}
	switch s.Client {
	case store.ClientBlocked:
		return policy.Effective{}, policy.ErrBlockedClient
	case store.ClientWaiting:
		return policy.Effective{}, policy.ErrClientWaiting
	}
	return rules.Resolve(s.Global, s.Domain, s.Mailbox), nil
}
