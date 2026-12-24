package policy

import (
	"context"
	"errors"
	"testing"

	"github.com/juliowriter/mailserver-mcp/internal/rules"
)

type fixed struct{ eff Effective }

func (f fixed) For(context.Context, Caller) (Effective, error) { return f.eff, nil }

// The mailbox must stay closed for a tool nobody listed, and sending must not
// get around its own checks.
func TestGateStaysClosed(t *testing.T) {
	eff := rules.Defaults()
	eff.Mode = rules.Direct
	g := &Gate{Rules: fixed{eff}, Open: func(context.Context, Caller) (*Access, error) {
		t.Error("the mailbox was opened")
		return &Access{}, nil
	}}
	c := Caller{Mailbox: "a@example.com", Scopes: AllScopes}
	for _, tool := range []string{"delete_everything", "send_message"} {
		err := g.Do(t.Context(), c, tool, func(context.Context, *Access, *Record) error {
			t.Errorf("%s ran", tool)
			return nil
		})
		if !errors.Is(err, ErrNotAllow) {
			t.Errorf("%s: %v", tool, err)
		}
	}
}
