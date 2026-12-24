// Package policy is the only path from a tool to a mailbox. It decides what
// an agent may do and records what it did.
package policy

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/juliowriter/mailserver-mcp/internal/mail"
	"github.com/juliowriter/mailserver-mcp/internal/rules"
)

// The rules themselves live in a package without mail access.
type (
	Effective = rules.Effective
	Mode      = rules.Mode
)

// Names from the rules package.
const (
	ScopeRead     = rules.ScopeRead
	ScopeDraft    = rules.ScopeDraft
	ScopeOrganize = rules.ScopeOrganize
	ScopeSend     = rules.ScopeSend

	DraftsOnly = rules.DraftsOnly
	Approval   = rules.Approval
	Direct     = rules.Direct
)

// AllScopes and ToolScopes come from the rules package.
var (
	AllScopes  = rules.AllScopes
	ToolScopes = rules.ToolScopes
)

// Caller is an authenticated agent acting for a mailbox.
type Caller struct {
	Grant      string
	Mailbox    string
	ClientID   string
	ClientName string
	Scopes     []string
}

// Domain returns the domain of the caller's mailbox.
func (c Caller) Domain() string {
	return strings.ToLower(c.Mailbox[strings.LastIndexByte(c.Mailbox, '@')+1:])
}

// Rules looks up policies. It returns an error when the caller may not act at
// all, for example because agents are paused.
type Rules interface {
	For(ctx context.Context, c Caller) (Effective, error)
}

// Access is what a permitted tool call can use.
type Access struct {
	Box     mail.Mailbox
	IDs     mail.IDs
	MarkKey []byte
	Address mail.Address
	// MaxMessage is the largest message the server accepts, or 0.
	MaxMessage func(context.Context) int64
}

// Record describes one tool call. It never holds subjects or bodies.
type Record struct {
	Time       time.Time
	Caller     Caller
	Tool       string
	Folder     string
	Count      int
	Recipients []string
	Result     string // "ok", "waiting" or an error code
	Duration   time.Duration
}

// Recorder stores activity.
type Recorder interface {
	Record(ctx context.Context, r Record)
}

// Errors for calls that policy stops.
var (
	ErrScope    = &mail.Error{Code: "insufficient_scope", Message: "The user didn't allow this. Ask them to connect again and tick the permission."}
	ErrNotAllow = &mail.Error{Code: "not_allowed", Message: "The mail admin doesn't allow this for this mailbox."}
	ErrInternal = &mail.Error{Code: "internal_error", Message: "Something went wrong in the mail gateway. Try again later."}
)

// Gate checks, runs and records tool calls.
type Gate struct {
	Rules    Rules
	Recorder Recorder
	Log      *slog.Logger
	// Open gives access to the caller's mailbox. It is called only after the
	// policy check passed.
	Open func(ctx context.Context, c Caller) (*Access, error)
	// Rejected is called when the mail server refuses the stored password.
	Rejected func(ctx context.Context, c Caller)
	// Submit sends a message that passed every rule, or stores it for
	// approval. Without it nothing can be sent.
	Submit func(ctx context.Context, eff Effective, c Caller, a *Access, m Message, rec *Record) (Outcome, error)
}

// Allowed returns the tools that policy lets this mailbox use, whether or not
// the agent was granted the scope yet.
func (g *Gate) Allowed(ctx context.Context, c Caller) (map[string]bool, error) {
	eff, err := g.Rules.For(ctx, c)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for tool, scope := range ToolScopes {
		out[tool] = eff.Allows(scope)
	}
	return out, nil
}

func (g *Gate) check(ctx context.Context, c Caller, tool string) (Effective, error) {
	scope, ok := ToolScopes[tool]
	if !ok {
		return Effective{}, ErrNotAllow
	}
	eff, err := g.Rules.For(ctx, c)
	if err != nil {
		return eff, err
	}
	if !eff.Allows(scope) {
		return eff, ErrNotAllow
	}
	if !slices.Contains(c.Scopes, scope) {
		return eff, ErrScope
	}
	return eff, nil
}

// Do runs one tool call. fn runs only when policy allows the tool, and may
// fill in rec's folder and count.
func (g *Gate) Do(ctx context.Context, c Caller, tool string, fn func(ctx context.Context, a *Access, rec *Record) error) error {
	if ToolScopes[tool] == ScopeSend {
		return ErrNotAllow // sending has its own path with more checks
	}
	return g.run(ctx, c, tool, func(ctx context.Context, _ Effective, a *Access, rec *Record) error { return fn(ctx, a, rec) })
}

func (g *Gate) run(ctx context.Context, c Caller, tool string, fn func(context.Context, Effective, *Access, *Record) error) error {
	rec := &Record{Time: time.Now(), Caller: c, Tool: tool}
	eff, err := g.check(ctx, c, tool)
	if err == nil {
		var a *Access
		if a, err = g.Open(ctx, c); err == nil {
			err = fn(ctx, eff, a, rec)
		}
	}
	rec.Duration = time.Since(rec.Time)
	if rec.Result == "" {
		rec.Result = "ok"
	}
	if err != nil {
		var me *mail.Error
		if !errors.As(err, &me) {
			me = ErrInternal.With(err)
		}
		if cause := errors.Unwrap(me); cause != nil && g.Log != nil {
			g.Log.WarnContext(ctx, "tool call failed", "tool", tool, "mailbox", c.Mailbox, "code", me.Code, "cause", cause.Error())
		}
		err, rec.Result = me, me.Code
		if errors.Is(me, mail.ErrAuth) && g.Rejected != nil {
			g.Rejected(ctx, c)
		}
	}
	if g.Recorder != nil {
		g.Recorder.Record(context.WithoutCancel(ctx), *rec)
	}
	return err
}

// Static is a fixed policy, used in stdio mode.
type Static Effective

// For returns the fixed policy.
func (s Static) For(context.Context, Caller) (Effective, error) { return Effective(s), nil }
