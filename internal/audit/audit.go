// Package audit records what agents did: in the database for the dashboard,
// and as one JSON line for log tools. Neither ever holds subjects, bodies,
// passwords or tokens.
package audit

import (
	"context"
	"log/slog"

	"github.com/juliowriter/mailserver-mcp/internal/policy"
	"github.com/juliowriter/mailserver-mcp/internal/store"
)

// Recorder implements policy.Recorder.
type Recorder struct {
	Store *store.Store
	Log   *slog.Logger
}

// Record stores one tool call.
func (r *Recorder) Record(ctx context.Context, a policy.Record) {
	attrs := []slog.Attr{
		slog.String("user", a.Caller.Mailbox), slog.String("client", a.Caller.ClientName), slog.String("grant", a.Caller.Grant), slog.String("tool", a.Tool),
		slog.String("folder", a.Folder), slog.Int("messages", a.Count), slog.String("result", a.Result), slog.Int64("ms", a.Duration.Milliseconds()),
	}
	if len(a.Recipients) > 0 {
		attrs = append(attrs, slog.Any("recipients", a.Recipients))
	}
	r.Log.LogAttrs(ctx, slog.LevelInfo, "tool call", attrs...)
	err := r.Store.AddActivity(ctx, store.Activity{
		At: a.Time, Mailbox: a.Caller.Mailbox, ClientID: a.Caller.ClientID, ClientName: a.Caller.ClientName, Grant: a.Caller.Grant,
		Tool: a.Tool, Folder: a.Folder, Count: a.Count, Recipients: a.Recipients, Result: a.Result, Took: a.Duration,
	})
	if err != nil {
		r.Log.ErrorContext(ctx, "activity not stored", "error", err)
	}
}
