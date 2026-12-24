package store

import (
	"context"
	"strings"
	"time"
)

// Activity is one recorded tool call. It never holds message content.
type Activity struct {
	ID         int64
	At         time.Time
	Mailbox    string
	ClientID   string
	ClientName string
	Grant      string
	Tool       string
	Folder     string
	Count      int
	Recipients []string
	Result     string
	Took       time.Duration
}

func domainOf(mailbox string) string { return mailbox[strings.LastIndexByte(mailbox, '@')+1:] }

// AddActivity stores one record.
func (s *Store) AddActivity(ctx context.Context, a Activity) error {
	_, err := s.db.ExecContext(ctx, "INSERT INTO activity (at, mailbox, domain, client_id, client_name, grant_id, tool, folder, count, recipients, result, took_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		a.At.UnixMilli(), a.Mailbox, domainOf(a.Mailbox), a.ClientID, a.ClientName, a.Grant, a.Tool, a.Folder, a.Count, strings.Join(a.Recipients, " "), a.Result, a.Took.Milliseconds())
	return err
}

// ActivityFilter narrows a list of records. Empty fields match everything.
type ActivityFilter struct {
	Mailbox  string
	Domains  []string // nil matches all; empty matches none
	Client   string   // client name
	Tool     string
	Result   string // a code, or "failed" for everything that didn't work
	From, To time.Time
	Before   int64 // continue below this ID
	Limit    int
}

func (f ActivityFilter) where() (string, []any) {
	w, args := []string{"1 = 1"}, []any{}
	add := func(sql string, a ...any) { w, args = append(w, sql), append(args, a...) }
	if f.Mailbox != "" {
		add("mailbox = ?", f.Mailbox)
	}
	if f.Domains != nil {
		in, a := inList(f.Domains)
		add("domain IN "+in, a...)
	}
	if f.Client != "" {
		add("client_name = ?", f.Client)
	}
	if f.Tool != "" {
		add("tool = ?", f.Tool)
	}
	if f.Result == "failed" {
		add("result NOT IN ('ok', 'waiting', 'repeated')")
	} else if f.Result != "" {
		add("result = ?", f.Result)
	}
	if !f.From.IsZero() {
		add("at >= ?", f.From.UnixMilli())
	}
	if !f.To.IsZero() {
		add("at < ?", f.To.UnixMilli())
	}
	if f.Before > 0 {
		add("id < ?", f.Before)
	}
	return strings.Join(w, " AND "), args
}

func inList(l []string) (string, []any) {
	args := make([]any, len(l))
	for i, v := range l {
		args[i] = v
	}
	return "(" + strings.TrimSuffix(strings.Repeat("?,", len(l)), ",") + ")", args
}

// EachActivity calls fn for each matching record, newest first.
func (s *Store) EachActivity(ctx context.Context, f ActivityFilter, fn func(Activity) error) error {
	w, args := f.where()
	limit := f.Limit
	if limit <= 0 {
		limit = -1
	}
	//nolint:gosec // where returns fixed text with placeholders
	rows, err := s.db.QueryContext(ctx, "SELECT id, at, mailbox, client_id, client_name, grant_id, tool, folder, count, recipients, result, took_ms FROM activity WHERE "+w+" ORDER BY id DESC LIMIT ?", append(args, limit)...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var a Activity
		var at, took int64
		var to string
		if err := rows.Scan(&a.ID, &at, &a.Mailbox, &a.ClientID, &a.ClientName, &a.Grant, &a.Tool, &a.Folder, &a.Count, &to, &a.Result, &took); err != nil {
			return err
		}
		a.At, a.Took, a.Recipients = time.UnixMilli(at), time.Duration(took)*time.Millisecond, strings.Fields(to)
		if err := fn(a); err != nil {
			return err
		}
	}
	return rows.Err()
}

// Activities lists matching records, newest first.
func (s *Store) Activities(ctx context.Context, f ActivityFilter) ([]Activity, error) {
	var out []Activity
	err := s.EachActivity(ctx, f, func(a Activity) error { out = append(out, a); return nil })
	return out, err
}

// CleanActivity removes records older than the retention time.
func (s *Store) CleanActivity(ctx context.Context) error {
	days, err := s.Retention(ctx)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, "DELETE FROM activity WHERE at < ?", s.Now().AddDate(0, 0, -days).UnixMilli())
	return err
}
