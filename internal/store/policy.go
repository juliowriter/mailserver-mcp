package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/juliowriter/mailserver-mcp/internal/rules"
)

// Client states set by an admin.
const (
	ClientAllowed = "allowed"
	ClientBlocked = "blocked"
	ClientWaiting = "waiting"
)

// Standing is everything that decides whether and how an agent may act.
type Standing struct {
	Paused          bool
	MailboxBlocked  bool
	Client          string
	Global          rules.Global
	Domain, Mailbox rules.Settings
}

// Setting names.
const (
	setPaused     = "paused"
	setNewClients = "approve_new_clients"
	setRetention  = "retention_days"
)

type querier interface {
	QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
}

func setting(ctx context.Context, q querier, key string) (string, error) {
	var v string
	err := q.QueryRowContext(ctx, "SELECT value FROM settings WHERE key = ?", key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

func (s *Store) set(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, "INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT (key) DO UPDATE SET value = ?2", key, value)
	return err
}

func flag(on bool) string {
	if on {
		return "1"
	}
	return ""
}

// Standing reads one consistent view of the rules for a mailbox and client.
func (s *Store) Standing(ctx context.Context, mailbox, client string) (*Standing, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	out := &Standing{}
	paused, err := setting(ctx, tx, setPaused)
	if err != nil {
		return nil, err
	}
	strict, err := setting(ctx, tx, setNewClients)
	if err != nil {
		return nil, err
	}
	out.Paused = paused != ""
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM blocked_mailboxes WHERE mailbox = ?), COALESCE((SELECT status FROM clients WHERE id = ?), '')", mailbox, client).Scan(&out.MailboxBlocked, &out.Client); err != nil {
		return nil, err
	}
	if out.Client == "" && strict != "" {
		out.Client = ClientWaiting
	}
	rows, err := tx.QueryContext(ctx, "SELECT level, settings FROM policies WHERE level IN ('', ?, ?)", mailbox[strings.LastIndexByte(mailbox, '@')+1:], mailbox)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var level, raw string
		if err := rows.Scan(&level, &raw); err != nil {
			return nil, err
		}
		var to any = &out.Domain
		if level == "" {
			to = &out.Global
		} else if level == mailbox {
			to = &out.Mailbox
		}
		if err := json.Unmarshal([]byte(raw), to); err != nil {
			return nil, err
		}
	}
	return out, rows.Err()
}

// Policies returns every policy.
func (s *Store) Policies(ctx context.Context) (*rules.Policies, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT level, settings FROM policies")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	p := &rules.Policies{Domains: map[string]rules.Settings{}, Mailboxes: map[string]rules.Settings{}}
	for rows.Next() {
		var level, raw string
		if err := rows.Scan(&level, &raw); err != nil {
			return nil, err
		}
		var one rules.Settings
		to := any(&one)
		if level == "" {
			to = &p.Global
		}
		if err := json.Unmarshal([]byte(raw), to); err != nil {
			return nil, err
		}
		if strings.Contains(level, "@") {
			p.Mailboxes[level] = one
		} else if level != "" {
			p.Domains[level] = one
		}
	}
	return p, rows.Err()
}

type execer interface {
	ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error)
}

func (s *Store) putPolicy(ctx context.Context, x execer, level string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if string(b) == "{}" {
		_, err = x.ExecContext(ctx, "DELETE FROM policies WHERE level = ?", level)
		return err
	}
	_, err = x.ExecContext(ctx, "INSERT INTO policies (level, settings, updated_at) VALUES (?1, ?2, ?3) ON CONFLICT (level) DO UPDATE SET settings = ?2, updated_at = ?3", level, string(b), s.unix())
	return err
}

// SetGlobalPolicy replaces the global policy.
func (s *Store) SetGlobalPolicy(ctx context.Context, g rules.Global) error {
	return s.putPolicy(ctx, s.db, "", g)
}

// SetPolicy replaces the policy of a domain or mailbox. Empty settings remove
// it.
func (s *Store) SetPolicy(ctx context.Context, level string, p rules.Settings) error {
	if level == "" {
		return errors.New("store: no level")
	}
	return s.putPolicy(ctx, s.db, level, p)
}

// ReplacePolicies replaces every policy at once.
func (s *Store) ReplacePolicies(ctx context.Context, p *rules.Policies) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "DELETE FROM policies"); err != nil {
			return err
		}
		if err := s.putPolicy(ctx, tx, "", p.Global); err != nil {
			return err
		}
		for _, m := range []map[string]rules.Settings{p.Domains, p.Mailboxes} {
			for level, v := range m {
				if err := s.putPolicy(ctx, tx, level, v); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// Paused reports whether all agents are paused.
func (s *Store) Paused(ctx context.Context) (bool, error) {
	v, err := setting(ctx, s.db, setPaused)
	return v != "", err
}

// SetPaused pauses or resumes all agents.
func (s *Store) SetPaused(ctx context.Context, on bool) error { return s.set(ctx, setPaused, flag(on)) }

// ApprovesClients reports whether an admin must allow new clients.
func (s *Store) ApprovesClients(ctx context.Context) (bool, error) {
	v, err := setting(ctx, s.db, setNewClients)
	return v != "", err
}

// SetApprovesClients turns approval of new clients on or off. Clients that
// people already use stay allowed.
func (s *Store) SetApprovesClients(ctx context.Context, on bool) error {
	if on {
		if _, err := s.db.ExecContext(ctx, "UPDATE clients SET status = 'allowed' WHERE status = '' AND used_at > 0"); err != nil {
			return err
		}
	}
	return s.set(ctx, setNewClients, flag(on))
}

// SetClientStatus allows, blocks or resets a client.
func (s *Store) SetClientStatus(ctx context.Context, id, status string) error {
	res, err := s.db.ExecContext(ctx, "UPDATE clients SET status = ? WHERE id = ?", status, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// AskForClient puts an undecided client on the admin's list.
func (s *Store) AskForClient(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE clients SET status = 'waiting', used_at = ? WHERE id = ? AND status IN ('', 'waiting')", s.unix(), id)
	return err
}

// BlockMailbox blocks or unblocks a mailbox.
func (s *Store) BlockMailbox(ctx context.Context, mailbox string, on bool) error {
	q := "DELETE FROM blocked_mailboxes WHERE mailbox = ?1 AND ?2 > 0"
	if on {
		q = "INSERT OR IGNORE INTO blocked_mailboxes (mailbox, blocked_at) VALUES (?1, ?2)"
	}
	_, err := s.db.ExecContext(ctx, q, mailbox, s.unix())
	return err
}

// DefaultRetention is how many days activity is kept.
const DefaultRetention = 90

// Retention returns how many days activity is kept.
func (s *Store) Retention(ctx context.Context) (int, error) {
	v, err := setting(ctx, s.db, setRetention)
	if err != nil || v == "" {
		return DefaultRetention, err
	}
	return strconv.Atoi(v)
}

// SetRetention changes how many days activity is kept.
func (s *Store) SetRetention(ctx context.Context, days int) error {
	if days < 1 || days > 3650 {
		return errors.New("days must be between 1 and 3650")
	}
	return s.set(ctx, setRetention, strconv.Itoa(days))
}
