package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// MailServer is a mail server added in the dashboard.
type MailServer struct {
	ID        string
	Settings  string // JSON
	Enabled   bool
	TestedAt  time.Time
	TestOK    bool
	CreatedAt time.Time
	UpdatedAt time.Time
}

// ErrTaken means another mail server already holds one of the domains.
var ErrTaken = errors.New("domain already in use")

// MailServers lists the servers added in the dashboard, oldest first.
func (s *Store) MailServers(ctx context.Context) ([]MailServer, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id, settings, enabled, tested_at, test_ok, created_at, updated_at FROM mail_servers ORDER BY created_at, id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MailServer
	for rows.Next() {
		var m MailServer
		var tested, created, updated int64
		if err := rows.Scan(&m.ID, &m.Settings, &m.Enabled, &tested, &m.TestOK, &created, &updated); err != nil {
			return nil, err
		}
		m.TestedAt, m.CreatedAt, m.UpdatedAt = when(tested), when(created), when(updated)
		out = append(out, m)
	}
	return out, rows.Err()
}

// SaveMailServer adds or replaces a server and its domains.
func (s *Store) SaveMailServer(ctx context.Context, m MailServer, domains []string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		tested := int64(0)
		if !m.TestedAt.IsZero() {
			tested = m.TestedAt.Unix()
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO mail_servers (id, settings, enabled, tested_at, test_ok, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)
			ON CONFLICT (id) DO UPDATE SET settings = ?2, enabled = ?3, tested_at = ?4, test_ok = ?5, updated_at = ?6`, m.ID, m.Settings, m.Enabled, tested, m.TestOK, s.unix()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM mail_server_domains WHERE server_id = ?", m.ID); err != nil {
			return err
		}
		for _, d := range domains {
			if _, err := tx.ExecContext(ctx, "INSERT INTO mail_server_domains (domain, server_id) VALUES (?, ?)", d, m.ID); err != nil {
				var se *sqlite.Error
				if errors.As(err, &se) && se.Code() == sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY {
					return ErrTaken
				}
				return err
			}
		}
		return nil
	})
}

// DeleteMailServer removes a server and its domains.
func (s *Store) DeleteMailServer(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM mail_servers WHERE id = ?", id)
	return err
}
