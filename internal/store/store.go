// Package store keeps grants, policies and activity in SQLite.
package store

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite" // database driver
)

//go:embed migrations/*.sql
var migrations embed.FS

// ErrNotFound means there is no such row.
var ErrNotFound = errors.New("store: not found")

// Store is the database.
type Store struct {
	db  *sql.DB
	Now func() time.Time
}

// Open opens or creates the database in dir and brings its tables up to date.
func Open(ctx context.Context, dir string) (*Store, error) {
	// secure_delete overwrites removed rows, so wrapped keys don't linger.
	dsn := "file:" + filepath.Join(dir, "mailserver-mcp.db") + "?_txlock=immediate&_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)" +
		"&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)&_pragma=secure_delete(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(8)
	s := &Store{db: db, Now: time.Now}
	if err := s.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("prepare database: %w", err)
	}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

func (s *Store) migrate(ctx context.Context) error {
	names, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return err
	}
	sort.Strings(names)
	return s.tx(ctx, func(tx *sql.Tx) error {
		var have int
		if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&have); err != nil {
			return err
		}
		if have > len(names) {
			return errors.New("the database was made by a newer version of mailserver-mcp")
		}
		for i := have; i < len(names); i++ {
			b, err := migrations.ReadFile(names[i])
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, string(b)); err != nil {
				return fmt.Errorf("%s: %w", names[i], err)
			}
		}
		_, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", len(names)))
		return err
	})
}

func (s *Store) tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) unix() int64 { return s.Now().Unix() }

func when(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(n, 0)
}

func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// Backup writes a consistent copy of the database to a new file.
func (s *Store) Backup(ctx context.Context, path string) error {
	_, err := s.db.ExecContext(ctx, "VACUUM INTO ?", path)
	return err
}

// Client is an OAuth client: an agent application.
type Client struct {
	ID           string
	Name         string
	Kind         string
	RedirectURIs []string
	FetchedAt    time.Time
}

// Kinds of client.
const (
	KindMetadata   = "metadata"
	KindRegistered = "registered"
)

// SaveClient adds or updates a client.
func (s *Store) SaveClient(ctx context.Context, c Client) error {
	uris, err := json.Marshal(c.RedirectURIs)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO clients (id, name, kind, redirect_uris, created_at, fetched_at) VALUES (?1, ?2, ?3, ?4, ?5, ?5)
		ON CONFLICT (id) DO UPDATE SET name = ?2, redirect_uris = ?4, fetched_at = ?5`, c.ID, c.Name, c.Kind, string(uris), s.unix())
	return err
}

// Client looks up a client.
func (s *Store) Client(ctx context.Context, id string) (*Client, error) {
	c := &Client{ID: id}
	var uris string
	var fetched int64
	err := s.db.QueryRowContext(ctx, "SELECT name, kind, redirect_uris, fetched_at FROM clients WHERE id = ?", id).Scan(&c.Name, &c.Kind, &uris, &fetched)
	if err != nil {
		return nil, notFound(err)
	}
	c.FetchedAt = when(fetched)
	return c, json.Unmarshal([]byte(uris), &c.RedirectURIs)
}

// Grant is one agent's access to one mailbox.
type Grant struct {
	ID         string
	Mailbox    string
	ClientID   string
	ClientName string
	Scopes     []string
	Secret     []byte
	CreatedAt  time.Time
	UsedAt     time.Time
	RevokedAt  time.Time
	RevokedWhy string
	Server     string // fingerprint of the mail server the password is for
}

const grantColumns = "g.id, g.mailbox, g.client_id, g.client_name, g.scopes, g.secret, g.created_at, g.used_at, COALESCE(g.revoked_at, 0), g.revoked_why, g.server"

func scanGrant(row interface{ Scan(...any) error }, extra ...any) (*Grant, error) {
	var g Grant
	var scopes string
	var created, used, revoked int64
	dst := append([]any{&g.ID, &g.Mailbox, &g.ClientID, &g.ClientName, &scopes, &g.Secret, &created, &used, &revoked, &g.RevokedWhy, &g.Server}, extra...)
	if err := row.Scan(dst...); err != nil {
		return nil, notFound(err)
	}
	g.Scopes = strings.Fields(scopes)
	g.CreatedAt, g.UsedAt, g.RevokedAt = when(created), when(used), when(revoked)
	return &g, nil
}

// Code is a one-time authorization code.
type Code struct {
	Hash        []byte
	RedirectURI string
	Challenge   string
	Wrapped     []byte
	ExpiresAt   time.Time
}

// CreateGrant stores a grant and the code that will be exchanged for tokens.
func (s *Store) CreateGrant(ctx context.Context, g Grant, c Code) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		now := s.unix()
		if _, err := tx.ExecContext(ctx, "INSERT INTO grants (id, mailbox, client_id, client_name, scopes, secret, created_at, used_at, server) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
			g.ID, g.Mailbox, g.ClientID, g.ClientName, strings.Join(g.Scopes, " "), g.Secret, now, now, g.Server); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE clients SET used_at = ? WHERE id = ?", now, g.ClientID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO codes (hash, grant_id, redirect_uri, challenge, wrapped, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
			c.Hash, g.ID, c.RedirectURI, c.Challenge, c.Wrapped, c.ExpiresAt.Unix())
		return err
	})
}

// Token is a stored token. Only its hash is known.
type Token struct {
	Hash       []byte
	Kind       string
	Wrapped    []byte
	ExpiresAt  time.Time
	ReplacedAt time.Time
}

// Kinds of token.
const (
	Access  = "access"
	Refresh = "refresh"
)

// UseCode marks a code as used and returns it with its grant. The second
// result is true when the code had been used before.
func (s *Store) UseCode(ctx context.Context, hash []byte) (g *Grant, c *Code, reused bool, err error) {
	err = s.tx(ctx, func(tx *sql.Tx) error {
		c = &Code{Hash: hash}
		var expires, used int64
		row := tx.QueryRowContext(ctx, "SELECT "+grantColumns+", c.redirect_uri, c.challenge, c.wrapped, c.expires_at, COALESCE(c.used_at, 0) FROM codes c JOIN grants g ON g.id = c.grant_id WHERE c.hash = ?", hash)
		var err error
		if g, err = scanGrant(row, &c.RedirectURI, &c.Challenge, &c.Wrapped, &expires, &used); err != nil {
			return err
		}
		c.ExpiresAt, reused = when(expires), used != 0
		_, err = tx.ExecContext(ctx, "UPDATE codes SET used_at = ?, wrapped = NULL WHERE hash = ?", s.unix(), hash)
		return err
	})
	return g, c, reused, err
}

// ErrReused means a refresh token was used again after it stopped working, so
// more than one party holds the grant's tokens.
var ErrReused = errors.New("refresh token used again")

// AddTokens stores new tokens for a grant that is still valid. When they
// replace a refresh token, that one is marked and older access tokens get a
// short time to finish.
//
// A replaced token works again for the time of grace, in case the answer got
// lost, so a grant can have two new refresh tokens. The first one that is used
// retires all others at once: an honest app needs only one, and whoever comes
// with a retired one gets ErrReused.
func (s *Store) AddTokens(ctx context.Context, grant string, replaced []byte, grace time.Duration, ts ...Token) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		now := s.unix()
		res, err := tx.ExecContext(ctx, "UPDATE grants SET used_at = ? WHERE id = ? AND revoked_at IS NULL", now, grant)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		if replaced != nil {
			past := now - int64(grace.Seconds())
			res, err := tx.ExecContext(ctx, "UPDATE tokens SET replaced_at = ? WHERE hash = ? AND replaced_at IS NULL", now, replaced)
			if err != nil {
				return err
			}
			if first, _ := res.RowsAffected(); first > 0 {
				if _, err := tx.ExecContext(ctx, "UPDATE tokens SET replaced_at = MIN(COALESCE(replaced_at, ?1), ?1), wrapped = NULL WHERE grant_id = ?2 AND kind = 'refresh' AND hash <> ?3", past-1, grant, replaced); err != nil {
					return err
				}
			} else {
				var retry bool
				if err := tx.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM tokens WHERE hash = ? AND replaced_at >= ?)", replaced, past).Scan(&retry); err != nil {
					return err
				}
				if !retry {
					return ErrReused
				}
			}
			if _, err := tx.ExecContext(ctx, "UPDATE tokens SET expires_at = MIN(expires_at, ?) WHERE grant_id = ? AND kind = 'access'", now+int64(grace.Seconds()), grant); err != nil {
				return err
			}
		}
		for _, t := range ts {
			if _, err := tx.ExecContext(ctx, "INSERT INTO tokens (hash, grant_id, kind, wrapped, expires_at) VALUES (?, ?, ?, ?, ?)", t.Hash, grant, t.Kind, t.Wrapped, t.ExpiresAt.Unix()); err != nil {
				return err
			}
		}
		return nil
	})
}

// Token looks up a token and its grant.
func (s *Store) Token(ctx context.Context, hash []byte, kind string) (*Grant, *Token, error) {
	t := &Token{Hash: hash, Kind: kind}
	var expires, replaced int64
	row := s.db.QueryRowContext(ctx, "SELECT "+grantColumns+", t.wrapped, t.expires_at, COALESCE(t.replaced_at, 0) FROM tokens t JOIN grants g ON g.id = t.grant_id WHERE t.hash = ? AND t.kind = ?", hash, kind)
	g, err := scanGrant(row, &t.Wrapped, &expires, &replaced)
	if err != nil {
		return nil, nil, err
	}
	t.ExpiresAt, t.ReplacedAt = when(expires), when(replaced)
	return g, t, nil
}

// TouchGrant records that a grant was used, at most once a minute.
func (s *Store) TouchGrant(ctx context.Context, id string) error {
	now := s.unix()
	_, err := s.db.ExecContext(ctx, "UPDATE grants SET used_at = ? WHERE id = ? AND used_at < ?", now, id, now-60)
	return err
}

// RevokeGrant ends a grant and destroys its password and tokens. It reports
// whether the grant was active.
func (s *Store) RevokeGrant(ctx context.Context, id, why string) (bool, error) {
	var n int64
	err := s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "UPDATE grants SET revoked_at = ?, revoked_why = ?, secret = NULL WHERE id = ? AND revoked_at IS NULL", s.unix(), why, id)
		if err != nil {
			return err
		}
		n, _ = res.RowsAffected()
		if _, err := tx.ExecContext(ctx, "DELETE FROM tokens WHERE grant_id = ?", id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE codes SET wrapped = NULL WHERE grant_id = ?", id); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "UPDATE sends SET state = 'cancelled', ended_at = ? WHERE grant_id = ? AND state = 'waiting'", s.unix(), id)
		return err
	})
	return n > 0, err
}

// GrantFilter narrows a list of grants. Empty fields match everything.
type GrantFilter struct {
	ID, Mailbox, Domain, ClientID string
	Active                        bool
}

// Grants lists grants, most recently used first.
func (s *Store) Grants(ctx context.Context, f GrantFilter) ([]Grant, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+grantColumns+` FROM grants g WHERE (?1 = '' OR g.id = ?1) AND (?2 = '' OR g.mailbox = ?2)
		AND (?3 = '' OR substr(g.mailbox, instr(g.mailbox, '@') + 1) = ?3) AND (?4 = '' OR g.client_id = ?4) AND (?5 = 0 OR g.revoked_at IS NULL)
		ORDER BY g.used_at DESC, g.id LIMIT 5000`, f.ID, f.Mailbox, f.Domain, f.ClientID, f.Active)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Grant
	for rows.Next() {
		g, err := scanGrant(rows)
		if err != nil {
			return nil, err
		}
		g.Secret = nil
		out = append(out, *g)
	}
	return out, rows.Err()
}

// Cleanup removes what has expired and returns the grants that ended because
// nobody used them. Replaced refresh tokens lose their key after grace, but
// their hash stays so that reuse can be noticed.
func (s *Store) Cleanup(ctx context.Context, grace time.Duration) (ended []string, err error) {
	now := s.unix()
	err = s.tx(ctx, func(tx *sql.Tx) error {
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{"UPDATE tokens SET wrapped = NULL WHERE replaced_at IS NOT NULL AND replaced_at < ? AND wrapped IS NOT NULL", []any{now - int64(grace.Seconds())}},
			{"DELETE FROM tokens WHERE expires_at < ?", []any{now}},
			{"UPDATE codes SET wrapped = NULL WHERE expires_at < ? AND wrapped IS NOT NULL", []any{now}},
			{"DELETE FROM codes WHERE expires_at < ?", []any{now - 86400}},
			// Clients that nobody ever connected and no admin decided about.
			{"DELETE FROM clients WHERE used_at = 0 AND status = '' AND MAX(created_at, fetched_at) < ?", []any{now - 86400}},
		} {
			if _, err := tx.ExecContext(ctx, q.sql, q.args...); err != nil {
				return err
			}
		}
		rows, err := tx.QueryContext(ctx, `UPDATE grants SET revoked_at = ?1, revoked_why = 'expired', secret = NULL WHERE revoked_at IS NULL
			AND NOT EXISTS (SELECT 1 FROM tokens t WHERE t.grant_id = grants.id AND t.replaced_at IS NULL)
			AND NOT EXISTS (SELECT 1 FROM codes c WHERE c.grant_id = grants.id AND c.expires_at >= ?1) RETURNING id`, now)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			ended = append(ended, id)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "UPDATE sends SET state = 'cancelled', ended_at = ? WHERE state = 'waiting' AND grant_id IN (SELECT id FROM grants WHERE revoked_at IS NOT NULL)", now)
		return err
	})
	return ended, err
}

// RevokedSince lists grants that ended at or after t.
func (s *Store) RevokedSince(ctx context.Context, t time.Time) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id FROM grants WHERE revoked_at >= ?", t.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
