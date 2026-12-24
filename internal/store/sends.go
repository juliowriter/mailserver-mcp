package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/juliowriter/mailserver-mcp/internal/rules"
)

// States of a send.
const (
	SendStarted   = rules.SendStarted
	SendWaiting   = rules.SendWaiting
	SendSent      = rules.SendSent
	SendFailed    = rules.SendFailed
	SendUncertain = rules.SendUncertain
	SendRejected  = rules.SendRejected
	SendExpired   = rules.SendExpired
	SendCancelled = rules.SendCancelled
)

// Send is one use of send_message.
type Send struct {
	ID          string
	Grant       string
	Mailbox     string
	ClientName  string
	Key         string
	Fingerprint string
	State       string
	Folder      string
	UIDValidity uint32
	UID         uint32
	MessageID   string
	DraftHash   string
	CreatedAt   time.Time
	ExpiresAt   time.Time
	EndedAt     time.Time
}

// Errors of the send ledger.
var (
	ErrLimit    = errors.New("store: hourly limit reached")
	ErrKeyUsed  = errors.New("store: idempotency key used for another message")
	ErrNotReady = errors.New("store: not waiting any more")
)

const sendColumns = "id, grant_id, mailbox, client_name, COALESCE(idem_key, ''), fingerprint, state, folder, uidvalidity, uid, message_id, draft_hash, created_at, expires_at, COALESCE(ended_at, 0)"

func scanSend(row interface{ Scan(...any) error }) (*Send, error) {
	var s Send
	var created, expires, ended int64
	err := row.Scan(&s.ID, &s.Grant, &s.Mailbox, &s.ClientName, &s.Key, &s.Fingerprint, &s.State, &s.Folder, &s.UIDValidity, &s.UID, &s.MessageID, &s.DraftHash, &created, &expires, &ended)
	if err != nil {
		return nil, notFound(err)
	}
	s.CreatedAt, s.ExpiresAt, s.EndedAt = when(created), when(expires), when(ended)
	return &s, nil
}

const (
	hour = 3600
	day  = 24 * hour
)

// FindSend returns an earlier send with the same key from the last 24 hours,
// or nil.
func (s *Store) FindSend(ctx context.Context, grant, key, fingerprint string) (*Send, error) {
	return s.findSend(ctx, s.db, grant, key, fingerprint)
}

func (s *Store) findSend(ctx context.Context, q querier, grant, key, fingerprint string) (*Send, error) {
	old, err := scanSend(q.QueryRowContext(ctx, "SELECT "+sendColumns+" FROM sends WHERE grant_id = ? AND idem_key = ? AND created_at > ?", grant, key, s.unix()-day))
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if old.Fingerprint != fingerprint {
		return nil, ErrKeyUsed
	}
	return old, nil
}

// StartSend records a new send, unless its key was used before or the mailbox
// is at its hourly limit. Sends waiting for approval count too, so an agent
// can't flood the user.
func (s *Store) StartSend(ctx context.Context, n Send, limit int) (earlier *Send, err error) {
	err = s.tx(ctx, func(tx *sql.Tx) error {
		now := s.unix()
		if earlier, err = s.findSend(ctx, tx, n.Grant, n.Key, n.Fingerprint); err != nil || earlier != nil {
			return err
		}
		if err := activeGrant(ctx, tx, n.Grant); err != nil {
			return err
		}
		var used int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sends WHERE mailbox = ?1 AND
			(counted_at > ?2 OR (state = 'waiting' AND created_at > ?2))`, n.Mailbox, now-hour).Scan(&used); err != nil {
			return err
		}
		if used >= limit {
			return ErrLimit
		}
		if _, err := tx.ExecContext(ctx, "UPDATE sends SET idem_key = NULL WHERE grant_id = ? AND idem_key = ?", n.Grant, n.Key); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO sends (id, grant_id, mailbox, client_name, idem_key, fingerprint, state, message_id, created_at, counted_at) VALUES (?, ?, ?, ?, ?, ?, 'started', ?, ?, ?)",
			n.ID, n.Grant, n.Mailbox, n.ClientName, n.Key, n.Fingerprint, n.MessageID, now, now)
		return err
	})
	return earlier, err
}

func activeGrant(ctx context.Context, tx *sql.Tx, id string) error {
	var ok bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM grants WHERE id = ? AND revoked_at IS NULL)", id).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return ErrNotReady
	}
	return nil
}

// HoldSend turns a started send into one that waits for the user.
func (s *Store) HoldSend(ctx context.Context, n Send) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := activeGrant(ctx, tx, n.Grant); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "UPDATE sends SET state = 'waiting', folder = ?, uidvalidity = ?, uid = ?, draft_hash = ?, expires_at = ?, counted_at = NULL WHERE id = ? AND state = 'started'",
			n.Folder, n.UIDValidity, n.UID, n.DraftHash, n.ExpiresAt.Unix(), n.ID)
		return err
	})
}

// ApproveSend claims a waiting send, so that it can go out only once.
func (s *Store) ApproveSend(ctx context.Context, id string, limit int) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		now := s.unix()
		w, err := scanSend(tx.QueryRowContext(ctx, "SELECT "+sendColumns+" FROM sends WHERE id = ? AND state = 'waiting' AND expires_at > ?", id, now))
		if errors.Is(err, ErrNotFound) {
			return ErrNotReady
		}
		if err != nil {
			return err
		}
		if err := activeGrant(ctx, tx, w.Grant); err != nil {
			return err
		}
		var used int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM sends WHERE mailbox = ? AND counted_at > ?", w.Mailbox, now-hour).Scan(&used); err != nil {
			return err
		}
		if used >= limit {
			return ErrLimit
		}
		_, err = tx.ExecContext(ctx, "UPDATE sends SET state = 'started', counted_at = ? WHERE id = ?", now, id)
		return err
	})
}

// EndSend records how a started or waiting send ended. A failed one gives its
// key back, so the agent can try again. Back to waiting is allowed after a
// failed approval.
func (s *Store) EndSend(ctx context.Context, id, state string) error {
	now := s.unix()
	var err error
	switch state {
	case SendWaiting:
		_, err = s.db.ExecContext(ctx, "UPDATE sends SET state = 'waiting', counted_at = NULL WHERE id = ? AND state = 'started'", id)
	case SendFailed:
		_, err = s.db.ExecContext(ctx, "UPDATE sends SET state = 'failed', idem_key = NULL, counted_at = NULL, ended_at = ? WHERE id = ? AND state = 'started'", now, id)
	case SendRejected:
		var res sql.Result
		if res, err = s.db.ExecContext(ctx, "UPDATE sends SET state = 'rejected', ended_at = ? WHERE id = ? AND state = 'waiting'", now, id); err == nil {
			if n, _ := res.RowsAffected(); n == 0 {
				err = ErrNotReady
			}
		}
	default:
		_, err = s.db.ExecContext(ctx, "UPDATE sends SET state = ?, ended_at = ? WHERE id = ? AND state = 'started'", state, now, id)
	}
	return err
}

// GetSend returns one send of a mailbox.
func (s *Store) GetSend(ctx context.Context, mailbox, id string) (*Send, error) {
	return scanSend(s.db.QueryRowContext(ctx, "SELECT "+sendColumns+" FROM sends WHERE id = ? AND mailbox = ?", id, mailbox))
}

// WaitingSends lists what waits for a user's approval, oldest first.
func (s *Store) WaitingSends(ctx context.Context, mailbox string) ([]Send, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+sendColumns+" FROM sends WHERE mailbox = ? AND state = 'waiting' AND expires_at > ? ORDER BY created_at LIMIT 200", mailbox, s.unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Send
	for rows.Next() {
		one, err := scanSend(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *one)
	}
	return out, rows.Err()
}

// CleanSends expires old approvals, settles sends that a crash interrupted and
// forgets old ones.
func (s *Store) CleanSends(ctx context.Context) error {
	now := s.unix()
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, q := range []struct {
			sql string
			arg int64
		}{
			{"UPDATE sends SET state = 'expired', ended_at = ?1 WHERE state = 'waiting' AND expires_at <= ?1", now},
			// Whether these went out is unknown, so they must never run again.
			{"UPDATE sends SET state = 'uncertain', ended_at = ?1 WHERE state = 'started' AND COALESCE(counted_at, created_at) < ?1 - 900", now},
			{"DELETE FROM sends WHERE ended_at < ?", now - 30*day},
		} {
			if _, err := tx.ExecContext(ctx, q.sql, q.arg); err != nil {
				return err
			}
		}
		return nil
	})
}
