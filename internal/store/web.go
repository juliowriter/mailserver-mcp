package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"
)

// PortalSession is a signed-in mailbox owner. The password can be read only
// with the cookie.
type PortalSession struct {
	Hash      []byte
	Mailbox   string
	Secret    []byte
	Wrapped   []byte
	ExpiresAt time.Time
	Server    string // fingerprint of the mail server the password is for
}

// AddPortalSession stores a session.
func (s *Store) AddPortalSession(ctx context.Context, p PortalSession) error {
	_, err := s.db.ExecContext(ctx, "INSERT INTO portal_sessions (hash, mailbox, secret, wrapped, expires_at, server) VALUES (?, ?, ?, ?, ?, ?)", p.Hash, p.Mailbox, p.Secret, p.Wrapped, p.ExpiresAt.Unix(), p.Server)
	return err
}

// GetPortalSession returns a session that hasn't expired.
func (s *Store) GetPortalSession(ctx context.Context, hash []byte) (*PortalSession, error) {
	p := &PortalSession{Hash: hash}
	var exp int64
	err := s.db.QueryRowContext(ctx, "SELECT mailbox, secret, wrapped, expires_at, server FROM portal_sessions WHERE hash = ? AND expires_at > ?", hash, s.unix()).Scan(&p.Mailbox, &p.Secret, &p.Wrapped, &exp, &p.Server)
	if err != nil {
		return nil, notFound(err)
	}
	p.ExpiresAt = when(exp)
	return p, nil
}

// EndPortalSession deletes a session.
func (s *Store) EndPortalSession(ctx context.Context, hash []byte) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM portal_sessions WHERE hash = ?", hash)
	return err
}

// CleanWeb removes expired sessions and invitations.
func (s *Store) CleanWeb(ctx context.Context) error {
	for _, t := range []string{"portal_sessions", "admin_sessions", "admin_invites"} {
		if _, err := s.db.ExecContext(ctx, "DELETE FROM "+t+" WHERE expires_at <= ?", s.unix()); err != nil { //nolint:gosec // fixed names
			return err
		}
	}
	return nil
}

// Admin roles.
const (
	RoleOwner  = "owner"
	RoleDomain = "domain"
	RoleViewer = "viewer"
)

// Roles lists the admin roles.
var Roles = []string{RoleOwner, RoleDomain, RoleViewer}

// Admin is an admin account.
type Admin struct {
	ID        string
	Name      string
	Role      string
	Domains   []string
	CreatedAt time.Time
	UsedAt    time.Time
	Passkeys  int
}

const adminColumns = "a.id, a.name, a.role, a.domains, a.created_at, a.used_at, (SELECT COUNT(*) FROM admin_passkeys p WHERE p.admin_id = a.id)"

func scanAdmin(row interface{ Scan(...any) error }, extra ...any) (*Admin, error) {
	var a Admin
	var domains string
	var created, used int64
	if err := row.Scan(append([]any{&a.ID, &a.Name, &a.Role, &domains, &created, &used, &a.Passkeys}, extra...)...); err != nil {
		return nil, notFound(err)
	}
	a.Domains, a.CreatedAt, a.UsedAt = strings.Fields(domains), when(created), when(used)
	return &a, nil
}

// Admins lists admin accounts.
func (s *Store) Admins(ctx context.Context) ([]Admin, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+adminColumns+" FROM admins a ORDER BY a.name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Admin
	for rows.Next() {
		a, err := scanAdmin(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

// Admin finds an account by ID or name.
func (s *Store) Admin(ctx context.Context, idOrName string) (*Admin, error) {
	return scanAdmin(s.db.QueryRowContext(ctx, "SELECT "+adminColumns+" FROM admins a WHERE a.id = ?1 OR a.name = ?1", idOrName))
}

// InviteAdmin creates the account if it is new, and a one-time setup token.
func (s *Store) InviteAdmin(ctx context.Context, a Admin, token []byte, expires time.Time) error {
	if !slices.Contains(Roles, a.Role) {
		return errors.New("role must be owner, domain or viewer")
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO admins (id, name, role, domains, created_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT (id) DO NOTHING", a.ID, a.Name, a.Role, strings.Join(a.Domains, " "), s.unix()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM admin_invites WHERE admin_id = ?", a.ID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO admin_invites (hash, admin_id, expires_at) VALUES (?, ?, ?)", token, a.ID, expires.Unix())
		return err
	})
}

// Invite returns the admin a setup token belongs to.
func (s *Store) Invite(ctx context.Context, token []byte) (*Admin, error) {
	return scanAdmin(s.db.QueryRowContext(ctx, "SELECT "+adminColumns+" FROM admin_invites i JOIN admins a ON a.id = i.admin_id WHERE i.hash = ? AND i.expires_at > ?", token, s.unix()))
}

// Passkey is a stored public key.
type Passkey struct {
	ID   []byte
	Data []byte
}

// AcceptInvite uses up a setup token and makes its passkey the only one of the
// account. Older passkeys and sessions end, because the link also recovers
// lost accounts.
func (s *Store) AcceptInvite(ctx context.Context, token []byte, admin string, p Passkey) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "DELETE FROM admin_invites WHERE hash = ? AND admin_id = ? AND expires_at > ?", token, admin, s.unix())
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		for _, q := range []string{"DELETE FROM admin_passkeys WHERE admin_id = ?", "DELETE FROM admin_sessions WHERE admin_id = ?"} {
			if _, err := tx.ExecContext(ctx, q, admin); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, "INSERT INTO admin_passkeys (id, admin_id, data, created_at) VALUES (?, ?, ?, ?)", p.ID, admin, string(p.Data), s.unix())
		return err
	})
}

// Passkeys returns an admin's passkeys.
func (s *Store) Passkeys(ctx context.Context, admin string) ([]Passkey, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id, data FROM admin_passkeys WHERE admin_id = ?", admin)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Passkey
	for rows.Next() {
		var p Passkey
		if err := rows.Scan(&p.ID, &p.Data); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// UpdatePasskey stores a passkey's new counter.
func (s *Store) UpdatePasskey(ctx context.Context, p Passkey) error {
	_, err := s.db.ExecContext(ctx, "UPDATE admin_passkeys SET data = ? WHERE id = ?", string(p.Data), p.ID)
	return err
}

// ErrLastOwner means that nobody would be left to manage the service.
var ErrLastOwner = errors.New("store: last owner")

// RemoveAdmin deletes an account with its passkeys and sessions.
func (s *Store) RemoveAdmin(ctx context.Context, id string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var others int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM admins WHERE role = 'owner' AND id <> ?", id).Scan(&others); err != nil {
			return err
		}
		if others == 0 {
			return ErrLastOwner
		}
		_, err := tx.ExecContext(ctx, "DELETE FROM admins WHERE id = ?", id)
		return err
	})
}

// AddAdminSession signs an admin in.
func (s *Store) AddAdminSession(ctx context.Context, hash []byte, admin string, expires time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO admin_sessions (hash, admin_id, expires_at) VALUES (?, ?, ?)", hash, admin, expires.Unix()); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "UPDATE admins SET used_at = ? WHERE id = ?", s.unix(), admin)
		return err
	})
}

// AdminSession returns the admin behind a session.
func (s *Store) AdminSession(ctx context.Context, hash []byte) (*Admin, error) {
	return scanAdmin(s.db.QueryRowContext(ctx, "SELECT "+adminColumns+" FROM admin_sessions s JOIN admins a ON a.id = s.admin_id WHERE s.hash = ? AND s.expires_at > ?", hash, s.unix()))
}

// ConfirmSession records that the admin just used the passkey again.
func (s *Store) ConfirmSession(ctx context.Context, hash []byte) error {
	_, err := s.db.ExecContext(ctx, "UPDATE admin_sessions SET confirmed_at = ? WHERE hash = ?", s.unix(), hash)
	return err
}

// UseConfirmation reports whether the passkey was used within the last two
// minutes, and uses that up.
func (s *Store) UseConfirmation(ctx context.Context, hash []byte) (bool, error) {
	res, err := s.db.ExecContext(ctx, "UPDATE admin_sessions SET confirmed_at = 0 WHERE hash = ? AND confirmed_at > ?", hash, s.unix()-120)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// EndAdminSession signs an admin out.
func (s *Store) EndAdminSession(ctx context.Context, hash []byte) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM admin_sessions WHERE hash = ?", hash)
	return err
}

// Change is one entry of the admin log.
type Change struct {
	At                            time.Time
	Admin, Action, Target, Detail string
}

// LogChange records what an admin did.
func (s *Store) LogChange(ctx context.Context, c Change) error {
	_, err := s.db.ExecContext(ctx, "INSERT INTO admin_log (at, admin, action, target, detail) VALUES (?, ?, ?, ?, ?)", s.unix(), c.Admin, c.Action, c.Target, c.Detail)
	return err
}

// Changes lists the latest admin changes.
func (s *Store) Changes(ctx context.Context, limit int) ([]Change, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT at, admin, action, target, detail FROM admin_log ORDER BY id DESC LIMIT ?", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Change
	for rows.Next() {
		var c Change
		var at int64
		if err := rows.Scan(&at, &c.Admin, &c.Action, &c.Target, &c.Detail); err != nil {
			return nil, err
		}
		c.At = when(at)
		out = append(out, c)
	}
	return out, rows.Err()
}

// domainClause limits a query to domains. Nil means all.
func domainClause(column string, domains []string) (string, []any) {
	if domains == nil {
		return "1 = 1", nil
	}
	in, args := inList(domains)
	return column + " IN " + in, args
}

const mailboxDomain = "substr(mailbox, instr(mailbox, '@') + 1)"

// Totals are the numbers on the overview page.
type Totals struct {
	Calls, Sends, Failures int
}

// Connected counts mailboxes and agents with active access.
func (s *Store) Connected(ctx context.Context, domains []string) (mailboxes, agents int, err error) {
	w, args := domainClause(mailboxDomain, domains)
	err = s.db.QueryRowContext(ctx, "SELECT COUNT(DISTINCT mailbox), COUNT(*) FROM grants WHERE revoked_at IS NULL AND "+w, args...).Scan(&mailboxes, &agents) //nolint:gosec // fixed text
	return
}

// Totals counts activity since a time.
func (s *Store) Totals(ctx context.Context, domains []string, since time.Time) (t Totals, err error) {
	w, args := domainClause("domain", domains)
	//nolint:gosec // fixed text
	err = s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(tool = 'send_message' AND result = 'ok'), 0), COALESCE(SUM(result NOT IN ('ok', 'waiting', 'repeated')), 0)
		FROM activity WHERE at >= ? AND `+w, append([]any{since.UnixMilli()}, args...)...).Scan(&t.Calls, &t.Sends, &t.Failures)
	return
}

// User is a mailbox that connected an agent at some time.
type User struct {
	Mailbox  string
	Agents   int
	UsedAt   time.Time
	SentHour int
	Blocked  bool
	Policy   bool // has its own policy
}

// Users lists mailboxes, most recently active first. search matches part of
// the address.
func (s *Store) Users(ctx context.Context, domains []string, search string) ([]User, error) {
	w, args := domainClause("domain", domains)
	args = append([]any{s.unix() - hour}, args...)
	//nolint:gosec // fixed text
	rows, err := s.db.QueryContext(ctx, `SELECT u.mailbox, u.agents, u.used, (SELECT COUNT(*) FROM sends s WHERE s.mailbox = u.mailbox AND s.counted_at > ?),
		EXISTS (SELECT 1 FROM blocked_mailboxes b WHERE b.mailbox = u.mailbox), EXISTS (SELECT 1 FROM policies p WHERE p.level = u.mailbox)
		FROM (SELECT mailbox, `+mailboxDomain+` AS domain, SUM(revoked_at IS NULL) AS agents, MAX(used_at) AS used FROM grants GROUP BY mailbox
			UNION ALL SELECT mailbox, `+mailboxDomain+`, 0, 0 FROM blocked_mailboxes WHERE mailbox NOT IN (SELECT mailbox FROM grants)) u
		WHERE `+w+` AND instr(u.mailbox, ?) > 0 ORDER BY u.used DESC, u.mailbox LIMIT 1000`, append(args, strings.ToLower(search))...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		var u User
		var used int64
		if err := rows.Scan(&u.Mailbox, &u.Agents, &used, &u.SentHour, &u.Blocked, &u.Policy); err != nil {
			return nil, err
		}
		u.UsedAt = when(used)
		out = append(out, u)
	}
	return out, rows.Err()
}

// ClientUse is an agent application with how many people use it.
type ClientUse struct {
	Client
	Status string
	Users  int
	UsedAt time.Time
}

// Clients lists applications that somebody connected or tried to connect.
func (s *Store) Clients(ctx context.Context) ([]ClientUse, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT c.id, c.name, c.kind, c.status, c.used_at, (SELECT COUNT(DISTINCT mailbox) FROM grants g WHERE g.client_id = c.id AND g.revoked_at IS NULL)
		FROM clients c WHERE c.used_at > 0 ORDER BY c.status = 'waiting' DESC, c.used_at DESC LIMIT 1000`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ClientUse
	for rows.Next() {
		var c ClientUse
		var used int64
		if err := rows.Scan(&c.ID, &c.Name, &c.Kind, &c.Status, &used, &c.Users); err != nil {
			return nil, err
		}
		c.UsedAt = when(used)
		out = append(out, c)
	}
	return out, rows.Err()
}

// Stored names a saved password: a grant's or a portal session's.
type Stored struct {
	Grant   string
	Session []byte
	Mailbox string
	Server  string
}

// StoredPasswords lists every saved password without its content.
func (s *Store) StoredPasswords(ctx context.Context) ([]Stored, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, NULL, mailbox, server FROM grants WHERE revoked_at IS NULL
		UNION ALL SELECT '', hash, mailbox, server FROM portal_sessions`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Stored
	for rows.Next() {
		var x Stored
		if err := rows.Scan(&x.Grant, &x.Session, &x.Mailbox, &x.Server); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}
