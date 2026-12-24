package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func open(t *testing.T) (*Store, *time.Time) {
	t.Helper()
	s, err := Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	now := time.Unix(1_800_000_000, 0)
	s.Now = func() time.Time { return now }
	return s, &now
}

func TestGrantLifecycle(t *testing.T) {
	s, now := open(t)
	ctx := context.Background()
	if err := s.CreateGrant(ctx, Grant{ID: "g", Mailbox: "a@b.c", ClientID: "c", Scopes: []string{"x", "y"}, Secret: []byte("s")},
		Code{Hash: []byte("code"), Wrapped: []byte("w"), ExpiresAt: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	g, _, reused, err := s.UseCode(ctx, []byte("code"))
	if err != nil || reused || len(g.Scopes) != 2 {
		t.Fatal(g, reused, err)
	}
	if _, c, reused, err := s.UseCode(ctx, []byte("code")); err != nil || !reused || c.Wrapped != nil {
		t.Fatal("reuse was not noticed", err)
	}
	tok := func(h, kind string, d time.Duration) Token {
		return Token{Hash: []byte(h), Kind: kind, Wrapped: []byte("w"), ExpiresAt: now.Add(d)}
	}
	if err := s.AddTokens(ctx, "g", nil, 0, tok("a1", Access, time.Hour), tok("r1", Refresh, 720*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.AddTokens(ctx, "g", []byte("r1"), 30*time.Second, tok("a2", Access, time.Hour), tok("r2", Refresh, 720*time.Hour)); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(time.Minute)
	if ended, err := s.Cleanup(ctx, 30*time.Second); err != nil || len(ended) != 0 {
		t.Fatal(ended, err)
	}
	if _, _, err := s.Token(ctx, []byte("a1"), Access); err == nil {
		t.Error("the replaced access token still works after the grace time")
	}
	if _, r, err := s.Token(ctx, []byte("r1"), Refresh); err != nil || r.Wrapped != nil || r.ReplacedAt.IsZero() {
		t.Error("the replaced refresh token must keep its hash and lose its key", err)
	}
	*now = now.Add(800 * time.Hour)
	if ended, err := s.Cleanup(ctx, 30*time.Second); err != nil || len(ended) != 1 {
		t.Fatal("an idle grant did not expire", ended, err)
	}
	if gs, _ := s.Grants(ctx, GrantFilter{Active: true}); len(gs) != 0 {
		t.Error("expired grant is active")
	}
	if err := s.AddTokens(ctx, "g", nil, 0, tok("a3", Access, time.Hour)); err == nil {
		t.Error("tokens were added to an ended grant")
	}
}

func TestReopenAndBackup(t *testing.T) {
	dir := t.TempDir()
	for range 2 {
		s, err := Open(context.Background(), dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Backup(context.Background(), filepath.Join(t.TempDir(), "copy.db")); err != nil {
			t.Fatal(err)
		}
		_ = s.Close()
	}
}
