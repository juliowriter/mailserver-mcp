package servers

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/juliowriter/mailserver-mcp/internal/config"
	"github.com/juliowriter/mailserver-mcp/internal/store"
)

func server(t *testing.T, host string, domains ...string) config.Server {
	t.Helper()
	s := config.Server{Domains: domains, IMAPHost: host, SMTPHost: host}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestFor(t *testing.T) {
	r := New([]config.Server{server(t, "rest", "*"), server(t, "a", "example.com", "münchen.example")})
	for address, want := range map[string]string{
		"me@example.com": "a", "Me@EXAMPLE.com": "a", "me@xn--mnchen-3ya.example": "a", "me@else.org": "rest",
		"nodomain": "", "@example.com": "", "me@": "",
	} {
		s, ok := r.For(address)
		if ok != (want != "") || (ok && s.IMAPHost != want) {
			t.Errorf("%q: %v %v", address, s, ok)
		}
	}
	if id := r.All()[1].ID; id != "config:example.com" {
		t.Error(id)
	}
}

func registry(t *testing.T, list ...config.Server) (*Registry, *store.Store, *int) {
	t.Helper()
	st, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	r, err := Open(t.Context(), list, st)
	if err != nil {
		t.Fatal(err)
	}
	n := new(int)
	r.Changed = func(context.Context) error { *n++; return nil }
	return r, st, n
}

func TestDashboardServers(t *testing.T) {
	ctx := t.Context()
	r, st, changes := registry(t, server(t, "conf", "example.com"), server(t, "rest", "*"))
	id, err := r.Save(ctx, "", server(t, "dash", "example.org", "example.net"))
	if err != nil {
		t.Fatal(err)
	}
	host := func(a string) string { s, _ := r.For(a); return s.IMAPHost }
	if host("a@example.com") != "conf" || host("a@example.org") != "dash" || host("a@other.org") != "rest" {
		t.Error("both sources don't work side by side")
	}
	e, _ := r.Get(id)
	if !e.Disabled || e.Source != Dashboard || r.Enable(ctx, id, true) == nil {
		t.Error("a new server can be used before a test")
	}
	if err := errors.Join(r.Tested(ctx, id, e.Fingerprint(), true), r.Enable(ctx, id, true)); err != nil {
		t.Fatal(err)
	}
	// A new name or domain keeps it on. A new host switches it off.
	s := server(t, "dash", "example.org")
	s.Name = "New name"
	if _, err := r.Save(ctx, id, s); err != nil {
		t.Fatal(err)
	}
	if e, _ = r.Get(id); e.Disabled || !e.TestOK || e.Title() != "New name" || host("a@example.net") != "rest" {
		t.Errorf("after renaming: %+v", e)
	}
	old := e.Fingerprint()
	if _, err := r.Save(ctx, id, server(t, "elsewhere", "example.org")); err != nil {
		t.Fatal(err)
	}
	if e, _ = r.Get(id); !e.Disabled || e.TestOK || r.Enable(ctx, id, true) == nil || r.Tested(ctx, id, old, true) == nil {
		t.Errorf("after a new host: %+v", e)
	}
	if *changes != 5 {
		t.Errorf("%d changes announced", *changes)
	}

	local := server(t, "x", "b.example")
	local.UsernameFormat, local.Domains = config.UserLocal, []string{"b.example", "c.example"}
	for name, s := range map[string]config.Server{
		"config domain": server(t, "x", "example.com"), "taken domain": server(t, "x", "example.org"), "any domain": server(t, "x", "*"),
		"public domain": server(t, "x", "yahoo.com"), "no domain": server(t, "x"), "same twice": server(t, "x", "d.example", "D.example"), "shared login name": local,
	} {
		var p Problem
		if _, err := r.Save(ctx, "", s); !errors.As(err, &p) {
			t.Errorf("%s: %v", name, err)
		}
	}
	listed := server(t, "x", "yahoo.com")
	listed.AccessMode, listed.Addresses = config.AccessListed, []string{"Me@Yahoo.com"}
	if _, err := r.Save(ctx, "", listed); err != nil {
		t.Error(err)
	}
	if _, ok := r.For("me@yahoo.com"); !ok {
		t.Error("listed address refused")
	}
	if _, ok := r.For("you@yahoo.com"); ok {
		t.Error("unlisted address accepted, or passed on to the * server")
	}
	if r.Delete(ctx, "config:example.com") == nil || r.Enable(ctx, "config:example.com", false) == nil {
		t.Error("a config server was changed")
	}

	// The next start sees the same servers, and refuses a clash.
	if r, err := Open(ctx, nil, st); err != nil || len(r.All()) != 2 {
		t.Error(err)
	}
	if _, err := Open(ctx, []config.Server{server(t, "clash", "example.org")}, st); err == nil || !strings.Contains(err.Error(), "clash") || !strings.Contains(err.Error(), "elsewhere") {
		t.Errorf("clash: %v", err)
	}
	if err := r.Delete(ctx, id); err != nil {
		t.Error(err)
	}
	if host("a@example.org") != "rest" {
		t.Error("deleted server still used")
	}
}
