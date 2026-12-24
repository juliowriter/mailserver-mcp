package app

import (
	"context"
	"database/sql"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juliowriter/mailserver-mcp/internal/config"
	"github.com/juliowriter/mailserver-mcp/internal/store"
	"github.com/juliowriter/mailserver-mcp/internal/testmail"
)

func (e *env) active() int {
	e.t.Helper()
	gs, err := e.app.Store.Grants(context.Background(), store.GrantFilter{Active: true})
	if err != nil {
		e.t.Fatal(err)
	}
	return len(gs)
}

func (e *env) exec(q string, args ...any) {
	e.t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(e.cfg.DataDir, "mailserver-mcp.db"))
	if err != nil {
		e.t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(q, args...); err != nil {
		e.t.Fatal(err)
	}
}

// A password given for one server must never reach another, whichever way the
// domain got there.
func TestMovedServerGetsNoPassword(t *testing.T) {
	for name, forge := range map[string]bool{"config edit": false, "forged fingerprint": true} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			c, tk := e.connect(alice, "mail.read", "mail.draft")
			code := e.code(c, alice, "mail.read")
			b := e.portal(alice)
			if status, _ := b.do("GET", "/portal", nil, nil, ""); status != 200 {
				t.Fatal("portal sign-in failed")
			}
			other := testmail.Start(t, testmail.Options{MaxSize: 1 << 20})
			other.AddUser(t, alice, "pw-"+alice)
			if forge { // even someone who can write to the database gains nothing
				for _, table := range []string{"grants", "portal_sessions"} {
					e.exec("UPDATE "+table+" SET server = ?", other.Config.Fingerprint())
				}
			}
			e.cfg.Servers = []config.Server{*other.Config}
			e.start()
			if n := e.active(); !forge && n != 0 {
				t.Errorf("%d grants survived", n)
			}
			if _, err := e.agent(tk.Access); err == nil {
				t.Error("the access token still works")
			}
			if !forge {
				if x := e.token("grant_type", "refresh_token", "client_id", c, "refresh_token", tk.Refresh); x.Error != "invalid_grant" {
					t.Errorf("refresh: %+v", x)
				}
				if x := e.exchange(c, code); x.Error != "invalid_grant" {
					t.Errorf("code: %+v", x)
				}
			}
			if status, _ := b.do("GET", "/portal", nil, nil, ""); status != 303 {
				t.Errorf("portal session still works: %d", status)
			}
			if n := other.Logins(); n != 0 {
				t.Errorf("the new server saw %d logins", n)
			}
		})
	}
}

func TestRestartKeepsAccess(t *testing.T) {
	e := setup(t)
	_, tk := e.connect(alice)
	e.start()
	if got := e.call(tk.Access, "list_folders", nil); !strings.Contains(got, "INBOX") {
		t.Error(got)
	}
	e.exec("UPDATE grants SET server = ''") // as after an upgrade from v0.9.0-rc.1
	e.start()
	if e.active() != 0 {
		t.Error("a grant without a server survived")
	}
}

func TestListedAddresses(t *testing.T) {
	e := setup(t)
	_, tk := e.connect(bob)
	e.cfg.Servers[0].AccessMode, e.cfg.Servers[0].Addresses = config.AccessListed, []string{alice}
	e.start()
	if _, err := e.agent(tk.Access); err == nil || e.active() != 0 {
		t.Error("an address that is no longer listed keeps its access")
	}
	before := e.mail.Logins()
	c := e.register(redirect)
	try := func(address, password string) string {
		status, _, body := e.post("/authorize", with(e.params(c), "action", "allow", "email", address, "password", password, "grant", "mail.read"))
		if status != 401 {
			t.Errorf("%s: %d", address, status)
		}
		return strings.ReplaceAll(body, url.QueryEscape(address), "")
	}
	unlisted, wrong := try(bob, "pw-"+bob), try(alice, "wrong")
	if strings.ReplaceAll(unlisted, bob, "") != strings.ReplaceAll(wrong, alice, "") {
		t.Error("an unlisted address and a wrong password look different")
	}
	if n := e.mail.Logins() - before; n != 1 {
		t.Errorf("%d logins reached the server, want 1", n)
	}
	e.connect(alice)
}

func TestLocalPartLogin(t *testing.T) {
	e := setup(t)
	e.mail.AddUser(t, "carol", "pw-carol@example.com")
	e.cfg.Servers[0].UsernameFormat = config.UserLocal
	e.start()
	_, tk := e.connect("carol@example.com")
	if got := e.call(tk.Access, "list_folders", nil); !strings.Contains(got, "INBOX") {
		t.Error(got)
	}
}
