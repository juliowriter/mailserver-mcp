package app

import (
	"context"
	"database/sql"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/juliowriter/mailserver-mcp/internal/config"
	"github.com/juliowriter/mailserver-mcp/internal/providers"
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

func TestMain(m *testing.M) {
	clean, err := testmail.TrustAsSystem()
	if err != nil {
		panic(err)
	}
	code := m.Run()
	clean()
	os.Exit(code)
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

const org = "olga@example.org"

// fields returns the form for a server on a test mail server.
func fields(m *testmail.Server, id string, domains ...string) url.Values {
	c := m.Config
	return url.Values{"id": {id}, "name": {"Our provider"}, "domains": {strings.Join(domains, "\n")}, "access_mode": {"domain"}, "username_format": {"email"}, "save_sent": {"1"}, "other_ports": {"1"},
		"imap_host": {c.IMAPHost}, "imap_port": {strconv.Itoa(c.IMAPPort)}, "imap_tls": {c.IMAPTLS}, "smtp_host": {c.SMTPHost}, "smtp_port": {strconv.Itoa(c.SMTPPort)}, "smtp_tls": {c.SMTPTLS}}
}

// confirmed sends a form that needs the passkey, and checks that it does.
func (b *browser) confirmed(path string, f url.Values) (int, string) {
	b.e.t.Helper()
	if status, body := b.do("POST", path, f, nil, ""); status != 200 || !strings.Contains(body, "Confirm with your passkey") {
		b.e.t.Fatalf("%s didn't ask for the passkey: %d %s", path, status, body)
	}
	if status, body := b.ceremony("confirm", ""); status != 200 {
		b.e.t.Fatal(status, body)
	}
	return b.do("POST", path, f, nil, "")
}

var serverID = regexp.MustCompile(`/admin/servers/(s_[A-Za-z0-9_-]+)`)

func (b *browser) addServer(f url.Values) string {
	b.e.t.Helper()
	if status, body := b.confirmed("/admin/servers/save", f); status != 303 {
		b.e.t.Fatal(status, body)
	}
	_, body := b.do("GET", "/admin/servers", nil, nil, "")
	m := serverID.FindStringSubmatch(body)
	if m == nil {
		b.e.t.Fatal("not listed")
	}
	return m[1]
}

func (b *browser) test(id, address, password string) string {
	b.e.t.Helper()
	status, body := b.do("POST", "/admin/servers/"+id+"/test", url.Values{"email": {address}, "password": {password}}, nil, "")
	if status != 200 {
		b.e.t.Fatal(status, body)
	}
	return body
}

func (e *env) signInStatus(address string) int {
	b := &browser{e: e}
	status, _ := b.do("POST", "/portal/login", url.Values{"email": {address}, "password": {"pw-" + address}}, nil, "")
	return status
}

func TestServerFromTheDashboard(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	other := testmail.Start(t, testmail.Options{MaxSize: 1 << 20})
	other.AddUser(t, org, "pw-"+org)
	b := e.admin("Ana", store.RoleOwner)
	f := fields(other, "", "example.org")
	id := b.addServer(f)
	path := "/admin/servers/" + id

	// It is off until a test passes.
	if e.signInStatus(org) != 401 || other.Logins() != 0 {
		t.Error("an untested server is in use")
	}
	if status, _ := b.do("POST", path+"/enable", url.Values{"on": {"1"}}, nil, ""); status != 400 {
		t.Error("switched on without a test", status)
	}
	const secret = "wrong-test-password"
	if body := b.test(id, org, secret); !strings.Contains(body, "The test failed") || strings.Contains(body, secret) {
		t.Error("failed login")
	}
	if body := b.test(id, alice, secret); !strings.Contains(body, "can&#39;t sign in through this server") {
		t.Error("a password for another server's mailbox was tried")
	}
	if n := other.Logins(); n > 2 { // IMAP and SMTP
		t.Errorf("%d logins", n)
	}
	if body := b.test(id, "", ""); !strings.Contains(body, "The test passed") || strings.Contains(body, "Moving messages") || !strings.Contains(body, "private address") {
		t.Error("test without a login:", body)
	}
	if body := b.test(id, org, "pw-"+org); !strings.Contains(body, "The test passed") || !strings.Contains(body, "Moving messages") {
		t.Error("test with a login:", body)
	}
	if strings.Contains(e.stored(), secret) || strings.Contains(e.stored(), "pw-"+org) {
		t.Error("the test password was stored or logged")
	}
	if status, body := b.confirmed(path+"/enable", url.Values{"on": {"1"}}); status != 303 {
		t.Fatal(status, body)
	}

	// Both servers work side by side.
	_, ta := e.connect(alice)
	_, to := e.connect(org)
	if got := e.call(to.Access, "list_folders", nil); !strings.Contains(got, "INBOX") {
		t.Fatal(got)
	}

	// Off: refused with a reason, and back without connecting again.
	if status, _ := b.do("POST", path+"/enable", url.Values{"on": {"0"}}, nil, ""); status != 303 {
		t.Fatal(status)
	}
	if other.Open() != 0 {
		time.Sleep(50 * time.Millisecond)
		if n := other.Open(); n != 0 {
			t.Errorf("%d connections still open", n)
		}
	}
	if got := e.call(to.Access, "list_folders", nil); !strings.HasPrefix(got, "mail_server_disabled") {
		t.Error(got)
	}
	if got := e.call(ta.Access, "list_folders", nil); !strings.Contains(got, "INBOX") {
		t.Error("the other server is affected:", got)
	}
	if e.signInStatus(org) != 401 {
		t.Error("sign-in works while the server is off")
	}
	if status, _ := b.confirmed(path+"/enable", url.Values{"on": {"1"}}); status != 303 {
		t.Fatal(status)
	}
	if got := e.call(to.Access, "list_folders", nil); !strings.Contains(got, "INBOX") {
		t.Error("after switching on:", got)
	}

	// A name keeps access. A new host ends it before anything is sent there.
	f.Set("id", id)
	f.Set("name", "New name")
	if status, _ := b.confirmed("/admin/servers/save", f); status != 303 || e.active() != 2 {
		t.Error("renaming ended access", status)
	}
	evil := testmail.Start(t, testmail.Options{MaxSize: 1 << 20})
	evil.AddUser(t, org, "pw-"+org)
	moved := fields(evil, id, "example.org")
	if _, body := b.do("POST", "/admin/servers/save", moved, nil, ""); !strings.Contains(body, "end access for 1 connected agent") {
		t.Error("the passkey page doesn't say what ends")
	}
	if status, _ := b.confirmed("/admin/servers/save", moved); status != 303 {
		t.Fatal(status)
	}
	if _, err := e.agent(to.Access); err == nil || e.active() != 1 || evil.Logins() != 0 {
		t.Errorf("after moving: %d active, %d logins at the new host", e.active(), evil.Logins())
	}
	if body := b.test(id, "", ""); !strings.Contains(body, "The test passed") {
		t.Error("the new host can't be tested")
	}

	// Removal ends access too.
	if status, _ := b.confirmed(path+"/enable", url.Values{"on": {"1"}}); status != 303 {
		t.Fatal(status)
	}
	e.connect(org)
	if status, _ := b.confirmed(path+"/delete", url.Values{}); status != 303 || e.active() != 1 {
		t.Error("removing", status, e.active())
	}
	if _, body := b.do("GET", "/admin/admins", nil, nil, ""); !strings.Contains(body, "removed mail server") || !strings.Contains(body, "tested mail server") {
		t.Error("the changes are missing from the admin log")
	}
	if ms, _ := e.app.Store.MailServers(ctx); len(ms) != 0 {
		t.Error("still stored")
	}
}

// Every form a server can't be saved with explains why and keeps what was
// typed.
func TestServerFormRefusals(t *testing.T) {
	e := setup(t)
	b := e.admin("Ana", store.RoleOwner)
	for want, change := range map[string]url.Values{
		"unusual ports":                {"other_ports": {""}},
		"already belongs to":           {"domains": {"example.com"}},
		"list the addresses":           {"domains": {"yahoo.com"}},
		"works with one domain only":   {"domains": {"example.org example.net"}, "username_format": {"local_part"}},
		"Only the config file can use": {"domains": {"*"}},
		"needs at least one entry":     {"access_mode": {"listed"}},
		"host names only":              {"imap_host": {"https://mail.example.org/"}},
		"whole numbers":                {"smtp_port": {"x"}},
	} {
		f := fields(e.mail, "", "example.org")
		maps.Copy(f, change)
		if status, body := b.do("POST", "/admin/servers/save", f, nil, ""); status != 200 || !strings.Contains(body, want) || !strings.Contains(body, `value="Our provider"`) {
			t.Errorf("%s: %d", want, status)
		}
	}
	for _, p := range []string{"/edit", ""} {
		if status, body := b.do("GET", "/admin/servers/config:example.com"+p, nil, nil, ""); (p == "") != (status == 200) || strings.Contains(body, "/delete") {
			t.Errorf("config server %q: %d", p, status)
		}
	}
}

func TestServerDetection(t *testing.T) {
	e := setup(t)
	b := e.admin("Ana", store.RoleOwner)
	p := providers.All()[0]
	for want, f := range map[string]providers.Found{
		`value="` + p.IMAPHost + `"`:     {Presets: []providers.Preset{p}},
		"None of these":                  {Presets: []providers.Preset{p, p}},
		"Use the Gmail":                  {Unsupported: "Google"},
		"Use the Outlook":                {Unsupported: "Microsoft"},
		`value="imap.found.example"`:     {Server: &config.Server{IMAPHost: "imap.found.example", IMAPPort: 993}},
		`placeholder="imap.example.com"`: {},
	} {
		e.app.dash.Detect = func(context.Context, string) providers.Found { return f }
		if status, body := b.do("GET", "/admin/servers/new?domain=Example.org", nil, nil, ""); status != 200 || !strings.Contains(body, want) || !strings.Contains(body, "example.org") {
			t.Errorf("%s: %d", want, status)
		}
	}
	if _, body := b.do("GET", "/admin/servers/new?domain=example.com", nil, nil, ""); !strings.Contains(body, "already belongs to") {
		t.Error("a domain in use was accepted")
	}
}
