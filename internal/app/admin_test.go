package app

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/juliowriter/mailserver-mcp/internal/admin"
	"github.com/juliowriter/mailserver-mcp/internal/rules"
	"github.com/juliowriter/mailserver-mcp/internal/store"
)

// passkey is a software authenticator.
type passkey struct {
	key    *ecdsa.PrivateKey
	id     []byte
	handle []byte
	count  uint32
}

var b64 = base64.RawURLEncoding

func (k *passkey) authData(rp string, attested []byte) []byte {
	k.count++
	h := sha256.Sum256([]byte(rp))
	flags := byte(0x05) // present and verified
	if attested != nil {
		flags |= 0x40
	}
	out := append(h[:], flags)
	return append(binary.BigEndian.AppendUint32(out, k.count), attested...)
}

func client(kind, challenge, origin string) []byte {
	b, _ := json.Marshal(map[string]any{"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": false})
	return b
}

func (k *passkey) create(challenge, handle, rp, origin string) any {
	k.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k.id = make([]byte, 16)
	_, _ = rand.Read(k.id)
	k.handle, _ = b64.DecodeString(handle)
	pub, _ := k.key.PublicKey.Bytes() // 4, X, Y
	cose, _ := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: pub[1:33], -3: pub[33:]})
	att := append(make([]byte, 16), 0, 16)
	att = append(append(att, k.id...), cose...)
	obj, _ := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": k.authData(rp, att)})
	return map[string]any{"id": b64.EncodeToString(k.id), "rawId": b64.EncodeToString(k.id), "type": "public-key",
		"response": map[string]any{"attestationObject": b64.EncodeToString(obj), "clientDataJSON": b64.EncodeToString(client("webauthn.create", challenge, origin))}}
}

func (k *passkey) get(challenge, rp, origin string) any {
	cd, ad := client("webauthn.get", challenge, origin), k.authData(rp, nil)
	h := sha256.Sum256(cd)
	d := sha256.Sum256(append(bytes.Clone(ad), h[:]...))
	sig, _ := ecdsa.SignASN1(rand.Reader, k.key, d[:])
	return map[string]any{"id": b64.EncodeToString(k.id), "rawId": b64.EncodeToString(k.id), "type": "public-key",
		"response": map[string]any{"authenticatorData": b64.EncodeToString(ad), "clientDataJSON": b64.EncodeToString(cd), "signature": b64.EncodeToString(sig), "userHandle": b64.EncodeToString(k.handle)}}
}

// browser is an admin's browser with a passkey.
type browser struct {
	e      *env
	cookie string
	key    passkey
}

func (b *browser) do(method, path string, form url.Values, js any, setup string) (int, string) {
	b.e.t.Helper()
	var body io.Reader
	typ := ""
	if form != nil {
		body, typ = strings.NewReader(form.Encode()), "application/x-www-form-urlencoded"
	}
	if js != nil {
		j, _ := json.Marshal(js)
		body, typ = bytes.NewReader(j), "application/json"
	}
	req, err := http.NewRequest(method, b.e.web.URL+path, body)
	if err != nil {
		b.e.t.Fatal(err)
	}
	if typ != "" {
		req.Header.Set("Content-Type", typ)
	}
	req.Header.Set("X-Setup-Token", setup)
	if b.cookie != "" {
		req.Header.Set("Cookie", b.cookie)
	}
	res, err := noFollow.Do(req)
	if err != nil {
		b.e.t.Fatal(err)
	}
	defer res.Body.Close()
	for _, c := range res.Cookies() {
		if c.MaxAge > 0 {
			b.cookie = c.Name + "=" + c.Value
		}
	}
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(out)
}

// ceremony runs a passkey exchange and returns the final status.
func (b *browser) ceremony(kind, setup string) (int, string) {
	b.e.t.Helper()
	status, body := b.do("POST", "/admin/"+kind+"/begin", nil, map[string]any{}, setup)
	if status != 200 {
		return status, body
	}
	var o struct {
		ID      string
		Options struct {
			PublicKey struct {
				Challenge string
				User      struct{ ID string }
			}
		}
	}
	if err := json.Unmarshal([]byte(body), &o); err != nil {
		b.e.t.Fatal(err)
	}
	u, _ := url.Parse(b.e.web.URL)
	var answer any
	if kind == "setup" {
		answer = b.key.create(o.Options.PublicKey.Challenge, o.Options.PublicKey.User.ID, u.Hostname(), b.e.web.URL)
	} else {
		answer = b.key.get(o.Options.PublicKey.Challenge, u.Hostname(), b.e.web.URL)
	}
	return b.do("POST", "/admin/"+kind+"/finish?id="+url.QueryEscape(o.ID), nil, answer, setup)
}

func (e *env) invite(name, role string, domains ...string) string {
	e.t.Helper()
	a, token, link, err := admin.NewInvite(e.web.URL, name, role, domains)
	if err != nil {
		e.t.Fatal(err)
	}
	if old, err := e.app.Store.Admin(context.Background(), name); err == nil {
		a = *old
	}
	if err := e.app.Store.InviteAdmin(context.Background(), a, token, e.app.Store.Now().Add(admin.InviteLife)); err != nil {
		e.t.Fatal(err)
	}
	return link[strings.Index(link, "#")+1:]
}

func (e *env) admin(name, role string, domains ...string) *browser {
	e.t.Helper()
	b := &browser{e: e}
	if status, body := b.ceremony("setup", e.invite(name, role, domains...)); status != 200 {
		e.t.Fatalf("setup: %d %s", status, body)
	}
	return b
}

func TestPasskeys(t *testing.T) {
	e := setup(t)
	token := e.invite("Ana", store.RoleOwner)
	b := &browser{e: e}
	if status, body := b.ceremony("setup", token); status != 200 {
		t.Fatal(status, body)
	}
	if status, _ := b.do("GET", "/admin", nil, nil, ""); status != 200 {
		t.Fatal("not signed in", status)
	}
	other := &browser{e: e}
	if status, _ := other.ceremony("setup", token); status != 410 {
		t.Error("a setup link worked twice", status)
	}
	late := e.invite("Ben", store.RoleViewer)
	e.forward(16 * time.Minute)
	if status, _ := other.ceremony("setup", late); status != 410 {
		t.Error("an old setup link worked", status)
	}

	b.cookie = ""
	if status, body := b.ceremony("login", ""); status != 200 {
		t.Fatal("sign in", status, body)
	}
	stranger := &browser{e: e, key: b.key}
	stranger.key.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if status, _ := stranger.ceremony("login", ""); status != 401 {
		t.Error("another key signed in", status)
	}
	old := *b
	lost := e.invite("Ana", store.RoleOwner)
	if status, body := (&browser{e: e}).ceremony("setup", lost); status != 200 {
		t.Fatal("recovery", status, body)
	}
	if status, _ := old.do("GET", "/admin", nil, nil, ""); status != 303 {
		t.Error("recovery must end old sessions", status)
	}
	old.cookie = ""
	if status, _ := old.ceremony("login", ""); status != 401 {
		t.Error("the lost passkey still works", status)
	}
	e2 := e.admin("Cy", store.RoleOwner)
	e.forward(9 * time.Hour)
	if status, _ := e2.do("GET", "/admin", nil, nil, ""); status != 303 {
		t.Error("a session outlived 8 hours", status)
	}
}

// Each role on every route. A new route must be added here on purpose.
func TestRolesOnEveryRoute(t *testing.T) {
	e := setup(t)
	e.connect(alice)
	src, err := os.ReadFile("../admin/admin.go")
	if err != nil {
		t.Fatal(err)
	}
	const o, d, v = store.RoleOwner, store.RoleDomain, store.RoleViewer
	want := map[string]string{ // roles that may use the route
		"POST /admin/confirm/begin": o + d + v, "POST /admin/confirm/finish": o + d + v, "POST /admin/logout": o + d + v,
		"GET /admin": o + d + v, "POST /admin/pause": o, "GET /admin/users": o + d + v, "GET /admin/users/{mailbox}": o + d + v,
		"POST /admin/users/{mailbox}/block": o + d, "POST /admin/users/{mailbox}/revoke": o + d,
		"GET /admin/agents": o + v, "POST /admin/agents/status": o, "POST /admin/agents/new": o,
		"GET /admin/servers": o + d + v, "GET /admin/servers/new": o, "POST /admin/servers/save": o, "GET /admin/servers/{id}": o + d + v, "GET /admin/servers/{id}/edit": o,
		"POST /admin/servers/{id}/test": o, "POST /admin/servers/{id}/enable": o, "POST /admin/servers/{id}/delete": o,
		"GET /admin/policies": o + d + v, "GET /admin/policies/edit": o + d, "POST /admin/policies/edit": o + d,
		"GET /admin/activity": o + d + v, "POST /admin/activity/export": o + d + v, "POST /admin/activity/retention": o,
		"GET /admin/health": o + v, "POST /admin/health": o, "GET /admin/admins": o + v, "POST /admin/admins/invite": o, "POST /admin/admins/remove": o,
	}
	open := map[string]bool{"GET /admin/login": true, "POST /admin/login/begin": true, "POST /admin/login/finish": true, "GET /admin/setup": true, "POST /admin/setup/begin": true, "POST /admin/setup/finish": true}
	found := regexp.MustCompile(`\{"((?:GET|POST) [^"]+)", `).FindAllStringSubmatch(string(src), -1)
	if len(found) != len(want)+len(open) {
		t.Fatalf("%d routes in the code, %d in this test", len(found), len(want)+len(open))
	}
	bs := map[string]*browser{"": {e: e}}
	for role, dom := range map[string][]string{o: nil, d: {"example.com"}, v: nil} {
		bs[role] = e.admin("admin "+role, role, dom...)
	}
	for _, m := range found {
		if open[m[1]] {
			continue
		}
		if _, ok := want[m[1]]; !ok {
			t.Errorf("%s is not in this test", m[1])
			continue
		}
		method, path, _ := strings.Cut(strings.NewReplacer("{mailbox}", alice, "{id}", "config:example.com").Replace(m[1]), " ")
		for role, b := range bs {
			if role != "" && path == "/admin/logout" {
				continue
			}
			var f url.Values
			if method == "POST" {
				f = url.Values{"level": {"example.com"}}
			} else if strings.HasSuffix(path, "/edit") {
				path += "?level=example.com"
			}
			status, _ := b.do(method, path, f, nil, "")
			path, _, _ = strings.Cut(path, "?")
			switch {
			case role == "" && status != 303 && status != 401:
				t.Errorf("%s without sign-in: %d", m[1], status)
			case role != "" && strings.Contains(want[m[1]], role) && (status == 403 || status >= 500):
				t.Errorf("%s as %s: %d", m[1], role, status)
			case role != "" && !strings.Contains(want[m[1]], role) && status != 403:
				t.Errorf("%s as %s: %d, want 403", m[1], role, status)
			}
		}
	}
}

func TestDomainAdminSeesOnlyTheirDomain(t *testing.T) {
	e := setup(t)
	e.connect(alice)
	b := e.admin("Dom", store.RoleDomain, "other.example")
	ctx := context.Background()
	_ = e.app.Store.SetPolicy(ctx, "example.com", rules.Settings{SendsPerHour: ptr(7)})
	_ = e.app.Store.AddActivity(ctx, store.Activity{At: time.Now(), Mailbox: alice, ClientName: "x", Tool: "get_message", Result: "ok"})
	for _, p := range []string{"/admin", "/admin/users", "/admin/users?q=alice", "/admin/servers", "/admin/policies", "/admin/activity", "/admin/activity?user=" + alice} {
		status, body := b.do("GET", p, nil, nil, "")
		if status != 200 || strings.Contains(strings.ReplaceAll(body, `value="`+alice, ""), "example.com") || strings.Contains(body, "Test agent") {
			t.Errorf("%s: %d shows another domain", p, status)
		}
	}
	for _, r := range [][2]string{{"GET", "/admin/users/" + alice}, {"GET", "/admin/servers/config:example.com"}, {"POST", "/admin/users/" + alice + "/block"}, {"POST", "/admin/users/" + alice + "/revoke"}} {
		if status, _ := b.do(r[0], r[1], url.Values{"on": {"1"}}, nil, ""); status != 404 {
			t.Errorf("%s: %d", r[1], status)
		}
	}
	for _, level := range []string{"", "example.com", alice} {
		if status, _ := b.do("POST", "/admin/policies/edit", url.Values{"level": {level}, "mode": {"direct"}}, nil, ""); status != 403 {
			t.Errorf("policy %q: %d", level, status)
		}
	}
	if gs, _ := e.app.Store.Grants(ctx, store.GrantFilter{Active: true}); len(gs) != 1 {
		t.Error("the agent of another domain was revoked")
	}
}

func TestLooseningNeedsThePasskeyAgain(t *testing.T) {
	e := setup(t)
	b := e.admin("Ana", store.RoleOwner)
	ctx := context.Background()
	mode := func() rules.Mode {
		p, _ := e.app.Store.Policies(ctx)
		return rules.Resolve(p.Global, rules.Settings{}, rules.Settings{}).Mode
	}
	loose := url.Values{"mode": {"direct"}, "own_scopes": {"1"}, "scope": rules.AllScopes, "who": {"all"}}
	status, body := b.do("POST", "/admin/policies/edit", loose, nil, "")
	if mode() != rules.DraftsOnly || status != 200 || !strings.Contains(body, "Confirm with your passkey") || !strings.Contains(body, `name="mode" value="direct"`) {
		t.Fatalf("%d: loosened without a passkey, or no question", status)
	}
	if status, body := b.ceremony("confirm", ""); status != 200 {
		t.Fatal(status, body)
	}
	if status, _ := b.do("POST", "/admin/policies/edit", loose, nil, ""); status != 303 || mode() != rules.Direct {
		t.Fatal("not saved after confirming", status, mode())
	}
	tight := url.Values{"mode": {"approval"}, "own_scopes": {"1"}, "scope": rules.AllScopes, "who": {"all"}, "lock": rules.Fields}
	if status, _ := b.do("POST", "/admin/policies/edit", tight, nil, ""); status != 303 || mode() != rules.Approval {
		t.Fatal("tightening must not ask", status)
	}
	delete(tight, "lock")
	for _, f := range [][2]any{{"/admin/policies/edit", tight}, {"/admin/activity/export", url.Values{}}, {"/admin/admins/invite", url.Values{"name": {"Eve"}, "role": {"owner"}}}} {
		if _, body := b.do("POST", f[0].(string), f[1].(url.Values), nil, ""); !strings.Contains(body, "Confirm with your passkey") {
			t.Errorf("%s didn't ask for the passkey", f[0])
		}
	}
	if _, body := b.do("GET", "/admin/admins", nil, nil, ""); !strings.Contains(body, "changed policy") || strings.Contains(body, "Eve") {
		t.Error("admin log is wrong")
	}
	if status, body := b.ceremony("confirm", ""); status != 200 {
		t.Fatal(status, body)
	}
	if status, body := b.do("POST", "/admin/activity/export", url.Values{}, nil, ""); status != 200 || !strings.HasPrefix(body, "time,user,agent") {
		t.Error("export", status, body)
	}
}

// No admin page may show subjects, bodies, file names or attachments.
func TestAdminPagesShowNoContent(t *testing.T) {
	e := setup(t)
	e.policy(rules.Settings{Mode: ptr(rules.Approval)})
	_, tk := e.connect(alice, "mail.read", "mail.draft", "mail.send")
	a := msg("k", "x@example.org")
	a["subject"], a["attachments"] = "secret-subject", []any{map[string]any{"filename": "secret-name.txt", "content_base64": "c2VjcmV0"}}
	has(t, e.call(tk.Access, "send_message", a), "waiting")
	e.call(tk.Access, "search_messages", map[string]any{"subject": "secret-subject"})
	e.call(tk.Access, "get_message", map[string]any{"message_id": idForm.FindStringSubmatch(e.call(tk.Access, "search_messages", nil))[1]})
	b := e.admin("Ana", store.RoleOwner)
	for _, p := range []string{"/admin", "/admin/users", "/admin/users/" + alice, "/admin/agents", "/admin/servers", "/admin/servers/config:example.com", "/admin/policies", "/admin/policies/edit", "/admin/policies/edit?level=" + alice, "/admin/activity", "/admin/health", "/admin/admins"} {
		status, body := b.do("GET", p, nil, nil, "")
		if status != 200 || !strings.Contains(body, "</html>") {
			t.Errorf("%s: %d", p, status)
		}
		for _, s := range []string{"secret", "note for", "pw-"} {
			if strings.Contains(body, s) {
				t.Errorf("%s shows %q", p, s)
			}
		}
	}
	if status, body := b.do("GET", "/admin/activity", nil, nil, ""); status != 200 || !strings.Contains(body, "send_message") || !strings.Contains(body, "x@example.org") {
		t.Error("the send is missing from the activity page")
	}
	if status, _ := b.do("GET", "/portal", nil, nil, ""); status != 303 {
		t.Error("an admin session opened the portal", status)
	}
}

func (e *env) portal(mailbox string) *browser {
	e.t.Helper()
	b := &browser{e: e}
	if status, body := b.do("POST", "/portal/login", url.Values{"email": {strings.ToUpper(mailbox)}, "password": {"pw-" + mailbox}}, nil, ""); status != 303 {
		e.t.Fatal(status, body)
	}
	return b
}

func TestPortal(t *testing.T) {
	e := setup(t)
	e.policy(rules.Settings{Mode: ptr(rules.Approval)})
	_, tk := e.connect(alice, "mail.read", "mail.send")
	w := e.hold(tk.Access)
	b, other := e.portal(alice), e.portal(bob)
	path := "/portal/send/" + w.ID
	if status, _ := other.do("GET", path, nil, nil, ""); status != 404 {
		t.Error("another user can review it", status)
	}
	if _, body := b.do("GET", "/portal", nil, nil, ""); !strings.Contains(body, path) || !strings.Contains(body, "x@example.org") {
		t.Error("not listed")
	}
	_, body := b.do("GET", path, nil, nil, "")
	seen := regexp.MustCompile(`name="seen" value="([0-9a-f]{64})"`).FindStringSubmatch(body)
	if seen == nil || !strings.Contains(body, "secret-text") {
		t.Fatal("review page", body)
	}
	if status, _ := b.do("POST", path, url.Values{"action": {"approve"}, "seen": {"0"}}, nil, ""); status != 409 || len(e.mail.Sent()) != 0 {
		t.Error("approved something else than was shown", status)
	}
	if status, _ := other.do("POST", path, url.Values{"action": {"approve"}, "seen": {seen[1]}}, nil, ""); status == 303 || len(e.mail.Sent()) != 0 {
		t.Error("another user approved it", status)
	}
	if status, body := b.do("POST", path, url.Values{"action": {"approve"}, "seen": {seen[1]}}, nil, ""); status != 303 || len(e.mail.Sent()) != 1 {
		t.Fatal("approve", status, body)
	}
	for _, p := range []string{"/portal", "/portal/agents", "/portal/activity"} {
		if status, body := b.do("GET", p, nil, nil, ""); status != 200 || !strings.Contains(body, "</html>") {
			t.Errorf("%s: %d", p, status)
		}
	}
	if status, _ := other.do("POST", "/portal/agents/revoke", url.Values{"grant": {w.Grant}}, nil, ""); status != 303 {
		t.Error(status)
	}
	has(t, e.call(tk.Access, "list_folders", nil), "INBOX")
	if status, _ := b.do("POST", "/portal/agents/revoke", url.Values{"grant": {w.Grant}}, nil, ""); status != 303 {
		t.Error(status)
	}
	if _, err := e.agent(tk.Access); err == nil {
		t.Error("the agent still works after its owner revoked it")
	}
	if strings.Contains(e.stored(), "pw-") {
		t.Error("a portal session stored the password")
	}
	e.mail.SetPassword(alice, "changed")
	e.mail.DropConnections()
	if status, _ := b.do("POST", "/portal/logout", url.Values{}, nil, ""); status != 303 {
		t.Error(status)
	}
	if status, _ := b.do("GET", "/portal", nil, nil, ""); status != 303 {
		t.Error("signed out, but the session works", status)
	}
	for _, next := range []string{"https://evil.example/portal", "//evil.example", "/portal/../admin", "/portalx"} {
		if _, body := (&browser{e: e}).do("GET", "/portal/login?next="+url.QueryEscape(next), nil, nil, ""); !strings.Contains(body, `name="next" value="/portal"`) {
			t.Errorf("next=%s was kept", next)
		}
	}
}

func TestWebmailCount(t *testing.T) {
	e := setup(t)
	e.app.portal.Key = strings.Repeat("k", 32)
	mux := http.NewServeMux()
	e.app.portal.Routes(mux)
	e.policy(rules.Settings{Mode: ptr(rules.Approval)})
	_, tk := e.connect(alice, "mail.send")
	e.hold(tk.Access)
	for key, want := range map[string]string{e.app.portal.Key: `{"pending":1}`, "wrong": "Wrong key", "": "Wrong key"} {
		req, _ := http.NewRequest("GET", "/api/webmail/pending?mailbox="+alice, nil)
		req.Header.Set("Authorization", "Bearer "+key)
		rec := &recorder{h: http.Header{}}
		mux.ServeHTTP(rec, req)
		if got := strings.TrimSpace(rec.b.String()); got != want {
			t.Errorf("key %q: %s", key, got)
		}
	}
}

type recorder struct {
	h http.Header
	b bytes.Buffer
}

func (r *recorder) Header() http.Header         { return r.h }
func (r *recorder) Write(p []byte) (int, error) { return r.b.Write(p) }
func (r *recorder) WriteHeader(int)             {}
