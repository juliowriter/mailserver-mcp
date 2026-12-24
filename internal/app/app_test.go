package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/juliowriter/mailserver-mcp/internal/config"
	"github.com/juliowriter/mailserver-mcp/internal/store"
	"github.com/juliowriter/mailserver-mcp/internal/testmail"
)

const (
	alice    = "alice@example.com"
	bob      = "bob@example.com"
	redirect = "https://client.example/callback"
	verifier = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJ"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

type env struct {
	h    http.Handler
	t    *testing.T
	mail *testmail.Server
	app  *App
	web  *httptest.Server
	cfg  *config.Config
	logs *syncBuffer
	mu   sync.Mutex
	skew time.Duration
}

func (e *env) forward(d time.Duration) { e.mu.Lock(); e.skew += d; e.mu.Unlock() }

func setup(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, mail: testmail.Start(t, testmail.Options{MaxSize: 1 << 20}), logs: &syncBuffer{}}
	for _, a := range []string{alice, bob} {
		u := e.mail.AddUser(t, a, "pw-"+a)
		testmail.Deliver(t, u, "INBOX", "From: eve@example.org\nTo: "+a+"\nSubject: note for "+a+"\nMessage-ID: <1@x>\n\nsecret-body\n")
	}
	e.web = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { e.h.ServeHTTP(w, r) }))
	t.Cleanup(e.web.Close)
	e.web.URL = strings.Replace(e.web.URL, "127.0.0.1", "localhost", 1) // passkeys need a name
	e.cfg = &config.Config{PublicURL: e.web.URL, DataDir: t.TempDir(), Servers: []config.Server{*e.mail.Config}, OAuth: config.OAuth{AllowDynamicRegistration: true}}
	if err := e.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	e.start()
	return e
}

// start runs the gateway with the current config, after stopping an earlier
// one.
func (e *env) start() {
	e.t.Helper()
	if e.app != nil {
		_ = e.app.Close()
	}
	if err := e.cfg.Validate(); err != nil {
		e.t.Fatal(err)
	}
	a, err := New(context.Background(), e.cfg, slog.New(slog.NewJSONHandler(e.logs, nil)), "test")
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _ = a.Close() })
	a.Store.Now = func() time.Time { e.mu.Lock(); defer e.mu.Unlock(); return time.Now().Add(e.skew) }
	a.signin.Least = 0
	e.app, e.h = a, a.Handler()
}

var noFollow = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func (e *env) post(path string, f url.Values) (int, http.Header, string) {
	e.t.Helper()
	res, err := noFollow.PostForm(e.web.URL+path, f)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Header, string(b)
}

func (e *env) get(path string) (int, http.Header, string) {
	e.t.Helper()
	res, err := noFollow.Get(e.web.URL + path)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Header, string(b)
}

func (e *env) register(uris ...string) string {
	e.t.Helper()
	b, _ := json.Marshal(map[string]any{"client_name": "Test agent", "redirect_uris": uris})
	res, err := http.Post(e.web.URL+"/register", "application/json", bytes.NewReader(b))
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	id, _ := out["client_id"].(string)
	return id
}

func challenge(v string) string {
	s := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(s[:])
}

func (e *env) params(client string) url.Values {
	return url.Values{"response_type": {"code"}, "client_id": {client}, "redirect_uri": {redirect}, "code_challenge": {challenge(verifier)},
		"code_challenge_method": {"S256"}, "state": {"st"}, "scope": {"mail.read"}, "resource": {e.web.URL + "/mcp"}}
}

func with(v url.Values, kv ...string) url.Values {
	out := url.Values{}
	for k, x := range v {
		out[k] = slices.Clone(x)
	}
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1] == "" {
			out.Del(kv[i])
		} else {
			out.Set(kv[i], kv[i+1])
		}
	}
	return out
}

func (e *env) code(client, mailbox string, scopes ...string) string {
	e.t.Helper()
	f := with(e.params(client), "action", "allow", "email", mailbox, "password", "pw-"+mailbox)
	f["grant"] = scopes
	status, h, body := e.post("/authorize", f)
	u, _ := url.Parse(h.Get("Location"))
	if status != http.StatusSeeOther || u.Query().Get("code") == "" {
		e.t.Fatalf("no code: %d %s %s", status, h.Get("Location"), body)
	}
	if u.Query().Get("iss") != e.web.URL || u.Query().Get("state") != "st" {
		e.t.Errorf("iss or state missing: %s", u)
	}
	return u.Query().Get("code")
}

type tokens struct {
	Access  string `json:"access_token"`
	Refresh string `json:"refresh_token"`
	Scope   string `json:"scope"`
	Error   string `json:"error"`
}

func (e *env) token(kv ...string) tokens {
	e.t.Helper()
	_, _, body := e.post("/token", with(url.Values{}, kv...))
	var t tokens
	if err := json.Unmarshal([]byte(body), &t); err != nil {
		e.t.Fatal(err, body)
	}
	return t
}

func (e *env) exchange(client, code string, kv ...string) tokens {
	return e.token(append([]string{"grant_type", "authorization_code", "client_id", client, "code", code, "redirect_uri", redirect, "code_verifier", verifier}, kv...)...)
}

func (e *env) connect(mailbox string, scopes ...string) (string, tokens) {
	e.t.Helper()
	if len(scopes) == 0 {
		scopes = []string{"mail.read"}
	}
	c := e.register(redirect)
	t := e.exchange(c, e.code(c, mailbox, scopes...))
	if t.Access == "" || t.Refresh == "" {
		e.t.Fatalf("no tokens: %+v", t)
	}
	return c, t
}

type bearer string

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+string(b))
	return http.DefaultTransport.RoundTrip(r)
}

func (e *env) agent(token string) (*mcp.ClientSession, error) {
	c := mcp.NewClient(&mcp.Implementation{Name: "t"}, nil)
	s, err := c.Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: e.web.URL + "/mcp", HTTPClient: &http.Client{Transport: bearer(token)}, DisableStandaloneSSE: true, MaxRetries: -1}, nil)
	if err == nil {
		e.t.Cleanup(func() { _ = s.Close() })
	}
	return s, err
}

// call runs a tool over HTTP and returns its text or error.
func (e *env) call(token, tool string, args map[string]any) string {
	e.t.Helper()
	s, err := e.agent(token)
	if err != nil {
		return "connect: " + err.Error()
	}
	res, err := s.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		return "call: " + err.Error()
	}
	return res.Content[0].(*mcp.TextContent).Text
}

var idForm = regexp.MustCompile(`"message_id":"([^"]+)"`)

func TestTwoUsersAreSeparate(t *testing.T) {
	e := setup(t)
	_, ta := e.connect(alice)
	_, tb := e.connect(bob)
	a, b := e.call(ta.Access, "search_messages", nil), e.call(tb.Access, "search_messages", nil)
	if !strings.Contains(a, "for "+alice) || strings.Contains(a, "for "+bob) || !strings.Contains(b, "for "+bob) {
		t.Fatalf("wrong mailbox:\n%s\n%s", a, b)
	}
	bobs := idForm.FindStringSubmatch(b)[1]
	if got := e.call(ta.Access, "get_message", map[string]any{"message_id": bobs}); !strings.HasPrefix(got, "invalid_message_id") {
		t.Errorf("Alice's agent used Bob's message ID: %s", got)
	}
	if got := e.call(tb.Access, "get_message", map[string]any{"message_id": bobs}); !strings.Contains(got, "secret-body") {
		t.Errorf("Bob can't read his own message: %s", got)
	}
}

func TestDiscovery(t *testing.T) {
	e := setup(t)
	res, err := http.Post(e.web.URL+"/mcp", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if h := res.Header.Get("WWW-Authenticate"); res.StatusCode != 401 || !strings.Contains(h, "/.well-known/oauth-protected-resource/mcp") || !strings.Contains(h, `scope="mail.read"`) {
		t.Errorf("challenge: %d %s", res.StatusCode, h)
	}
	_, _, prm := e.get("/.well-known/oauth-protected-resource/mcp")
	_, _, asm := e.get("/.well-known/oauth-authorization-server")
	if !strings.Contains(prm, `"resource":"`+e.web.URL+`/mcp"`) {
		t.Error(prm)
	}
	for _, want := range []string{`"issuer":"` + e.web.URL + `"`, `"code_challenge_methods_supported":["S256"]`, `"token_endpoint_auth_methods_supported":["none"]`, `"client_id_metadata_document_supported":true`, `"authorization_response_iss_parameter_supported":true`} {
		if !strings.Contains(asm, want) {
			t.Errorf("metadata lacks %s", want)
		}
	}
}

func TestAuthorizeRejects(t *testing.T) {
	e := setup(t)
	c := e.register(redirect)
	ok := e.params(c)
	if status, h, body := e.get("/authorize?" + ok.Encode()); status != 200 || !strings.Contains(body, "client.example") || !strings.Contains(h.Get("Content-Security-Policy"), "form-action 'self' https://client.example;") {
		t.Fatalf("consent page: %d %s\n%s", status, h, body)
	} else if regexp.MustCompile(`value="mail.send" checked`).MatchString(body) || !strings.Contains(body, `value="mail.read" checked`) {
		t.Error("wrong permissions ticked")
	}
	// These must never redirect: the return address can't be trusted yet.
	for name, q := range map[string]url.Values{
		"other redirect":     with(ok, "redirect_uri", "https://evil.example/callback"),
		"redirect suffix":    with(ok, "redirect_uri", redirect+"/x"),
		"redirect query":     with(ok, "redirect_uri", redirect+"?x=1"),
		"unknown client":     with(ok, "client_id", "nope"),
		"http metadata":      with(ok, "client_id", "http://client.example/c.json"),
		"internal metadata":  with(ok, "client_id", "https://127.0.0.1/c.json"),
		"localhost metadata": with(ok, "client_id", "https://localhost/c.json"),
		"cloud metadata":     with(ok, "client_id", "https://169.254.169.254/latest"),
	} {
		if status, h, _ := e.get("/authorize?" + q.Encode()); status != 400 || h.Get("Location") != "" {
			t.Errorf("%s: %d %s", name, status, h.Get("Location"))
		}
	}
	for name, c := range map[string]struct {
		q    url.Values
		want string
	}{
		"no PKCE":        {with(ok, "code_challenge", ""), "invalid_request"},
		"plain PKCE":     {with(ok, "code_challenge_method", "plain"), "invalid_request"},
		"implicit":       {with(ok, "response_type", "token"), "unsupported_response_type"},
		"other audience": {with(ok, "resource", "https://other.example/mcp"), "invalid_target"},
	} {
		_, h, _ := e.get("/authorize?" + c.q.Encode())
		if u, _ := url.Parse(h.Get("Location")); u.Query().Get("error") != c.want || u.Host != "client.example" {
			t.Errorf("%s: %s", name, h.Get("Location"))
		}
	}
	// Changing the hidden fields on the form is caught too.
	if status, h, _ := e.post("/authorize", with(ok, "redirect_uri", "https://evil.example/", "action", "allow", "email", alice, "password", "pw-"+alice)); status != 400 || h.Get("Location") != "" {
		t.Errorf("altered form: %d %s", status, h.Get("Location"))
	}
}

func TestCodeRejects(t *testing.T) {
	e := setup(t)
	c := e.register(redirect)
	for name, kv := range map[string][]string{
		"wrong verifier": {"code_verifier", strings.Repeat("x", 50)},
		"no verifier":    {"code_verifier", ""},
		"other redirect": {"redirect_uri", "https://client.example/other"},
		"other client":   {"client_id", e.register(redirect)},
		"other audience": {"resource", "https://other.example/mcp"},
	} {
		if got := e.exchange(c, e.code(c, alice, "mail.read"), kv...); got.Error == "" || got.Access != "" {
			t.Errorf("%s: %+v", name, got)
		}
	}
	code := e.code(c, alice, "mail.read")
	e.forward(61 * time.Second)
	if got := e.exchange(c, code); got.Error != "invalid_grant" {
		t.Errorf("expired code: %+v", got)
	}
	code = e.code(c, alice, "mail.read")
	first := e.exchange(c, code)
	if got := e.exchange(c, code); got.Error != "invalid_grant" {
		t.Errorf("reused code: %+v", got)
	}
	if _, err := e.agent(first.Access); err == nil {
		t.Error("reusing a code must end the tokens it gave")
	}
}

func TestRefresh(t *testing.T) {
	e := setup(t)
	c, t1 := e.connect(alice)
	refresh := func(r string) tokens {
		return e.token("grant_type", "refresh_token", "client_id", c, "refresh_token", r)
	}
	t2 := refresh(t1.Refresh)
	if t2.Access == "" || t2.Refresh == t1.Refresh {
		t.Fatalf("refresh: %+v", t2)
	}
	e.forward(10 * time.Second)
	if retry := refresh(t1.Refresh); retry.Access == "" {
		t.Fatalf("a retry within 30 seconds failed: %+v", retry)
	}
	if got := e.call(t2.Access, "list_folders", nil); !strings.Contains(got, "INBOX") {
		t.Errorf("new token: %s", got)
	}
	if got := e.token("grant_type", "refresh_token", "client_id", "other", "refresh_token", t2.Refresh); got.Error != "invalid_grant" {
		t.Errorf("another client refreshed: %+v", got)
	}
	e.forward(31 * time.Second)
	if err := e.app.Maintain(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := refresh(t1.Refresh); got.Error != "invalid_grant" {
		t.Errorf("late reuse: %+v", got)
	}
	if got := refresh(t2.Refresh); got.Error != "invalid_grant" {
		t.Error("late reuse must end the whole grant")
	}
	if _, err := e.agent(t2.Access); err == nil {
		t.Error("access token survived the end of its grant")
	}
}

func TestTokenLifetimes(t *testing.T) {
	e := setup(t)
	c, tk := e.connect(alice)
	e.forward(61 * time.Minute)
	if _, err := e.agent(tk.Access); err == nil {
		t.Error("access token works after an hour")
	}
	if _, err := e.agent(tk.Refresh); err == nil {
		t.Error("a refresh token was accepted as an access token")
	}
	e.forward(31 * 24 * time.Hour)
	if got := e.token("grant_type", "refresh_token", "client_id", c, "refresh_token", tk.Refresh); got.Error != "invalid_grant" {
		t.Errorf("refresh after 31 idle days: %+v", got)
	}
}

func TestScopeChallenge(t *testing.T) {
	e := setup(t)
	_, tk := e.connect(alice)
	req, _ := http.NewRequest(http.MethodPost, e.web.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"create_draft","arguments":{"body":"x"}}}`))
	req.Header.Set("Authorization", "Bearer "+tk.Access)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if h := res.Header.Get("WWW-Authenticate"); res.StatusCode != 403 || !strings.Contains(h, `error="insufficient_scope"`) || !strings.Contains(h, `scope="mail.read mail.draft"`) {
		t.Errorf("%d %s", res.StatusCode, h)
	}
}

func TestPasswordChangeEndsAccess(t *testing.T) {
	e := setup(t)
	_, tk := e.connect(alice)
	e.mail.SetOutage(true)
	if got := e.call(tk.Access, "list_folders", nil); !strings.HasPrefix(got, "mail_server_unavailable") {
		t.Fatalf("outage: %s", got)
	}
	e.mail.SetOutage(false)
	if got := e.call(tk.Access, "list_folders", nil); !strings.Contains(got, "INBOX") {
		t.Fatalf("an outage ended the grant: %s", got)
	}
	e.mail.SetPassword(alice, "changed")
	e.mail.DropConnections()
	time.Sleep(20 * time.Millisecond)
	if got := e.call(tk.Access, "list_folders", nil); !strings.HasPrefix(got, "login_rejected") {
		t.Fatalf("changed password: %s", got)
	}
	if _, err := e.agent(tk.Access); err == nil {
		t.Error("the grant survived a password change")
	}
}

func TestRevokeClosesConnections(t *testing.T) {
	e := setup(t)
	_, tk := e.connect(alice)
	e.call(tk.Access, "list_folders", nil)
	if e.app.pool.Open() == 0 {
		t.Fatal("no open connection to test with")
	}
	if status, _, _ := e.post("/revoke", url.Values{"token": {tk.Refresh}}); status != 200 {
		t.Fatal(status)
	}
	if n := e.app.pool.Open(); n != 0 {
		t.Errorf("%d connections still open", n)
	}
	if _, err := e.agent(tk.Access); err == nil {
		t.Error("access token works after revoking")
	}
	gs, _ := e.app.Store.Grants(context.Background(), store.GrantFilter{Active: true})
	if len(gs) != 0 {
		t.Error("grant is still active")
	}
}

func TestGuessingIsSlowedDown(t *testing.T) {
	e := setup(t)
	c := e.register(redirect)
	f := with(e.params(c), "action", "allow", "email", alice, "password", "wrong", "grant", "mail.read")
	var texts []string
	for range 12 {
		_, _, body := e.post("/authorize", f)
		texts = append(texts, body)
	}
	if !strings.Contains(texts[0], "That address and password didn") || !strings.Contains(texts[11], "Too many attempts") {
		t.Error("no limit on guesses")
	}
	if n := e.mail.Logins(); n > 5 {
		t.Errorf("the mail server saw %d guesses", n)
	}
	e2 := setup(t)
	c = e2.register(redirect)
	_, _, unknown := e2.post("/authorize", with(e2.params(c), "action", "allow", "email", "nobody@elsewhere.org", "password", "x", "grant", "mail.read"))
	if !strings.Contains(unknown, "That address and password didn") {
		t.Error("an unknown domain gives a different error")
	}
	for _, bad := range []string{"alice@example.com*admin", "alice\x00@example.com", "al%ice@example.com", "a@b@example.com"} {
		_, _, body := e2.post("/authorize", with(e2.params(c), "action", "allow", "email", bad, "password", "x", "grant", "mail.read"))
		if !strings.Contains(body, "That address and password didn") {
			t.Errorf("%q accepted", bad)
		}
	}
	if e2.mail.Logins() != 0 {
		t.Error("odd login names reached the mail server")
	}
}

// stored returns everything in the data directory and the log.
func (e *env) stored() string {
	e.t.Helper()
	var all strings.Builder
	files, _ := filepath.Glob(filepath.Join(e.cfg.DataDir, "*"))
	for _, f := range files {
		b, _ := os.ReadFile(f)
		all.Write(b)
	}
	all.WriteString(e.logs.String())
	return all.String()
}

// The database must not reveal passwords or tokens, and neither may the log.
func TestNothingSecretIsStored(t *testing.T) {
	e := setup(t)
	c, tk := e.connect(alice)
	code := e.code(c, alice, "mail.read")
	e.call(tk.Access, "search_messages", map[string]any{"text": "secret-body"})
	all := e.stored()
	if !strings.Contains(all, alice) {
		t.Fatal("this test looks in the wrong place")
	}
	for name, s := range map[string]string{"password": "pw-" + alice, "access token": tk.Access, "refresh token": tk.Refresh, "code": code, "message text": "secret-body", "subject": "for " + alice} {
		if strings.Contains(all, s) {
			t.Errorf("%s found in the data directory or log", name)
		}
	}
}

func status(t *testing.T, r *http.Request) int {
	t.Helper()
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	return res.StatusCode
}

func TestOtherHostsAndSites(t *testing.T) {
	e := setup(t)
	req, _ := http.NewRequest(http.MethodGet, e.web.URL+"/", nil)
	req.Host = "attacker.example"
	if got := status(t, req); got != http.StatusMisdirectedRequest {
		t.Error("another host name was served", got)
	}
	req, _ = http.NewRequest(http.MethodPost, e.web.URL+"/authorize", strings.NewReader("a=b"))
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	if got := status(t, req); got != http.StatusForbidden {
		t.Error("a form from another site was accepted", got)
	}
	if id := e.register("javascript:alert(1)"); id != "" {
		t.Error("a script redirect was registered")
	}
	if id := e.register("http://evil.example/cb"); id != "" {
		t.Error("a plain http redirect was registered")
	}
	if e.register("cursor://anysphere.cursor-mcp/oauth/callback", "http://127.0.0.1:1234/cb") == "" {
		t.Error("app redirects were refused")
	}
}
