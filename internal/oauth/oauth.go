// Package oauth is a small authorization server for one flow: authorization
// code with PKCE, for public clients. It exists because the tokens it issues
// are also what unlocks each stored mailbox password.
package oauth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/oauthex"

	"github.com/juliowriter/mailserver-mcp/internal/config"
	"github.com/juliowriter/mailserver-mcp/internal/mail"
	"github.com/juliowriter/mailserver-mcp/internal/policy"
	"github.com/juliowriter/mailserver-mcp/internal/servers"
	"github.com/juliowriter/mailserver-mcp/internal/signin"
	"github.com/juliowriter/mailserver-mcp/internal/store"
	"github.com/juliowriter/mailserver-mcp/internal/vault"
	"github.com/juliowriter/mailserver-mcp/internal/web"
)

// Lifetimes.
const (
	codeLife    = 60 * time.Second
	accessLife  = time.Hour
	refreshLife = 30 * 24 * time.Hour
	// RetryWindow is how long a replaced refresh token still works, for
	// clients whose network dropped the answer.
	RetryWindow = 30 * time.Second
)

// Server issues and checks tokens.
type Server struct {
	Store        *store.Store
	Vault        *vault.Vault
	Pages        *web.Pages
	SignIn       *signin.Service
	Servers      *servers.Registry
	Log          *slog.Logger
	PublicURL    string
	Registration bool // allow dynamic client registration
	ClientIP     func(*http.Request) netip.Addr
	// Admit returns an error when the admin doesn't let this mailbox or client
	// connect. It runs only after the password was right.
	Admit func(ctx context.Context, mailbox, client string) error
	// Revoked is called after a grant ends, to close its connections.
	Revoked func(grant string)

	fetcher *http.Client
	looks   *web.Limiter
	signups *web.Limiter
}

// Init prepares the server after its fields are set.
func (s *Server) Init() {
	s.fetcher = newFetcher()
	s.looks = &web.Limiter{Max: 60, Window: time.Minute}
	s.signups = &web.Limiter{Max: 20, Window: time.Hour}
}

// Resource is the audience of every token.
func (s *Server) Resource() string { return s.PublicURL + "/mcp" }

// MetadataURL is where clients learn which authorization server to use.
func (s *Server) MetadataURL() string {
	return s.PublicURL + "/.well-known/oauth-protected-resource/mcp"
}

type serverMetadata struct {
	Issuer        string   `json:"issuer"`
	Authorize     string   `json:"authorization_endpoint"`
	Token         string   `json:"token_endpoint"`
	Register      string   `json:"registration_endpoint,omitempty"`
	Revoke        string   `json:"revocation_endpoint"`
	Scopes        []string `json:"scopes_supported"`
	ResponseTypes []string `json:"response_types_supported"`
	ResponseModes []string `json:"response_modes_supported"`
	GrantTypes    []string `json:"grant_types_supported"`
	AuthMethods   []string `json:"token_endpoint_auth_methods_supported"`
	RevokeAuth    []string `json:"revocation_endpoint_auth_methods_supported"`
	PKCE          []string `json:"code_challenge_methods_supported"`
	ISS           bool     `json:"authorization_response_iss_parameter_supported"`
	MetadataDocs  bool     `json:"client_id_metadata_document_supported"`
}

// Routes adds the endpoints that clients call to mux, and the consent page to
// pages.
func (s *Server) Routes(mux, pages *http.ServeMux) {
	prm := auth.ProtectedResourceMetadataHandler(&oauthex.ProtectedResourceMetadata{
		Resource: s.Resource(), AuthorizationServers: []string{s.PublicURL}, ScopesSupported: policy.AllScopes,
		BearerMethodsSupported: []string{"header"}, ResourceName: "Mailbox",
	})
	mux.Handle("/.well-known/oauth-protected-resource/mcp", prm)
	mux.Handle("/.well-known/oauth-protected-resource", prm)
	m := serverMetadata{
		Issuer: s.PublicURL, Authorize: s.PublicURL + "/authorize", Token: s.PublicURL + "/token", Revoke: s.PublicURL + "/revoke",
		Scopes: policy.AllScopes, ResponseTypes: []string{"code"}, ResponseModes: []string{"query"}, GrantTypes: []string{"authorization_code", "refresh_token"},
		AuthMethods: []string{"none"}, RevokeAuth: []string{"none"}, PKCE: []string{"S256"}, ISS: true, MetadataDocs: true,
	}
	if s.Registration {
		m.Register = s.PublicURL + "/register"
		mux.Handle("/register", api(s.register))
	}
	mux.Handle("/.well-known/oauth-authorization-server", cors(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, http.StatusOK, m)
	}))
	mux.Handle("/token", api(s.token))
	mux.Handle("/revoke", api(s.revoke))
	pages.HandleFunc("GET /authorize", s.showConsent)
	pages.HandleFunc("POST /authorize", s.submitConsent)
}

func cors(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, MCP-Protocol-Version")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		h(w, r)
	})
}

type apiError struct {
	status int
	Code   string `json:"error"`
	Text   string `json:"error_description,omitempty"`
}

func bad(code, text string) *apiError { return &apiError{http.StatusBadRequest, code, text} }

var errServer = &apiError{http.StatusInternalServerError, "server_error", "Try again later."}

func api(h func(r *http.Request) (int, any, *apiError)) http.Handler {
	return cors(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST, OPTIONS")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		status, out, e := h(r)
		if e != nil {
			writeJSON(w, e.status, e)
			return
		}
		writeJSON(w, status, out)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) register(r *http.Request) (int, any, *apiError) {
	if !s.signups.Take(web.IPKey(s.ClientIP(r))) {
		return 0, nil, &apiError{http.StatusTooManyRequests, "temporarily_unavailable", "Too many registrations. Try again later."}
	}
	var in struct {
		Name         string   `json:"client_name"`
		RedirectURIs []string `json:"redirect_uris"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		return 0, nil, bad("invalid_client_metadata", "The body must be JSON.")
	}
	if err := checkURIs(in.RedirectURIs); err != nil {
		return 0, nil, bad("invalid_redirect_uri", err.Error())
	}
	c := store.Client{ID: vault.NewToken("client_")[:30], Name: clientName(in.Name), Kind: store.KindRegistered, RedirectURIs: in.RedirectURIs}
	if err := s.Store.SaveClient(r.Context(), c); err != nil {
		s.Log.ErrorContext(r.Context(), "save client", "error", err)
		return 0, nil, errServer
	}
	return http.StatusCreated, map[string]any{
		"client_id": c.ID, "client_id_issued_at": s.Store.Now().Unix(), "client_name": c.Name, "redirect_uris": c.RedirectURIs,
		"token_endpoint_auth_method": "none", "grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"},
	}, nil
}

// request is a checked authorization request.
type request struct {
	client    *store.Client
	redirect  *url.URL
	raw       string
	state     string
	challenge string
	scopes    []string
}

var challengeForm = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

var paramNames = []string{"response_type", "client_id", "redirect_uri", "code_challenge", "code_challenge_method", "scope", "state", "resource"}

// parse checks an authorization request. Until the redirect address is known
// to belong to the client, errors go to the person and never to that address.
func (s *Server) parse(ctx context.Context, q url.Values) (req *request, show string, send string) {
	for _, k := range paramNames {
		if len(q[k]) > 1 {
			return nil, "The app sent the same setting twice.", ""
		}
	}
	c, err := s.client(ctx, q.Get("client_id"))
	if err != nil {
		if errors.Is(err, errClient) {
			return nil, "This app isn't known here, or its details could not be loaded. Remove the connection in the app and add it again.", ""
		}
		s.Log.ErrorContext(ctx, "look up client", "error", err)
		return nil, "Something went wrong. Try again later.", ""
	}
	raw := q.Get("redirect_uri")
	if !redirectAllowed(c.RedirectURIs, raw) {
		return nil, "The app asked to return to an address it didn't register.", ""
	}
	u, err := parseRedirect(raw)
	if err != nil {
		return nil, "The app asked to return to an address that isn't allowed.", ""
	}
	req = &request{client: c, redirect: u, raw: raw, state: q.Get("state"), challenge: q.Get("code_challenge")}
	for _, sc := range strings.Fields(q.Get("scope")) {
		if slices.Contains(policy.AllScopes, sc) && !slices.Contains(req.scopes, sc) {
			req.scopes = append(req.scopes, sc)
		}
	}
	if len(req.scopes) == 0 {
		req.scopes = []string{policy.ScopeRead}
	}
	switch {
	case q.Get("response_type") != "code":
		return req, "", "unsupported_response_type"
	case q.Get("code_challenge_method") != "S256" || !challengeForm.MatchString(req.challenge):
		return req, "", "invalid_request"
	case q.Get("resource") != "" && strings.TrimRight(q.Get("resource"), "/") != s.Resource():
		return req, "", "invalid_target"
	}
	return req, "", ""
}

func (s *Server) sendBack(w http.ResponseWriter, r *http.Request, req *request, key, value string) {
	u := *req.redirect
	q := u.Query()
	q.Set(key, value)
	q.Set("iss", s.PublicURL)
	if req.state != "" {
		q.Set("state", req.state)
	}
	u.RawQuery = q.Encode()
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, u.String(), http.StatusSeeOther) //nolint:gosec // parse checked it against the client's registered addresses
}

// begin runs the checks both consent handlers share. It returns nil after it
// has answered.
func (s *Server) begin(w http.ResponseWriter, r *http.Request, q url.Values) *request {
	if !s.looks.Take(web.IPKey(s.ClientIP(r))) {
		s.Pages.Say(w, http.StatusTooManyRequests, web.Message{Heading: "Too many requests", Text: "Wait a minute and try again."})
		return nil
	}
	req, show, send := s.parse(r.Context(), q)
	if show != "" {
		s.Pages.Say(w, http.StatusBadRequest, web.Message{Heading: "This app can't connect", Text: show})
		return nil
	}
	if send != "" {
		s.sendBack(w, r, req, "error", send)
		return nil
	}
	return req
}

type scopeRow struct {
	Name, Title, Text string
	On                bool
}

var scopeText = map[string][2]string{
	policy.ScopeRead:     {"Read your mail", "Search, open messages and attachments"},
	policy.ScopeDraft:    {"Write drafts", "Saved in Drafts for you to send"},
	policy.ScopeOrganize: {"Organize", "Mark as read, star, move, and move to Trash"},
	policy.ScopeSend:     {"Send mail as you", "Only if your mail admin allows it too"},
}

type consentPage struct {
	Title, ClientName, ClientHost, RedirectHost, Email, Error string
	Local                                                     bool
	Params                                                    map[string]string
	Scopes                                                    []scopeRow
}

func (s *Server) consent(w http.ResponseWriter, status int, req *request, q url.Values, email, problem string, ticked []string) {
	p := consentPage{Title: "Connect an app", ClientName: req.client.Name, Email: email, Error: problem, Params: map[string]string{}}
	if req.client.Kind == store.KindMetadata {
		if u, err := url.Parse(req.client.ID); err == nil {
			p.ClientHost = u.Host
		}
	}
	target := req.redirect.Scheme + ":"
	p.RedirectHost = req.redirect.Scheme + " app on this device"
	if req.redirect.Host != "" && (req.redirect.Scheme == "https" || req.redirect.Scheme == "http") {
		p.RedirectHost, target = req.redirect.Host, req.redirect.Scheme+"://"+req.redirect.Host
		p.Local = loopback(req.redirect.Hostname())
	}
	for _, k := range paramNames {
		if v := q.Get(k); v != "" {
			p.Params[k] = v
		}
	}
	// The person may allow more than the app asked for now, which saves a
	// second sign-in later. Sending always starts unticked.
	for _, sc := range policy.AllScopes {
		on := slices.Contains(req.scopes, sc) && sc != policy.ScopeSend
		if ticked != nil {
			on = slices.Contains(ticked, sc)
		}
		p.Scopes = append(p.Scopes, scopeRow{sc, scopeText[sc][0], scopeText[sc][1], on})
	}
	web.SetCSP(w.Header(), target)
	s.Pages.Render(w, status, "consent", p)
}

func (s *Server) showConsent(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if req := s.begin(w, r, q); req != nil {
		s.consent(w, http.StatusOK, req, q, "", "", nil)
	}
}

func (s *Server) submitConsent(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		s.Pages.Say(w, http.StatusBadRequest, web.Message{Heading: "This app can't connect", Text: "The form could not be read. Try again."})
		return
	}
	f := r.PostForm
	req := s.begin(w, r, f)
	if req == nil {
		return
	}
	if f.Get("action") != "allow" {
		s.sendBack(w, r, req, "error", "access_denied")
		return
	}
	scopes := []string{}
	for _, sc := range policy.AllScopes {
		if slices.Contains(f["grant"], sc) {
			scopes = append(scopes, sc)
		}
	}
	email := strings.TrimSpace(f.Get("email"))
	if len(scopes) == 0 {
		s.consent(w, http.StatusBadRequest, req, f, email, "Tick at least one permission, or cancel.", scopes)
		return
	}
	acct, err := s.SignIn.SignIn(r.Context(), s.ClientIP(r), email, f.Get("password"))
	if err != nil {
		status := http.StatusUnauthorized
		if errors.Is(err, signin.ErrTooMany) {
			status = http.StatusTooManyRequests
		} else if errors.Is(err, signin.ErrDown) {
			status = http.StatusServiceUnavailable
		}
		s.consent(w, status, req, f, email, err.Error(), scopes)
		return
	}
	if err := s.Admit(r.Context(), acct.Address, req.client.ID); err != nil {
		text := "Something went wrong. Try again later."
		var me *mail.Error
		if errors.As(err, &me) {
			text = me.Message
		} else {
			s.Log.ErrorContext(r.Context(), "check admission", "error", err)
		}
		s.Pages.Say(w, http.StatusForbidden, web.Message{Heading: "Not connected", Text: text})
		return
	}
	code, err := s.grant(r.Context(), req, acct, scopes)
	if err != nil {
		s.Log.ErrorContext(r.Context(), "create grant", "error", err)
		s.sendBack(w, r, req, "error", "server_error")
		return
	}
	s.Log.InfoContext(r.Context(), "agent connected", "mailbox", acct.Address, "client", req.client.Name, "scopes", scopes)
	s.sendBack(w, r, req, "code", code)
}

func (s *Server) grant(ctx context.Context, req *request, acct mail.Account, scopes []string) (string, error) {
	id, server := vault.NewToken("g_")[:24], acct.Server.Fingerprint()
	key, code := vault.NewKey(), vault.NewToken("mmc_")
	return code, s.Store.CreateGrant(ctx, store.Grant{
		ID: id, Mailbox: acct.Address, ClientID: req.client.ID, ClientName: req.client.Name, Scopes: scopes,
		Secret: vault.Seal(key, []byte(acct.Password), secretContext(id, acct.Address, server)), Server: server,
	}, store.Code{Hash: vault.Hash(code), RedirectURI: req.raw, Challenge: req.challenge, Wrapped: s.Vault.Wrap(code, key, id), ExpiresAt: s.Store.Now().Add(codeLife)})
}

// secretContext ties a password to its grant, mailbox and mail server. With
// any other server it can't be decrypted.
func secretContext(grant, mailbox, server string) string {
	return "password\x00" + grant + "\x00" + mailbox + "\x00" + server
}

// server returns the mail server a grant's password is for. If the mailbox
// has moved to another one, or may not sign in any more, the grant ends.
func (s *Server) server(ctx context.Context, g *store.Grant) (*config.Server, bool) {
	srv, ok := s.Servers.For(g.Mailbox)
	if ok && srv.Fingerprint() == g.Server {
		return srv, true
	}
	s.end(ctx, g, "mail server changed")
	return nil, false
}

type tokenAnswer struct {
	Access  string `json:"access_token"`
	Type    string `json:"token_type"`
	Expires int64  `json:"expires_in"`
	Refresh string `json:"refresh_token"`
	Scope   string `json:"scope"`
}

func (s *Server) token(r *http.Request) (int, any, *apiError) {
	if err := r.ParseForm(); err != nil {
		return 0, nil, bad("invalid_request", "The body must be a form.")
	}
	f := r.PostForm
	if res := f.Get("resource"); res != "" && strings.TrimRight(res, "/") != s.Resource() {
		return 0, nil, bad("invalid_target", "Tokens are issued only for "+s.Resource())
	}
	switch f.Get("grant_type") {
	case "authorization_code":
		return s.exchange(r.Context(), f)
	case "refresh_token":
		return s.refresh(r.Context(), f)
	}
	return 0, nil, bad("unsupported_grant_type", "Use authorization_code or refresh_token.")
}

var errGrant = bad("invalid_grant", "The code or token is not valid any more. Connect again.")

func (s *Server) exchange(ctx context.Context, f url.Values) (int, any, *apiError) {
	code, verifier := f.Get("code"), f.Get("code_verifier")
	if code == "" || len(verifier) < 43 || len(verifier) > 128 {
		return 0, nil, bad("invalid_request", "code and code_verifier are required.")
	}
	g, c, reused, err := s.Store.UseCode(ctx, vault.Hash(code))
	if errors.Is(err, store.ErrNotFound) {
		return 0, nil, errGrant
	}
	if err != nil {
		return 0, nil, s.internal(ctx, "use code", err)
	}
	if reused {
		s.end(ctx, g, "authorization code used twice")
		return 0, nil, errGrant
	}
	sum := sha256.Sum256([]byte(verifier))
	match := subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(c.Challenge)) == 1
	if !match || f.Get("client_id") != g.ClientID || f.Get("redirect_uri") != c.RedirectURI || s.Store.Now().After(c.ExpiresAt) || !g.RevokedAt.IsZero() {
		s.end(ctx, g, "authorization code misused")
		return 0, nil, errGrant
	}
	if _, ok := s.server(ctx, g); !ok {
		return 0, nil, errGrant
	}
	key, err := s.Vault.Unwrap(code, c.Wrapped, g.ID)
	if err != nil {
		return 0, nil, s.internal(ctx, "unwrap", err)
	}
	return s.issue(ctx, g, key, nil)
}

func (s *Server) refresh(ctx context.Context, f url.Values) (int, any, *apiError) {
	old := f.Get("refresh_token")
	hash := vault.Hash(old)
	g, t, err := s.Store.Token(ctx, hash, store.Refresh)
	if errors.Is(err, store.ErrNotFound) {
		return 0, nil, errGrant
	}
	if err != nil {
		return 0, nil, s.internal(ctx, "refresh", err)
	}
	now := s.Store.Now()
	if f.Get("client_id") != g.ClientID || now.After(t.ExpiresAt) || !g.RevokedAt.IsZero() {
		return 0, nil, errGrant
	}
	if !t.ReplacedAt.IsZero() && now.Sub(t.ReplacedAt) > RetryWindow {
		s.end(ctx, g, "refresh token used twice")
		return 0, nil, errGrant
	}
	if _, ok := s.server(ctx, g); !ok {
		return 0, nil, errGrant
	}
	key, err := s.Vault.Unwrap(old, t.Wrapped, g.ID)
	if err != nil {
		return 0, nil, errGrant
	}
	return s.issue(ctx, g, key, hash)
}

func (s *Server) issue(ctx context.Context, g *store.Grant, key, replaced []byte) (int, any, *apiError) {
	now := s.Store.Now()
	access, refresh := vault.NewToken("mma_"), vault.NewToken("mmr_")
	err := s.Store.AddTokens(ctx, g.ID, replaced, RetryWindow,
		store.Token{Hash: vault.Hash(access), Kind: store.Access, Wrapped: s.Vault.Wrap(access, key, g.ID), ExpiresAt: now.Add(accessLife)},
		store.Token{Hash: vault.Hash(refresh), Kind: store.Refresh, Wrapped: s.Vault.Wrap(refresh, key, g.ID), ExpiresAt: now.Add(refreshLife)})
	if errors.Is(err, store.ErrReused) {
		s.end(ctx, g, "refresh token used twice")
		return 0, nil, errGrant
	}
	if errors.Is(err, store.ErrNotFound) {
		return 0, nil, errGrant
	}
	if err != nil {
		return 0, nil, s.internal(ctx, "store tokens", err)
	}
	return http.StatusOK, tokenAnswer{access, "Bearer", int64(accessLife.Seconds()), refresh, strings.Join(g.Scopes, " ")}, nil
}

func (s *Server) revoke(r *http.Request) (int, any, *apiError) {
	if err := r.ParseForm(); err != nil {
		return 0, nil, bad("invalid_request", "The body must be a form.")
	}
	h := vault.Hash(r.PostForm.Get("token"))
	for _, kind := range []string{store.Refresh, store.Access} {
		if g, _, err := s.Store.Token(r.Context(), h, kind); err == nil {
			s.end(r.Context(), g, "disconnected by the app")
			break
		}
	}
	return http.StatusOK, struct{}{}, nil
}

func (s *Server) end(ctx context.Context, g *store.Grant, why string) {
	if err := s.End(ctx, g.ID, why); err != nil {
		s.Log.ErrorContext(ctx, "revoke grant", "error", err)
	}
}

// End revokes a grant and closes its connections.
func (s *Server) End(ctx context.Context, grant, why string) error {
	was, err := s.Store.RevokeGrant(ctx, grant, why)
	if err != nil {
		return err
	}
	if was {
		s.Log.InfoContext(ctx, "agent access ended", "grant", grant, "reason", why)
	}
	if s.Revoked != nil {
		s.Revoked(grant)
	}
	return nil
}

func (s *Server) internal(ctx context.Context, what string, err error) *apiError {
	s.Log.ErrorContext(ctx, what, "error", err)
	return errServer
}

// Identity is what a valid access token stands for.
type Identity struct {
	Caller  policy.Caller
	account mail.Account
}

// Account returns the mailbox login the token unlocked.
func (i *Identity) Account() mail.Account { return i.account }

const identityKey = "identity"

// Verify checks an access token and unlocks the password behind it.
func (s *Server) Verify(ctx context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
	g, t, err := s.Store.Token(ctx, vault.Hash(token), store.Access)
	if errors.Is(err, store.ErrNotFound) {
		return nil, auth.ErrInvalidToken
	}
	if err != nil {
		s.Log.ErrorContext(ctx, "verify token", "error", err)
		return nil, errors.New("try again later")
	}
	if !g.RevokedAt.IsZero() || s.Store.Now().After(t.ExpiresAt) {
		return nil, auth.ErrInvalidToken
	}
	srv, ok := s.server(ctx, g)
	if !ok {
		return nil, auth.ErrInvalidToken
	}
	key, err := s.Vault.Unwrap(token, t.Wrapped, g.ID)
	if err != nil {
		return nil, auth.ErrInvalidToken
	}
	pw, err := vault.Open(key, g.Secret, secretContext(g.ID, g.Mailbox, srv.Fingerprint()))
	if err != nil {
		return nil, auth.ErrInvalidToken
	}
	if err := s.Store.TouchGrant(ctx, g.ID); err != nil {
		s.Log.WarnContext(ctx, "record use", "error", err)
	}
	id := &Identity{Caller: policy.Caller{Grant: g.ID, Mailbox: g.Mailbox, ClientID: g.ClientID, ClientName: g.ClientName, Scopes: g.Scopes},
		account: mail.Account{Address: g.Mailbox, Password: string(pw), Server: srv}}
	return &auth.TokenInfo{Scopes: g.Scopes, Expiration: t.ExpiresAt, UserID: g.ID, Extra: map[string]any{identityKey: id}}, nil
}

// FromContext returns the identity of an authenticated request.
func FromContext(ctx context.Context) (*Identity, bool) {
	ti := auth.TokenInfoFromContext(ctx)
	if ti == nil {
		return nil, false
	}
	id, ok := ti.Extra[identityKey].(*Identity)
	return id, ok
}
