// Package portal is where a mailbox owner approves messages and manages their
// agents.
package portal

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"mime"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/juliowriter/mailserver-mcp/internal/approval"
	"github.com/juliowriter/mailserver-mcp/internal/mail"
	mailmime "github.com/juliowriter/mailserver-mcp/internal/mail/mime"
	"github.com/juliowriter/mailserver-mcp/internal/rules"
	"github.com/juliowriter/mailserver-mcp/internal/servers"
	"github.com/juliowriter/mailserver-mcp/internal/signin"
	"github.com/juliowriter/mailserver-mcp/internal/store"
	"github.com/juliowriter/mailserver-mcp/internal/vault"
	"github.com/juliowriter/mailserver-mcp/internal/web"
)

const (
	sessionLife = 8 * time.Hour
	previews    = 25
)

// Portal serves the user pages.
type Portal struct {
	Store    *store.Store
	Vault    *vault.Vault
	Pages    *web.Pages
	Log      *slog.Logger
	SignIn   *signin.Service
	Servers  *servers.Registry
	Sends    *approval.Service
	ClientIP func(*http.Request) netip.Addr
	Resource string // address of the MCP endpoint
	Webmail  string // where "Edit in webmail" leads; optional
	Key      string // shared key of the webmail plugin; optional
	HTTPS    bool
	// Box opens a mailbox. key names the session its connections belong to.
	Box   func(key string, a mail.Account) (mail.Mailbox, error)
	Close func(key string)
	// Revoke ends a grant and closes its connections.
	Revoke func(ctx context.Context, grant, why string) error
}

type session struct {
	hash    []byte
	key     string
	account mail.Account
	box     mail.Mailbox
}

func (p *Portal) cookie() web.Cookie { return web.Cookie{Name: "msm_portal", Secure: p.HTTPS} }

// sealContext ties a password to its session, mailbox and mail server.
func sealContext(hash []byte, mailbox, server string) string {
	return "portal\x00" + string(hash) + "\x00" + mailbox + "\x00" + server
}

// SessionKey names the connections of a portal session.
func SessionKey(hash []byte) string { return "portal " + string(hash) }

func (p *Portal) load(r *http.Request) (*session, error) {
	token := p.cookie().Get(r)
	if token == "" {
		return nil, store.ErrNotFound
	}
	h := vault.Hash(token)
	row, err := p.Store.GetPortalSession(r.Context(), h)
	if err != nil {
		return nil, err
	}
	srv, ok := p.Servers.For(row.Mailbox)
	if !ok || srv.Fingerprint() != row.Server {
		p.Close(SessionKey(h))
		return nil, errors.Join(store.ErrNotFound, p.Store.EndPortalSession(r.Context(), h))
	}
	c := sealContext(h, row.Mailbox, srv.Fingerprint())
	key, err := p.Vault.Unwrap(token, row.Wrapped, c)
	if err != nil {
		return nil, store.ErrNotFound
	}
	pw, err := vault.Open(key, row.Secret, c)
	if err != nil {
		return nil, store.ErrNotFound
	}
	s := &session{hash: h, key: SessionKey(h), account: mail.Account{Address: row.Mailbox, Password: string(pw), Server: srv}}
	s.box, err = p.Box(s.key, s.account)
	return s, err
}

// Routes adds the portal to mux.
func (p *Portal) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /portal/login", p.showLogin)
	mux.HandleFunc("POST /portal/login", p.login)
	mux.HandleFunc("POST /portal/logout", p.signedIn(p.logout))
	mux.HandleFunc("GET /portal", p.signedIn(p.approvals))
	mux.HandleFunc("GET /portal/send/{id}", p.signedIn(p.review))
	mux.HandleFunc("POST /portal/send/{id}", p.signedIn(p.decide))
	mux.HandleFunc("GET /portal/send/{id}/file/{n}", p.signedIn(p.file))
	mux.HandleFunc("GET /portal/agents", p.signedIn(p.agents))
	mux.HandleFunc("POST /portal/agents/revoke", p.signedIn(p.revoke))
	mux.HandleFunc("GET /portal/activity", p.signedIn(p.activity))
	if p.Key != "" {
		mux.HandleFunc("GET /api/webmail/pending", p.pending)
	}
}

func (p *Portal) signedIn(h func(http.ResponseWriter, *http.Request, *session) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		s, err := p.load(r)
		if err == nil {
			err = h(w, r, s)
		}
		switch {
		case err == nil:
		case errors.Is(err, store.ErrNotFound):
			next := "/portal"
			if r.Method == http.MethodGet {
				next = r.URL.Path
			}
			p.cookie().Clear(w)
			http.Redirect(w, r, "/portal/login?next="+next, http.StatusSeeOther) //nolint:gosec // always this site; login checks next with SafePath
		case errors.Is(err, mail.ErrAuth) && s != nil:
			p.end(w, r, s)
			http.Redirect(w, r, "/portal/login", http.StatusSeeOther)
		default:
			text := "Something went wrong. Try again later."
			var me *mail.Error
			if errors.As(err, &me) {
				text = me.Message
			}
			p.Log.ErrorContext(r.Context(), "portal", "path", r.URL.Path, "error", err)
			p.Pages.Say(w, http.StatusInternalServerError, web.Message{Heading: "That didn't work", Text: text, Link: "/portal", LinkText: "Back to approvals"})
		}
	}
}

func (p *Portal) showLogin(w http.ResponseWriter, r *http.Request) {
	next := web.SafePath(r.URL.Query().Get("next"), "/portal")
	email, _ := signin.Normalize(r.URL.Query().Get("email"))
	// Webmail passes the address in use, which may differ from the last one.
	if s, err := p.load(r); err == nil && (email == "" || email == s.account.Address) {
		http.Redirect(w, r, next, http.StatusSeeOther) //nolint:gosec // SafePath keeps next on this site
		return
	}
	p.Pages.Render(w, http.StatusOK, "portal_login", map[string]any{"Title": "Sign in", "Next": next, "Email": email})
}

func (p *Portal) login(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	next, email := web.SafePath(r.PostFormValue("next"), "/portal"), strings.TrimSpace(r.PostFormValue("email"))
	acct, err := p.SignIn.SignIn(r.Context(), p.ClientIP(r), email, r.PostFormValue("password"))
	if err != nil {
		p.Pages.Render(w, http.StatusUnauthorized, "portal_login", map[string]any{"Title": "Sign in", "Next": next, "Email": email, "Error": err.Error()})
		return
	}
	token, key := vault.NewToken(""), vault.NewKey()
	h := vault.Hash(token)
	server := acct.Server.Fingerprint()
	c := sealContext(h, acct.Address, server)
	err = p.Store.AddPortalSession(r.Context(), store.PortalSession{Hash: h, Mailbox: acct.Address, Secret: vault.Seal(key, []byte(acct.Password), c), Wrapped: p.Vault.Wrap(token, key, c), ExpiresAt: p.Store.Now().Add(sessionLife), Server: server})
	if err != nil {
		p.Log.ErrorContext(r.Context(), "store session", "error", err)
		p.Pages.Say(w, http.StatusInternalServerError, web.Message{Heading: "That didn't work", Text: "Something went wrong. Try again later."})
		return
	}
	if old := p.cookie().Get(r); old != "" { // this browser's earlier session
		h := vault.Hash(old)
		if err := p.Store.EndPortalSession(r.Context(), h); err != nil {
			p.Log.ErrorContext(r.Context(), "end session", "error", err)
		}
		p.Close(SessionKey(h))
	}
	p.cookie().Set(w, token, sessionLife)
	http.Redirect(w, r, next, http.StatusSeeOther) //nolint:gosec // SafePath keeps next on this site
}

func (p *Portal) end(w http.ResponseWriter, r *http.Request, s *session) {
	if err := p.Store.EndPortalSession(r.Context(), s.hash); err != nil {
		p.Log.ErrorContext(r.Context(), "end session", "error", err)
	}
	p.Close(s.key)
	p.cookie().Clear(w)
}

func (p *Portal) logout(w http.ResponseWriter, r *http.Request, s *session) error {
	p.end(w, r, s)
	http.Redirect(w, r, "/portal/login", http.StatusSeeOther)
	return nil
}

type frame struct {
	Title, Page, Mailbox, Notice, Problem string
	Waiting                               int
	Data                                  any
}

var notices = map[string]string{"sent": "Message sent.", "rejected": "Rejected. The draft is still in your Drafts folder.", "revoked": "The agent's access has ended."}

func (p *Portal) show(w http.ResponseWriter, r *http.Request, s *session, status int, f frame, page string) error {
	ws, err := p.Store.WaitingSends(r.Context(), s.account.Address)
	if err != nil {
		return err
	}
	f.Mailbox, f.Waiting = s.account.Address, len(ws)
	if f.Notice == "" {
		f.Notice = notices[r.URL.Query().Get("done")]
	}
	p.Pages.Render(w, status, "portal_"+page, f)
	return nil
}

type waitingRow struct {
	store.Send
	Subject string
	To      []mail.Address
}

func (p *Portal) approvals(w http.ResponseWriter, r *http.Request, s *session) error {
	ws, err := p.Store.WaitingSends(r.Context(), s.account.Address)
	if err != nil {
		return err
	}
	var rows []waitingRow
	for i, one := range ws {
		row := waitingRow{Send: one, Subject: "Open to review"}
		if i < previews {
			m, err := s.box.Message(r.Context(), mail.Ref{Folder: one.Folder, UIDValidity: one.UIDValidity, UID: one.UID})
			switch {
			case errors.Is(err, mail.ErrAuth):
				return err
			case err == nil:
				row.Subject, row.To = m.Subject, m.To
			}
		}
		rows = append(rows, row)
	}
	return p.show(w, r, s, http.StatusOK, frame{Title: "Approvals", Page: "approvals", Data: rows}, "approvals")
}

type reviewPage struct {
	*approval.Review
	Webmail string
}

func (p *Portal) review(w http.ResponseWriter, r *http.Request, s *session) error {
	return p.showReview(w, r, s, http.StatusOK, "")
}

func (p *Portal) showReview(w http.ResponseWriter, r *http.Request, s *session, status int, problem string) error {
	v, err := p.Sends.Open(r.Context(), s.box, s.account.Address, r.PathValue("id"))
	if err != nil {
		var me *mail.Error
		if errors.Is(err, mail.ErrAuth) || !errors.As(err, &me) {
			return err
		}
		if v == nil {
			p.Pages.Say(w, http.StatusNotFound, web.Message{Heading: "Nothing to approve", Text: me.Message, Link: "/portal", LinkText: "Back to approvals"})
			return nil
		}
		if problem == "" {
			problem = me.Message
		}
	}
	return p.show(w, r, s, status, frame{Title: "Review", Page: "approvals", Problem: problem, Data: reviewPage{v, p.Webmail}}, "review")
}

func (p *Portal) decide(w http.ResponseWriter, r *http.Request, s *session) error {
	id := r.PathValue("id")
	var warning string
	var err error
	notice := "sent"
	switch r.PostFormValue("action") {
	case "approve":
		warning, err = p.Sends.Approve(r.Context(), s.box, s.account, id, r.PostFormValue("seen"))
	case "reject":
		notice, err = "rejected", p.Sends.Reject(r.Context(), s.account.Address, id)
	default:
		err = mail.Invalid("Choose approve or reject.")
	}
	if err != nil {
		var me *mail.Error
		if errors.Is(err, mail.ErrAuth) || !errors.As(err, &me) {
			return err
		}
		return p.showReview(w, r, s, http.StatusConflict, me.Message)
	}
	if warning != "" {
		p.Pages.Say(w, http.StatusOK, web.Message{Heading: "Message sent", Text: warning, Link: "/portal", LinkText: "Back to approvals"})
		return nil
	}
	http.Redirect(w, r, "/portal?done="+notice, http.StatusSeeOther)
	return nil
}

func (p *Portal) file(w http.ResponseWriter, r *http.Request, s *session) error {
	v, err := p.Sends.Open(r.Context(), s.box, s.account.Address, r.PathValue("id"))
	if err != nil {
		return err
	}
	n, err := strconv.Atoi(r.PathValue("n"))
	if err != nil || n < 0 || n >= len(v.Draft.Files) {
		http.NotFound(w, r)
		return nil
	}
	f := v.Draft.Files[n]
	// Always a download, never shown by the browser on this site.
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": mailmime.SafeFilename(f.Name)}))
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	h.Set("Cache-Control", "no-store")
	_, _ = w.Write(f.Data)
	return nil
}

type agentRow struct {
	store.Grant
	May string
}

var may = map[string]string{rules.ScopeRead: "read", rules.ScopeDraft: "write drafts", rules.ScopeOrganize: "organize", rules.ScopeSend: "send"}

func (p *Portal) agents(w http.ResponseWriter, r *http.Request, s *session) error {
	gs, err := p.Store.Grants(r.Context(), store.GrantFilter{Mailbox: s.account.Address, Active: true})
	if err != nil {
		return err
	}
	var rows []agentRow
	for _, g := range gs {
		var l []string
		for _, sc := range g.Scopes {
			l = append(l, may[sc])
		}
		rows = append(rows, agentRow{g, strings.Join(l, ", ")})
	}
	return p.show(w, r, s, http.StatusOK, frame{Title: "My agents", Page: "agents", Data: map[string]any{"Agents": rows, "Resource": p.Resource}}, "agents")
}

func (p *Portal) revoke(w http.ResponseWriter, r *http.Request, s *session) error {
	id := r.PostFormValue("grant")
	gs, err := p.Store.Grants(r.Context(), store.GrantFilter{ID: id, Mailbox: s.account.Address, Active: true})
	if err != nil {
		return err
	}
	if id != "" && len(gs) == 1 {
		if err := p.Revoke(r.Context(), id, "revoked by the user"); err != nil {
			return err
		}
	}
	http.Redirect(w, r, "/portal/agents?done=revoked", http.StatusSeeOther)
	return nil
}

func (p *Portal) activity(w http.ResponseWriter, r *http.Request, s *session) error {
	as, err := p.Store.Activities(r.Context(), store.ActivityFilter{Mailbox: s.account.Address, Limit: 200})
	if err != nil {
		return err
	}
	return p.show(w, r, s, http.StatusOK, frame{Title: "Activity", Page: "activity", Data: as}, "activity")
}

// pending tells the webmail plugin how many messages wait for a mailbox. It
// returns a number and nothing else.
func (p *Portal) pending(w http.ResponseWriter, r *http.Request) {
	got, want := sha256.Sum256([]byte(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))), sha256.Sum256([]byte(p.Key))
	if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
		http.Error(w, "Wrong key", http.StatusUnauthorized)
		return
	}
	m, ok := signin.Normalize(r.URL.Query().Get("mailbox"))
	if !ok {
		http.Error(w, "Unknown mailbox", http.StatusBadRequest)
		return
	}
	ws, err := p.Store.WaitingSends(r.Context(), m)
	if err != nil {
		p.Log.ErrorContext(r.Context(), "pending count", "error", err)
		http.Error(w, "Try again later", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]int{"pending": len(ws)})
}
