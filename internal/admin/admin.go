// Package admin is the dashboard. It works only with settings and activity
// records. It must never import a package that can reach mail; a test checks
// that.
package admin

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/juliowriter/mailserver-mcp/internal/config"
	"github.com/juliowriter/mailserver-mcp/internal/providers"
	"github.com/juliowriter/mailserver-mcp/internal/servers"
	"github.com/juliowriter/mailserver-mcp/internal/store"
	"github.com/juliowriter/mailserver-mcp/internal/vault"
	"github.com/juliowriter/mailserver-mcp/internal/web"
)

const (
	sessionLife = 8 * time.Hour
	// InviteLife is how long a setup link works.
	InviteLife = 15 * time.Minute
)

// ServerHealth is the state of one mail server.
type ServerHealth struct {
	Name    string
	Domains []string
	Results []HealthResult
}

// HealthResult is one finding of the health check.
type HealthResult struct {
	Name, Level, Detail, Fix string
	Latency                  time.Duration
	Expires                  time.Time
}

// Health is what the health page shows.
type Health struct {
	At          time.Time
	Servers     []ServerHealth
	Connections int
}

// Dashboard serves the admin pages.
type Dashboard struct {
	Store    *store.Store
	Pages    *web.Pages
	Log      *slog.Logger
	URL      string // public address of the dashboard, without /admin
	ClientIP func(*http.Request) netip.Addr
	Version  string
	// Revoke ends a grant and closes its connections.
	Revoke func(ctx context.Context, grant, why string) error
	// Servers holds the mail servers.
	Servers *servers.Registry
	// Detect looks up which provider a domain uses.
	Detect func(ctx context.Context, domain string) providers.Found
	// Test tries a mail server, and a login if address isn't empty.
	Test func(ctx context.Context, s *config.Server, address, password string) []HealthResult
	// Health returns the latest check, or runs it again.
	Health func(ctx context.Context, again bool) Health

	auth       *webauthn.WebAuthn
	cookie     web.Cookie
	ceremonies ceremonies
	tries      *web.Limiter
	tests      *web.Limiter
}

// Init prepares the dashboard after its fields are set.
func (d *Dashboard) Init() error {
	u, err := url.Parse(d.URL)
	if err != nil {
		return err
	}
	d.auth, err = webauthn.New(&webauthn.Config{RPID: u.Hostname(), RPDisplayName: "Mailserver MCP", RPOrigins: []string{u.Scheme + "://" + u.Host}})
	d.cookie = web.Cookie{Name: "msm_admin", Secure: u.Scheme == "https", Strict: true}
	d.tries = &web.Limiter{Max: 60, Window: 15 * time.Minute}
	d.tests = &web.Limiter{Max: 15, Window: 15 * time.Minute}
	return err
}

// access says who may use a route.
type access int

const (
	open       access = iota // no sign-in needed
	anyone                   // every admin; domain admins see only their domains
	overall                  // owners and viewers: pages about the whole service
	manages                  // owners and domain admins; the handler checks the domain
	ownersOnly               //
)

func (a access) allows(role string) bool {
	switch a {
	case open, anyone:
		return true
	case overall:
		return role == store.RoleOwner || role == store.RoleViewer
	case manages:
		return role == store.RoleOwner || role == store.RoleDomain
	default:
		return role == store.RoleOwner
	}
}

type route struct {
	pattern string
	access  access
	handle  func(d *Dashboard, w http.ResponseWriter, r *request) error
}

// request is a request by a signed-in admin.
type request struct {
	*http.Request
	admin   *store.Admin
	session []byte
}

// domains returns the domains the admin may see, or nil for all.
func (r *request) domains() []string {
	if r.admin.Role != store.RoleDomain {
		return nil
	}
	if r.admin.Domains == nil {
		return []string{}
	}
	return r.admin.Domains
}

// covers reports whether a domain or mailbox is the admin's to see.
func (r *request) covers(level string) bool {
	return r.admin.Role != store.RoleDomain || slices.Contains(r.admin.Domains, level[strings.LastIndexByte(level, '@')+1:])
}

// Every route is in this table, so that a test can try each role on each.
var routes = []route{
	{"GET /admin/login", open, (*Dashboard).showLogin},
	{"POST /admin/login/begin", open, (*Dashboard).beginLogin},
	{"POST /admin/login/finish", open, (*Dashboard).finishLogin},
	{"GET /admin/setup", open, (*Dashboard).showSetup},
	{"POST /admin/setup/begin", open, (*Dashboard).beginSetup},
	{"POST /admin/setup/finish", open, (*Dashboard).finishSetup},
	{"POST /admin/confirm/begin", anyone, (*Dashboard).beginConfirm},
	{"POST /admin/confirm/finish", anyone, (*Dashboard).finishConfirm},
	{"POST /admin/logout", anyone, (*Dashboard).logout},

	{"GET /admin", anyone, (*Dashboard).overview},
	{"POST /admin/pause", ownersOnly, (*Dashboard).pause},
	{"GET /admin/users", anyone, (*Dashboard).users},
	{"GET /admin/users/{mailbox}", anyone, (*Dashboard).user},
	{"POST /admin/users/{mailbox}/block", manages, (*Dashboard).block},
	{"POST /admin/users/{mailbox}/revoke", manages, (*Dashboard).revoke},
	{"GET /admin/agents", overall, (*Dashboard).agents},
	{"POST /admin/agents/status", ownersOnly, (*Dashboard).agentStatus},
	{"POST /admin/agents/new", ownersOnly, (*Dashboard).newAgents},
	{"GET /admin/servers", anyone, (*Dashboard).servers},
	{"GET /admin/servers/new", ownersOnly, (*Dashboard).newServer},
	{"POST /admin/servers/save", ownersOnly, (*Dashboard).saveServer},
	{"GET /admin/servers/{id}", anyone, (*Dashboard).server},
	{"GET /admin/servers/{id}/edit", ownersOnly, (*Dashboard).editServer},
	{"POST /admin/servers/{id}/test", ownersOnly, (*Dashboard).testServer},
	{"POST /admin/servers/{id}/enable", ownersOnly, (*Dashboard).enableServer},
	{"POST /admin/servers/{id}/delete", ownersOnly, (*Dashboard).deleteServer},
	{"GET /admin/policies", anyone, (*Dashboard).policies},
	{"GET /admin/policies/edit", manages, (*Dashboard).editPolicy},
	{"POST /admin/policies/edit", manages, (*Dashboard).savePolicy},
	{"GET /admin/activity", anyone, (*Dashboard).activity},
	{"POST /admin/activity/export", anyone, (*Dashboard).export},
	{"POST /admin/activity/retention", ownersOnly, (*Dashboard).retention},
	{"GET /admin/health", overall, (*Dashboard).health},
	{"POST /admin/health", ownersOnly, (*Dashboard).runHealth},
	{"GET /admin/admins", overall, (*Dashboard).admins},
	{"POST /admin/admins/invite", ownersOnly, (*Dashboard).invite},
	{"POST /admin/admins/remove", ownersOnly, (*Dashboard).remove},
}

// failure is an error with text for the admin.
type failure struct {
	status int
	text   string
}

func (f *failure) Error() string { return f.text }

func wrong(text string) error { return &failure{http.StatusBadRequest, text} }

var (
	errForbidden = &failure{http.StatusForbidden, "Your role doesn't allow this."}
	errMissing   = &failure{http.StatusNotFound, "There is nothing at this address."}
)

// Routes adds the dashboard to mux.
func (d *Dashboard) Routes(mux *http.ServeMux) {
	for _, rt := range routes {
		mux.HandleFunc(rt.pattern, func(w http.ResponseWriter, hr *http.Request) {
			hr.Body = http.MaxBytesReader(w, hr.Body, 1<<20)
			r := &request{Request: hr}
			if token := d.cookie.Get(hr); token != "" {
				r.session = vault.Hash(token)
				a, err := d.Store.AdminSession(hr.Context(), r.session)
				if err != nil && !errors.Is(err, store.ErrNotFound) {
					d.fail(w, r, err)
					return
				}
				r.admin = a
			}
			switch {
			case rt.access != open && r.admin == nil:
				if hr.Method == http.MethodGet {
					http.Redirect(w, hr, "/admin/login?next="+url.QueryEscape(hr.URL.RequestURI()), http.StatusSeeOther)
					return
				}
				d.fail(w, r, &failure{http.StatusUnauthorized, "Your session has ended. Sign in again."})
				return
			case rt.access != open && !rt.access.allows(r.admin.Role):
				d.fail(w, r, errForbidden)
				return
			}
			if err := rt.handle(d, w, r); err != nil {
				d.fail(w, r, err)
			}
		})
	}
}

func (d *Dashboard) fail(w http.ResponseWriter, r *request, err error) {
	var f *failure
	if !errors.As(err, &f) {
		d.Log.ErrorContext(r.Context(), "dashboard", "path", r.URL.Path, "error", err)
		f = &failure{http.StatusInternalServerError, "Something went wrong. Try again later."}
	}
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		reply(w, f.status, map[string]string{"error": f.text})
		return
	}
	heading := "That didn't work"
	switch f.status {
	case http.StatusForbidden:
		heading = "Not allowed"
	case http.StatusNotFound:
		heading = "Page not found"
	}
	d.Pages.Say(w, f.status, web.Message{Heading: heading, Text: f.text, Link: "/admin", LinkText: "Back to the dashboard"})
}

// frame is what every page needs.
type frame struct {
	Title, Page, Notice string
	Admin               *store.Admin
	Owner, Manages      bool
	Paused              bool
	Version             string
	Data                any
}

var notices = map[string]string{
	"saved": "Saved. It applies from the next call.", "revoked": "Access ended and connections closed.", "blocked": "Mailbox blocked.", "unblocked": "Mailbox unblocked.",
	"paused": "All agents are paused.", "resumed": "Agents can work again.", "removed": "Admin removed.",
	"server": "Mail server saved.", "server_on": "People in these domains can now connect agents.", "server_off": "Switched off. Agents stay connected but can't reach mail until you switch it on again.", "server_gone": "Mail server removed.", "checked": "Checks finished.",
}

func (d *Dashboard) show(w http.ResponseWriter, r *request, title, page string, data any) error {
	paused, err := d.Store.Paused(r.Context())
	if err != nil {
		return err
	}
	d.Pages.Render(w, http.StatusOK, "admin_"+page, frame{Title: title, Page: page, Notice: notices[r.URL.Query().Get("done")], Admin: r.admin,
		Owner: r.admin.Role == store.RoleOwner, Manages: manages.allows(r.admin.Role), Paused: paused, Version: d.Version, Data: data})
	return nil
}

func done(w http.ResponseWriter, r *request, path, notice string) error {
	http.Redirect(w, r.Request, path+"?done="+notice, http.StatusSeeOther)
	return nil
}

func (d *Dashboard) log(r *request, action, target, detail string) error {
	d.Log.InfoContext(r.Context(), "admin change", "admin", r.admin.Name, "action", action, "target", target, "detail", detail)
	return d.Store.LogChange(r.Context(), store.Change{Admin: r.admin.Name, Action: action, Target: target, Detail: detail})
}

type field struct{ Name, Value string }

// fresh makes sure the admin just used the passkey. If not, it shows a page
// that asks for it and then sends the same form again.
func (d *Dashboard) fresh(w http.ResponseWriter, r *request, what string) (bool, error) {
	ok, err := d.Store.UseConfirmation(r.Context(), r.session)
	if ok || err != nil {
		return ok, err
	}
	var fields []field
	for k, vs := range r.PostForm {
		for _, v := range vs {
			fields = append(fields, field{k, v})
		}
	}
	return false, d.show(w, r, "Confirm with your passkey", "confirm", map[string]any{"What": what, "Action": r.URL.RequestURI(), "Fields": fields})
}
