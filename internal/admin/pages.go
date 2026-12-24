package admin

import (
	"encoding/csv"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/juliowriter/mailserver-mcp/internal/plain"
	"github.com/juliowriter/mailserver-mcp/internal/rules"
	"github.com/juliowriter/mailserver-mcp/internal/store"
	"github.com/juliowriter/mailserver-mcp/internal/vault"
)

type period struct {
	Name string
	store.Totals
}

func (d *Dashboard) overview(w http.ResponseWriter, r *request) error {
	ctx, dom := r.Context(), r.domains()
	boxes, agents, err := d.Store.Connected(ctx, dom)
	if err != nil {
		return err
	}
	var ps []period
	for _, p := range []struct {
		name string
		days int
	}{{"24 hours", 1}, {"7 days", 7}, {"30 days", 30}} {
		t, err := d.Store.Totals(ctx, dom, d.Store.Now().AddDate(0, 0, -p.days))
		if err != nil {
			return err
		}
		ps = append(ps, period{p.name, t})
	}
	recent, err := d.Store.Activities(ctx, store.ActivityFilter{Domains: dom, Limit: 8})
	if err != nil {
		return err
	}
	waiting := 0
	if overall.allows(r.admin.Role) {
		cs, err := d.Store.Clients(ctx)
		if err != nil {
			return err
		}
		for _, c := range cs {
			if c.Status == store.ClientWaiting {
				waiting++
			}
		}
	}
	return d.show(w, r, "Overview", "overview", map[string]any{"Mailboxes": boxes, "Agents": agents, "Periods": ps, "Recent": recent, "Waiting": waiting})
}

func (d *Dashboard) pause(w http.ResponseWriter, r *request) error {
	on := r.FormValue("on") == "1"
	if err := d.Store.SetPaused(r.Context(), on); err != nil {
		return err
	}
	what := map[bool]string{true: "paused", false: "resumed"}[on]
	if err := d.log(r, what+" all agents", "", ""); err != nil {
		return err
	}
	return done(w, r, "/admin", what)
}

func (d *Dashboard) users(w http.ResponseWriter, r *request) error {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	us, err := d.Store.Users(r.Context(), r.domains(), q)
	if err != nil {
		return err
	}
	return d.show(w, r, "Users", "users", map[string]any{"Users": us, "Q": q})
}

// target reads the mailbox in the path and checks that the admin covers it.
// Domain admins get the same answer for other domains as for missing ones.
func (r *request) target() (string, error) {
	m := r.PathValue("mailbox")
	local, dom, ok := strings.Cut(m, "@")
	if n, err := rules.Domain(dom); !ok || local == "" || err != nil || n != dom || m != strings.ToLower(m) || !r.covers(m) {
		return "", errMissing
	}
	return m, nil
}

func (d *Dashboard) user(w http.ResponseWriter, r *request) error {
	m, err := r.target()
	if err != nil {
		return err
	}
	ctx := r.Context()
	gs, err := d.Store.Grants(ctx, store.GrantFilter{Mailbox: m})
	if err != nil {
		return err
	}
	s, err := d.Store.Standing(ctx, m, "")
	if err != nil {
		return err
	}
	as, err := d.Store.Activities(ctx, store.ActivityFilter{Mailbox: m, Limit: 20})
	if err != nil {
		return err
	}
	us, err := d.Store.Users(ctx, r.domains(), m)
	if err != nil {
		return err
	}
	sent := 0
	for _, u := range us {
		if u.Mailbox == m {
			sent = u.SentHour
		}
	}
	return d.show(w, r, m, "user", map[string]any{"Mailbox": m, "Grants": gs, "Blocked": s.MailboxBlocked, "Own": !s.Mailbox.Empty(),
		"Policy": describe(rules.Resolve(s.Global, s.Domain, s.Mailbox)), "Activity": as, "SentHour": sent})
}

func (d *Dashboard) block(w http.ResponseWriter, r *request) error {
	m, err := r.target()
	if err != nil {
		return err
	}
	on := r.FormValue("on") == "1"
	if err := d.Store.BlockMailbox(r.Context(), m, on); err != nil {
		return err
	}
	what := map[bool]string{true: "blocked", false: "unblocked"}[on]
	if err := d.log(r, what+" mailbox", m, ""); err != nil {
		return err
	}
	return done(w, r, "/admin/users/"+url.PathEscape(m), what)
}

func (d *Dashboard) revoke(w http.ResponseWriter, r *request) error {
	m, err := r.target()
	if err != nil {
		return err
	}
	// Without an ID this ends every agent of the mailbox.
	gs, err := d.Store.Grants(r.Context(), store.GrantFilter{ID: r.FormValue("grant"), Mailbox: m, Active: true})
	if err != nil {
		return err
	}
	for _, g := range gs {
		if err := d.Revoke(r.Context(), g.ID, "revoked by an admin"); err != nil {
			return err
		}
		if err := d.log(r, "revoked agent", m, g.ClientName); err != nil {
			return err
		}
	}
	return done(w, r, "/admin/users/"+url.PathEscape(m), "revoked")
}

func (d *Dashboard) agents(w http.ResponseWriter, r *request) error {
	cs, err := d.Store.Clients(r.Context())
	if err != nil {
		return err
	}
	strict, err := d.Store.ApprovesClients(r.Context())
	if err != nil {
		return err
	}
	return d.show(w, r, "Agents", "agents", map[string]any{"Clients": cs, "Strict": strict})
}

func (d *Dashboard) agentStatus(w http.ResponseWriter, r *request) error {
	status, id := r.FormValue("status"), r.FormValue("id")
	if status != store.ClientAllowed && status != store.ClientBlocked {
		return wrong("Choose allow or block.")
	}
	if err := d.Store.SetClientStatus(r.Context(), id, status); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return errMissing
		}
		return err
	}
	if err := d.log(r, status+" app", id, ""); err != nil {
		return err
	}
	return done(w, r, "/admin/agents", "saved")
}

func (d *Dashboard) newAgents(w http.ResponseWriter, r *request) error {
	on := r.FormValue("on") == "1"
	if err := d.Store.SetApprovesClients(r.Context(), on); err != nil {
		return err
	}
	if err := d.log(r, "changed approval of new apps", "", map[bool]string{true: "an admin must allow them", false: "allowed at once"}[on]); err != nil {
		return err
	}
	return done(w, r, "/admin/agents", "saved")
}

const pageSize = 100

func (r *request) filter() (store.ActivityFilter, error) {
	v := r.FormValue
	f := store.ActivityFilter{Mailbox: strings.ToLower(strings.TrimSpace(v("user"))), Domains: r.domains(), Client: v("agent"), Tool: v("tool"), Result: v("result")}
	for _, x := range []struct {
		name string
		to   *time.Time
		days int
	}{{"from", &f.From, 0}, {"to", &f.To, 1}} {
		if s := v(x.name); s != "" {
			t, err := time.Parse(time.DateOnly, s)
			if err != nil {
				return f, wrong("Dates look like 2026-12-31.")
			}
			*x.to = t.AddDate(0, 0, x.days)
		}
	}
	return f, nil
}

func (d *Dashboard) activity(w http.ResponseWriter, r *request) error {
	f, err := r.filter()
	if err != nil {
		return err
	}
	f.Before, _ = strconv.ParseInt(r.FormValue("before"), 10, 64)
	f.Limit = pageSize + 1
	as, err := d.Store.Activities(r.Context(), f)
	if err != nil {
		return err
	}
	next := ""
	if len(as) > pageSize {
		as = as[:pageSize]
		q := r.URL.Query()
		q.Set("before", strconv.FormatInt(as[pageSize-1].ID, 10))
		next = "/admin/activity?" + q.Encode()
	}
	days, err := d.Store.Retention(r.Context())
	if err != nil {
		return err
	}
	tools := make([]string, 0, len(rules.ToolScopes))
	for t := range rules.ToolScopes {
		tools = append(tools, t)
	}
	slices.Sort(tools)
	q := map[string]string{}
	for _, k := range []string{"user", "agent", "tool", "result", "from", "to"} {
		q[k] = r.FormValue(k)
	}
	return d.show(w, r, "Activity", "activity", map[string]any{"Rows": as, "Next": next, "Days": days, "Tools": tools, "Q": q})
}

// cell keeps spreadsheets from running a value as a formula.
func cell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func (d *Dashboard) export(w http.ResponseWriter, r *request) error {
	f, err := r.filter()
	if err != nil {
		return err
	}
	if ok, err := d.fresh(w, r, "Export activity"); !ok || err != nil {
		return err
	}
	if err := d.log(r, "exported activity", f.Mailbox, ""); err != nil {
		return err
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="activity.csv"`)
	w.Header().Set("Cache-Control", "no-store")
	c := csv.NewWriter(w)
	_ = c.Write([]string{"time", "user", "agent", "tool", "folder", "messages", "recipients", "result", "milliseconds"})
	err = d.Store.EachActivity(r.Context(), f, func(a store.Activity) error {
		return c.Write([]string{a.At.UTC().Format(time.RFC3339), cell(a.Mailbox), cell(a.ClientName), a.Tool, cell(a.Folder), strconv.Itoa(a.Count), cell(strings.Join(a.Recipients, " ")), a.Result, strconv.FormatInt(a.Took.Milliseconds(), 10)})
	})
	c.Flush()
	if err != nil {
		d.Log.ErrorContext(r.Context(), "export", "error", err)
		panic(http.ErrAbortHandler) // a cut download must not look complete
	}
	return nil
}

func (d *Dashboard) retention(w http.ResponseWriter, r *request) error {
	n, err := strconv.Atoi(r.FormValue("days"))
	if err != nil || n < 1 || n > 3650 {
		return wrong("Days must be a number between 1 and 3650.")
	}
	if err := d.Store.SetRetention(r.Context(), n); err != nil {
		return err
	}
	if err := d.log(r, "changed how long activity is kept", "", fmt.Sprintf("%d days", n)); err != nil {
		return err
	}
	return done(w, r, "/admin/activity", "saved")
}

func (d *Dashboard) health(w http.ResponseWriter, r *request) error {
	return d.show(w, r, "Health", "health", d.Health(r.Context(), false))
}

func (d *Dashboard) runHealth(w http.ResponseWriter, r *request) error {
	d.Health(r.Context(), true)
	return done(w, r, "/admin/health", "checked")
}

func (d *Dashboard) admins(w http.ResponseWriter, r *request) error {
	return d.showAdmins(w, r, "", "")
}

func (d *Dashboard) showAdmins(w http.ResponseWriter, r *request, link, name string) error {
	as, err := d.Store.Admins(r.Context())
	if err != nil {
		return err
	}
	cs, err := d.Store.Changes(r.Context(), 100)
	if err != nil {
		return err
	}
	return d.show(w, r, "Admins", "admins", map[string]any{"Admins": as, "Changes": cs, "Link": link, "For": name})
}

// NewInvite prepares an account and the setup link for it.
func NewInvite(url, name, role string, domains []string) (a store.Admin, token []byte, link string, err error) {
	name = plain.Line(name)
	if name == "" || len(name) > 60 {
		return a, nil, "", errors.New("a name of at most 60 characters is needed")
	}
	if !slices.Contains(store.Roles, role) {
		return a, nil, "", errors.New("role must be owner, domain or viewer")
	}
	a = store.Admin{ID: vault.NewToken("a_")[:24], Name: name, Role: role}
	for _, x := range domains {
		n, err := rules.Domain(x)
		if err != nil {
			return a, nil, "", err
		}
		a.Domains = append(a.Domains, n)
	}
	if (role == store.RoleDomain) != (len(a.Domains) > 0) {
		return a, nil, "", errors.New("domain admins need at least one domain; other roles take none")
	}
	t := vault.NewToken("")
	return a, vault.Hash(t), url + "/admin/setup#" + t, nil
}

func splitList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' || r == ';' })
}

func (d *Dashboard) invite(w http.ResponseWriter, r *request) error {
	a, token, link, err := NewInvite(d.URL, r.FormValue("name"), r.FormValue("role"), splitList(r.FormValue("domains")))
	if err != nil {
		return wrong("Check the form: " + err.Error() + ".")
	}
	if _, err := d.Store.Admin(r.Context(), a.Name); err == nil {
		return wrong("There is already an admin with that name.")
	}
	if ok, err := d.fresh(w, r, "Invite "+a.Name+" as "+a.Role); !ok || err != nil {
		return err
	}
	if err := d.Store.InviteAdmin(r.Context(), a, token, d.Store.Now().Add(InviteLife)); err != nil {
		return err
	}
	if err := d.log(r, "invited admin", a.Name, strings.TrimSpace(a.Role+" "+strings.Join(a.Domains, " "))); err != nil {
		return err
	}
	return d.showAdmins(w, r, link, a.Name)
}

func (d *Dashboard) remove(w http.ResponseWriter, r *request) error {
	a, err := d.Store.Admin(r.Context(), r.FormValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		return errMissing
	}
	if err != nil {
		return err
	}
	if a.ID == r.admin.ID {
		return wrong("You can't remove yourself. Ask another owner.")
	}
	if err := d.Store.RemoveAdmin(r.Context(), a.ID); err != nil {
		if errors.Is(err, store.ErrLastOwner) {
			return wrong("This is the last owner.")
		}
		return err
	}
	if err := d.log(r, "removed admin", a.Name, ""); err != nil {
		return err
	}
	return done(w, r, "/admin/admins", "removed")
}
