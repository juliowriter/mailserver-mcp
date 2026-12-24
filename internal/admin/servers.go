package admin

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/juliowriter/mailserver-mcp/internal/config"
	"github.com/juliowriter/mailserver-mcp/internal/providers"
	"github.com/juliowriter/mailserver-mcp/internal/rules"
	"github.com/juliowriter/mailserver-mcp/internal/servers"
	"github.com/juliowriter/mailserver-mcp/internal/store"
)

// custom stands for settings typed by hand.
const custom = "custom"

func serverPath(id string) string { return "/admin/servers/" + url.PathEscape(id) }

// visible returns a server as the admin may see it. Domain admins see it only
// through their own domains.
func (d *Dashboard) visible(r *request, e servers.Entry) (servers.Entry, bool) {
	mine := r.domains()
	if mine == nil {
		return e, true
	}
	c := *e.Server
	c.Domains, c.Addresses = nil, nil
	for _, dom := range mine {
		if s, ok := d.Servers.Holder(dom); ok && s.ID == e.ID {
			c.Domains = append(c.Domains, dom)
		}
	}
	for _, a := range e.Addresses {
		if r.covers(a) {
			c.Addresses = append(c.Addresses, a)
		}
	}
	e.Server = &c
	return e, len(c.Domains) > 0
}

func (d *Dashboard) servers(w http.ResponseWriter, r *request) error {
	var out []servers.Entry
	for _, e := range d.Servers.All() {
		if e, ok := d.visible(r, e); ok {
			out = append(out, e)
		}
	}
	return d.show(w, r, "Mail servers", "servers", out)
}

func (d *Dashboard) server(w http.ResponseWriter, r *request) error {
	return d.showServer(w, r, nil, "")
}

func (d *Dashboard) showServer(w http.ResponseWriter, r *request, results []HealthResult, problem string) error {
	e, ok := d.Servers.Get(r.PathValue("id"))
	if ok {
		e, ok = d.visible(r, e)
	}
	if !ok {
		return errMissing
	}
	p, _ := providers.Get(e.Preset)
	return d.show(w, r, e.Title(), "server", map[string]any{"S": e, "Path": serverPath(e.ID), "Editable": e.Source == servers.Dashboard && r.admin.Role == store.RoleOwner,
		"Preset": p, "SavesSent": e.SavesSent(), "Results": results, "Error": problem})
}

// form is the page for a new or changed server.
type form struct {
	ID, Domains, Addresses string
	S                      config.Server
	SaveSent, OtherPorts   bool
	Preset                 providers.Preset
	Listed                 bool // the domain is a public one
	Error                  string
}

func (d *Dashboard) showForm(w http.ResponseWriter, r *request, f form) error {
	title := "Add a mail server"
	if f.ID != "" {
		title = "Change " + f.S.Title()
	}
	return d.show(w, r, title, "server_form", f)
}

func newForm(id string, s config.Server) form {
	p, _ := providers.Get(s.Preset)
	return form{ID: id, S: s, Domains: strings.Join(s.Domains, "\n"), Addresses: strings.Join(s.Addresses, "\n"), SaveSent: s.SavesSent(), OtherPorts: otherPorts(&s), Preset: p,
		Listed: slices.ContainsFunc(s.Domains, providers.Public)}
}

// newServer asks for a domain, looks it up and shows the form filled in.
func (d *Dashboard) newServer(w http.ResponseWriter, r *request) error {
	find := func(domain, problem string, f providers.Found) error {
		return d.show(w, r, "Add a mail server", "server_find", map[string]any{"Domain": domain, "Error": problem, "Found": f, "All": providers.All()})
	}
	q := r.URL.Query()
	domain, preset := strings.TrimSpace(q.Get("domain")), q.Get("preset")
	if domain == "" {
		return find("", "", providers.Found{})
	}
	s := config.Server{Domains: []string{domain}, IMAPHost: "x", SMTPHost: "x"}
	if err := s.Validate(); err != nil || s.Domains[0] == "*" {
		return find(domain, "Enter one domain, such as example.com.", providers.Found{})
	}
	domain = s.Domains[0]
	if e, ok := d.Servers.Holder(domain); ok && slices.Contains(e.Domains, domain) {
		return find(domain, domain+" already belongs to "+e.Title()+".", providers.Found{})
	}
	if preset == "" {
		f := d.Detect(r.Context(), domain)
		switch {
		case f.Unsupported != "" || len(f.Presets) > 1:
			return find(domain, "", f)
		case len(f.Presets) == 1:
			preset = f.Presets[0].ID
		case f.Server != nil:
			s = *f.Server
			s.Domains = []string{domain}
			return d.showForm(w, r, blank(s))
		}
	}
	if p, ok := providers.Get(preset); ok {
		return d.showForm(w, r, blank(p.Server(domain)))
	}
	return d.showForm(w, r, blank(config.Server{Domains: []string{domain}}))
}

// blank fills in what a new server needs besides its hosts.
func blank(s config.Server) form {
	if s.IMAPPort == 0 {
		s.IMAPPort, s.IMAPTLS = 993, "implicit"
	}
	if s.SMTPPort == 0 {
		s.SMTPPort, s.SMTPTLS = 465, "implicit"
	}
	if slices.ContainsFunc(s.Domains, providers.Public) {
		s.AccessMode = config.AccessListed
	}
	return newForm("", s)
}

func otherPorts(s *config.Server) bool {
	return (s.IMAPPort != 993 && s.IMAPPort != 143) || (s.SMTPPort != 465 && s.SMTPPort != 587)
}

func (r *request) server() (config.Server, error) {
	v := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	save := v("save_sent") == "1"
	s := config.Server{Name: v("name"), Domains: splitList(v("domains")), IMAPHost: strings.ToLower(v("imap_host")), IMAPTLS: v("imap_tls"), SMTPHost: strings.ToLower(v("smtp_host")), SMTPTLS: v("smtp_tls"),
		UsernameFormat: v("username_format"), AccessMode: v("access_mode"), SaveSent: &save, Folders: config.Folders{Sent: v("sent"), Drafts: v("drafts"), Trash: v("trash")}}
	if s.AccessMode == config.AccessListed {
		s.Addresses = splitList(v("addresses"))
	}
	if p, ok := providers.Get(v("preset")); ok {
		s.Preset = p.ID
	}
	var e1, e2 error
	s.IMAPPort, e1 = strconv.Atoi(v("imap_port"))
	s.SMTPPort, e2 = strconv.Atoi(v("smtp_port"))
	if e1 != nil || e2 != nil {
		return s, servers.Problem("Ports must be whole numbers.")
	}
	for _, x := range []string{s.Name, s.IMAPHost, s.SMTPHost, s.Folders.Sent, s.Folders.Drafts, s.Folders.Trash} {
		if len(x) > 253 || strings.ContainsFunc(x, func(c rune) bool { return c < ' ' || c == 0x7f }) {
			return s, servers.Problem("A name is too long or has characters that don't belong there.")
		}
	}
	if strings.ContainsAny(s.IMAPHost+s.SMTPHost, "/:@ ") {
		return s, servers.Problem("Enter host names only, such as imap.example.com, without a port or address.")
	}
	return s, nil
}

// ends counts the agents that lose access when a server changes to next, or
// is removed when next is nil.
func (d *Dashboard) ends(ctx context.Context, id string, next *config.Server) (int, error) {
	gs, err := d.Store.Grants(ctx, store.GrantFilter{Active: true})
	if err != nil {
		return 0, err
	}
	n := 0
	for _, g := range gs {
		now, ok := d.Servers.For(g.Mailbox)
		if !ok || now.ID != id {
			continue
		}
		dom := g.Mailbox[strings.LastIndexByte(g.Mailbox, '@')+1:]
		if next == nil || next.Fingerprint() != g.Server || !slices.Contains(next.Domains, dom) || !next.Admits(g.Mailbox) {
			n++
		}
	}
	return n, nil
}

func loses(n int) string {
	switch n {
	case 0:
		return ""
	case 1:
		return " and end access for 1 connected agent"
	}
	return fmt.Sprintf(" and end access for %d connected agents", n)
}

func (d *Dashboard) saveServer(w http.ResponseWriter, r *request) error {
	id := r.PostFormValue("id")
	s, err := r.server()
	if err == nil && otherPorts(&s) && r.PostFormValue("other_ports") != "1" {
		err = servers.Problem("These aren't the usual mail ports (993 or 143, and 465 or 587). Tick the box below the ports if they are right.")
	}
	if err == nil {
		err = d.Servers.Check(id, &s)
	}
	var p servers.Problem
	if errors.As(err, &p) {
		f := newForm(id, s)
		f.Error, f.Domains, f.Addresses = string(p), r.PostFormValue("domains"), r.PostFormValue("addresses")
		return d.showForm(w, r, f)
	}
	if err != nil {
		return err
	}
	what := "Add the mail server " + s.Title()
	if id != "" {
		old, ok := d.Servers.Get(id)
		if !ok || old.Source != servers.Dashboard {
			return errMissing
		}
		n, err := d.ends(r.Context(), id, &s)
		if err != nil {
			return err
		}
		what = "Change " + old.Title() + loses(n)
		if old.Fingerprint() != s.Fingerprint() {
			what += ". It stays off until a new test passes"
		}
	}
	if ok, err := d.fresh(w, r, what); !ok || err != nil {
		return err
	}
	action := "changed mail server"
	if id == "" {
		action = "added mail server"
	}
	if id, err = d.Servers.Save(r.Context(), id, s); err != nil {
		return problem(err)
	}
	if err := d.log(r, action, s.Title(), fmt.Sprintf("%s; IMAP %s:%d %s; SMTP %s:%d %s; login %s; access %s %s", strings.Join(s.Domains, " "), s.IMAPHost, s.IMAPPort, s.IMAPTLS,
		s.SMTPHost, s.SMTPPort, s.SMTPTLS, s.UsernameFormat, s.AccessMode, strings.Join(s.Addresses, " "))); err != nil {
		return err
	}
	return done(w, r, serverPath(id), "server")
}

func problem(err error) error {
	var p servers.Problem
	if errors.As(err, &p) {
		return wrong(string(p))
	}
	return err
}

// editable returns the dashboard server a request is about.
func (d *Dashboard) editable(r *request) (servers.Entry, error) {
	e, ok := d.Servers.Get(r.PathValue("id"))
	if !ok || e.Source != servers.Dashboard {
		return e, errMissing
	}
	return e, nil
}

func (d *Dashboard) editServer(w http.ResponseWriter, r *request) error {
	e, err := d.editable(r)
	if err != nil {
		return err
	}
	return d.showForm(w, r, newForm(e.ID, *e.Server))
}

// mailbox returns an address in its standard form.
func mailbox(address string) (string, error) {
	i := strings.LastIndexByte(address, '@')
	if i < 1 {
		return "", errMissing
	}
	dom, err := rules.Domain(address[i+1:])
	return strings.ToLower(address[:i]) + "@" + dom, err
}

// testServer tests a server, with a login if the admin gave one. The password
// goes to the mail server and nowhere else: it is not stored, logged or put
// into a page, and so this must never call fresh.
func (d *Dashboard) testServer(w http.ResponseWriter, r *request) error {
	e, err := d.editable(r)
	if err != nil {
		return err
	}
	address, password := strings.TrimSpace(r.PostFormValue("email")), r.PostFormValue("password")
	if (address == "") != (password == "") {
		return d.showServer(w, r, nil, "Enter both an address and a password, or neither.")
	}
	if address != "" {
		n, err := mailbox(address)
		if s, ok := d.Servers.For(n); err != nil || !ok || s.ID != e.ID {
			return d.showServer(w, r, nil, "That address can't sign in through this server. Check its domains and listed addresses.")
		}
		address = n
	}
	if !d.tests.Take(e.ID) {
		return d.showServer(w, r, nil, "Too many tests. Wait 15 minutes, so that the provider doesn't block this gateway.")
	}
	results := d.Test(r.Context(), e.Server, address, password)
	ok := !slices.ContainsFunc(results, func(x HealthResult) bool { return x.Level == "failed" })
	if err := d.Servers.Tested(r.Context(), e.ID, e.Fingerprint(), ok); err != nil {
		return problem(err)
	}
	text := "failed"
	if ok {
		text = "passed"
	}
	if address != "" {
		text += ", with a test login"
	}
	if err := d.log(r, "tested mail server", e.Title(), text); err != nil {
		return err
	}
	return d.showServer(w, r, results, "")
}

func (d *Dashboard) enableServer(w http.ResponseWriter, r *request) error {
	e, err := d.editable(r)
	if err != nil {
		return err
	}
	on := r.PostFormValue("on") == "1"
	action, notice := "switched off mail server", "server_off"
	if on {
		if !e.TestOK {
			return wrong("Test the connection first. A server can be switched on once a test passes.")
		}
		if ok, err := d.fresh(w, r, "Switch on "+e.Title()+" for "+strings.Join(e.Domains, ", ")); !ok || err != nil {
			return err
		}
		action, notice = "switched on mail server", "server_on"
	}
	if err := d.Servers.Enable(r.Context(), e.ID, on); err != nil {
		return problem(err)
	}
	if err := d.log(r, action, e.Title(), ""); err != nil {
		return err
	}
	return done(w, r, serverPath(e.ID), notice)
}

func (d *Dashboard) deleteServer(w http.ResponseWriter, r *request) error {
	e, err := d.editable(r)
	if err != nil {
		return err
	}
	n, err := d.ends(r.Context(), e.ID, nil)
	if err != nil {
		return err
	}
	if ok, err := d.fresh(w, r, "Remove "+e.Title()+loses(n)); !ok || err != nil {
		return err
	}
	if err := d.Servers.Delete(r.Context(), e.ID); err != nil {
		return problem(err)
	}
	if err := d.log(r, "removed mail server", e.Title(), strings.Join(e.Domains, " ")); err != nil {
		return err
	}
	return done(w, r, "/admin/servers", "server_gone")
}
