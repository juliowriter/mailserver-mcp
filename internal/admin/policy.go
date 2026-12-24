package admin

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/juliowriter/mailserver-mcp/internal/rules"
)

var modeNames = map[rules.Mode]string{rules.DraftsOnly: "Drafts only", rules.Approval: "Approval by the user", rules.Direct: "Direct"}

var scopeNames = map[string]string{rules.ScopeRead: "Read", rules.ScopeDraft: "Write drafts", rules.ScopeOrganize: "Organize", rules.ScopeSend: "Send"}

// summary is a policy in words.
type summary struct {
	Mode, Scopes, Recipients string
	MaxRecipients, Sends     int
}

func describe(e rules.Effective) summary {
	s := summary{Mode: modeNames[e.Mode], MaxRecipients: e.MaxRecipients, Sends: e.SendsPerHour, Recipients: "Any domain"}
	var names []string
	for _, x := range e.Scopes {
		names = append(names, scopeNames[x])
	}
	s.Scopes = strings.Join(names, ", ")
	if s.Scopes == "" {
		s.Scopes = "Nothing"
	}
	if e.Recipients != nil {
		s.Recipients = "Nobody"
		if len(e.Recipients) > 0 {
			s.Recipients = "Only " + strings.Join(e.Recipients, ", ")
		}
	}
	return s
}

type policyRow struct {
	Level string
	summary
}

func (d *Dashboard) policies(w http.ResponseWriter, r *request) error {
	p, err := d.Store.Policies(r.Context())
	if err != nil {
		return err
	}
	var doms, boxes []policyRow
	for k, v := range p.Domains {
		if r.covers(k) {
			doms = append(doms, policyRow{k, describe(rules.Resolve(p.Global, v, rules.Settings{}))})
		}
	}
	for k, v := range p.Mailboxes {
		if r.covers(k) {
			boxes = append(boxes, policyRow{k, describe(rules.Resolve(p.Global, p.Domains[k[strings.LastIndexByte(k, '@')+1:]], v))})
		}
	}
	by := func(a, b policyRow) int { return strings.Compare(a.Level, b.Level) }
	slices.SortFunc(doms, by)
	slices.SortFunc(boxes, by)
	return d.show(w, r, "Policies", "policies", map[string]any{"Global": describe(rules.Resolve(p.Global, rules.Settings{}, rules.Settings{})), "Locked": lockNames(p.Global.Locked),
		"Domains": doms, "Mailboxes": boxes, "Mine": r.admin.Domains})
}

var fieldNames = map[string]string{rules.FieldMode: "sending mode", rules.FieldScopes: "permissions", rules.FieldMaxRecipients: "recipients for each message",
	rules.FieldSendsPerHour: "messages in an hour", rules.FieldRecipients: "recipient domains"}

func lockNames(l []string) string {
	var out []string
	for _, f := range l {
		out = append(out, fieldNames[f])
	}
	return strings.Join(out, ", ")
}

// level reads which policy is meant: "" for everyone, a domain or a mailbox.
func (d *Dashboard) level(r *request) (string, error) {
	l := strings.ToLower(strings.TrimSpace(r.FormValue("level")))
	if l == "" {
		if r.admin.Role != "owner" {
			return "", errForbidden
		}
		return "", nil
	}
	local, dom, isBox := strings.Cut(l, "@")
	if !isBox {
		dom = l
	}
	n, err := rules.Domain(dom)
	if err != nil || (isBox && (local == "" || strings.ContainsAny(local, " \t\r\n<>\"'/?#%*"))) {
		return "", wrong("Enter a domain such as example.com or a full email address.")
	}
	if l = n; isBox {
		l = local + "@" + n
	}
	if !r.covers(l) {
		return "", errForbidden
	}
	if _, ok := d.Servers.Holder(n); !ok {
		return "", wrong("No configured mail server holds " + n + ".")
	}
	return l, nil
}

// around returns the current policy at a level, and a function that resolves
// the effective policy with other settings there.
func around(p *rules.Policies, level string) (now rules.Settings, with func(rules.Global, rules.Settings) rules.Effective, above rules.Effective) {
	dom := p.Domains[level[strings.LastIndexByte(level, '@')+1:]]
	switch {
	case level == "":
		return p.Global.Settings, func(g rules.Global, _ rules.Settings) rules.Effective {
			return rules.Resolve(g, rules.Settings{}, rules.Settings{})
		}, rules.Defaults()
	case strings.Contains(level, "@"):
		return p.Mailboxes[level], func(g rules.Global, s rules.Settings) rules.Effective { return rules.Resolve(g, dom, s) }, rules.Resolve(p.Global, dom, rules.Settings{})
	default:
		return p.Domains[level], func(g rules.Global, s rules.Settings) rules.Effective {
			return rules.Resolve(g, s, rules.Settings{})
		}, rules.Resolve(p.Global, rules.Settings{}, rules.Settings{})
	}
}

type choice struct {
	Value, Name, Text string
	On                bool
}

func (d *Dashboard) editPolicy(w http.ResponseWriter, r *request) error {
	level, err := d.level(r)
	if err != nil {
		return err
	}
	p, err := d.Store.Policies(r.Context())
	if err != nil {
		return err
	}
	now, _, above := around(p, level)
	global := level == ""
	mode := ""
	if now.Mode != nil {
		mode = string(*now.Mode)
	} else if global {
		mode = string(above.Mode)
	}
	var modes []choice
	text := map[rules.Mode]string{rules.DraftsOnly: "Agents write drafts. People send them from their mail app.", rules.Approval: "A message waits until the user approves it in the portal.", rules.Direct: "A message goes out at once, within the limits below."}
	if !global {
		modes = append(modes, choice{"", "Same as above", "Now: " + modeNames[above.Mode], mode == ""})
	}
	for _, m := range rules.Modes {
		modes = append(modes, choice{string(m), modeNames[m], text[m], mode == string(m)})
	}
	on := above.Scopes
	if now.Scopes != nil {
		on = *now.Scopes
	}
	var scopes []choice
	for _, s := range rules.AllScopes {
		scopes = append(scopes, choice{Value: s, Name: scopeNames[s], On: slices.Contains(on, s)})
	}
	num := func(p *int) string {
		if p == nil {
			return ""
		}
		return strconv.Itoa(*p)
	}
	who, list := "", ""
	if now.Recipients != nil {
		who, list = "all", strings.Join(*now.Recipients, "\n")
		if list != "" {
			who = "list"
		}
	} else if global {
		who = "all"
	}
	var locks []choice
	for _, f := range rules.Fields {
		locks = append(locks, choice{Value: f, Name: fieldNames[f], On: slices.Contains(p.Global.Locked, f)})
	}
	title := "Policy for " + level
	if global {
		title = "Policy for everyone"
	}
	return d.show(w, r, title, "policy", map[string]any{"Level": level, "Global": global, "Modes": modes, "Scopes": scopes, "OwnScopes": now.Scopes != nil || global,
		"MaxRecipients": num(now.MaxRecipients), "Sends": num(now.SendsPerHour), "Above": describe(above), "Who": who, "List": list, "Locks": locks, "Locked": lockNames(p.Global.Locked), "Set": !now.Empty()})
}

func (r *request) settings() (s rules.Settings, err error) {
	if m := rules.Mode(r.PostFormValue("mode")); m != "" {
		s.Mode = &m
	}
	if r.PostFormValue("own_scopes") == "1" {
		l := append([]string{}, r.PostForm["scope"]...)
		s.Scopes = &l
	}
	for _, x := range []struct {
		name string
		to   **int
	}{{"max_recipients", &s.MaxRecipients}, {"sends_per_hour", &s.SendsPerHour}} {
		if v := strings.TrimSpace(r.PostFormValue(x.name)); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil {
				return s, wrong("Limits must be whole numbers.")
			}
			*x.to = &n
		}
	}
	switch r.PostFormValue("who") {
	case "all":
		s.Recipients = &[]string{}
	case "list":
		l := splitList(r.PostFormValue("domains"))
		if len(l) == 0 {
			return s, wrong("List at least one recipient domain, or choose any domain.")
		}
		s.Recipients = &l
	}
	if err := s.Check(); err != nil {
		return s, wrong("Check the form: " + err.Error() + ".")
	}
	return s, nil
}

func (d *Dashboard) savePolicy(w http.ResponseWriter, r *request) error {
	level, err := d.level(r)
	if err != nil {
		return err
	}
	p, err := d.Store.Policies(r.Context())
	if err != nil {
		return err
	}
	var s rules.Settings
	if r.PostFormValue("clear") != "1" {
		if s, err = r.settings(); err != nil {
			return err
		}
	}
	g := p.Global
	if level == "" {
		g = rules.Global{Settings: s, Locked: slices.DeleteFunc(slices.Clone(rules.Fields), func(f string) bool { return !slices.Contains(r.PostForm["lock"], f) })}
	}
	now, with, _ := around(p, level)
	before, after := with(p.Global, now), with(g, s)
	unlocked := slices.ContainsFunc(p.Global.Locked, func(f string) bool { return !slices.Contains(g.Locked, f) })
	name := level
	if level == "" {
		name = "everyone"
	}
	if rules.Looser(before, after) || unlocked {
		if ok, err := d.fresh(w, r, "Loosen the policy for "+name); !ok || err != nil {
			return err
		}
	}
	if level == "" {
		err = d.Store.SetGlobalPolicy(r.Context(), g)
	} else {
		err = d.Store.SetPolicy(r.Context(), level, s)
	}
	if err != nil {
		return err
	}
	x := describe(after)
	if err := d.log(r, "changed policy", name, fmt.Sprintf("%s; %s; %d recipients; %d an hour; %s", x.Mode, x.Scopes, x.MaxRecipients, x.Sends, x.Recipients)); err != nil {
		return err
	}
	if strings.Contains(level, "@") {
		return done(w, r, "/admin/users/"+url.PathEscape(level), "saved")
	}
	return done(w, r, "/admin/policies", "saved")
}
