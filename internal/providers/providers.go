// Package providers knows the settings of common mail providers and guesses
// which one a domain uses.
package providers

import (
	"context"
	_ "embed" // for the two lists
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/juliowriter/mailserver-mcp/internal/config"
)

//go:embed presets.toml
var presets string

//go:embed public.txt
var public string

// Preset is the settings of one provider.
type Preset struct {
	ID             string   `toml:"id"`
	Name           string   `toml:"name"`
	IMAPHost       string   `toml:"imap_host"`
	IMAPPort       int      `toml:"imap_port"`
	IMAPTLS        string   `toml:"imap_tls"`
	SMTPHost       string   `toml:"smtp_host"`
	SMTPPort       int      `toml:"smtp_port"`
	SMTPTLS        string   `toml:"smtp_tls"`
	UsernameFormat string   `toml:"username_format"`
	SaveSent       bool     `toml:"save_sent"`
	AppPassword    string   `toml:"app_password"` // none | optional | required
	MXSuffixes     []string `toml:"mx_suffixes"`
	SetupNote      string   `toml:"setup_note"`
	DocsURL        string   `toml:"docs_url"`
	VerifiedOn     string   `toml:"verified_on"`
}

var all = mustParse(presets)

func mustParse(s string) []Preset {
	var f struct {
		Preset []Preset `toml:"preset"`
	}
	md, err := toml.Decode(s, &f)
	if err == nil && len(md.Undecoded()) > 0 {
		err = fmt.Errorf("unknown setting %s", md.Undecoded()[0])
	}
	if err != nil {
		panic("presets.toml: " + err.Error()) // built in, and covered by a test
	}
	return f.Preset
}

// All lists the presets.
func All() []Preset { return slices.Clone(all) }

// Get returns one preset.
func Get(id string) (Preset, bool) {
	i := slices.IndexFunc(all, func(p Preset) bool { return p.ID == id })
	if i < 0 {
		return Preset{}, false
	}
	return all[i], true
}

// Server returns the preset's settings as a server for some domains.
func (p Preset) Server(domains ...string) config.Server {
	save := p.SaveSent
	return config.Server{Name: p.Name, Preset: p.ID, Domains: domains, IMAPHost: p.IMAPHost, IMAPPort: p.IMAPPort, IMAPTLS: p.IMAPTLS,
		SMTPHost: p.SMTPHost, SMTPPort: p.SMTPPort, SMTPTLS: p.SMTPTLS, UsernameFormat: p.UsernameFormat, SaveSent: &save}
}

var publicDomains = func() map[string]bool {
	m := map[string]bool{}
	for l := range strings.Lines(public) {
		if l = strings.TrimSpace(l); l != "" && l[0] != '#' {
			m[l] = true
		}
	}
	return m
}()

// Public reports whether anyone can open a mailbox in a domain.
func Public(domain string) bool { return publicDomains[strings.ToLower(domain)] }

// Resolver looks up DNS records. *net.Resolver is one.
type Resolver interface {
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupSRV(ctx context.Context, service, proto, name string) (string, []*net.SRV, error)
}

// Found is what DNS says about a domain's mail server.
type Found struct {
	// Presets that match. Some providers have several, for example one for
	// each region, and then the admin chooses.
	Presets []Preset
	// Unsupported names a provider that needs its own connector.
	Unsupported string
	// Server holds hosts and ports the domain announces itself.
	Server *config.Server
}

var unsupported = []struct{ suffix, name string }{
	{"google.com", "Google"}, {"googlemail.com", "Google"}, {"outlook.com", "Microsoft"}, {"mx.microsoft", "Microsoft"},
}

// under reports whether host is suffix or a name below it.
func under(host, suffix string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return host == suffix || strings.HasSuffix(host, "."+suffix)
}

// Detect looks up a domain. It never fails: without a useful answer in five
// seconds, the admin fills in the form.
func Detect(ctx context.Context, r Resolver, domain string) Found {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var f Found
	mx, _ := r.LookupMX(ctx, domain+".")
	for _, m := range mx {
		for _, u := range unsupported {
			if under(m.Host, u.suffix) {
				return Found{Unsupported: u.name}
			}
		}
		for _, p := range all {
			if slices.ContainsFunc(p.MXSuffixes, func(s string) bool { return under(m.Host, s) }) &&
				!slices.ContainsFunc(f.Presets, func(q Preset) bool { return q.ID == p.ID }) {
				f.Presets = append(f.Presets, p)
			}
		}
	}
	if len(f.Presets) > 0 {
		return f
	}
	target := func(service string) (string, int) {
		_, srv, _ := r.LookupSRV(ctx, service, "tcp", domain+".")
		for _, s := range srv {
			if h := strings.TrimSuffix(s.Target, "."); h != "" { // "." means: not offered
				return h, int(s.Port)
			}
		}
		return "", 0
	}
	s := config.Server{Domains: []string{domain}, IMAPTLS: "implicit", SMTPTLS: "implicit"}
	s.IMAPHost, s.IMAPPort = target("imaps")
	s.SMTPHost, s.SMTPPort = target("submissions")
	if s.IMAPHost != "" || s.SMTPHost != "" {
		f.Server = &s
	}
	return f
}
