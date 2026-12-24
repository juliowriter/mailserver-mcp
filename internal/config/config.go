// Package config loads and validates the infrastructure settings. Policies
// are not here: they live in the database and are edited in the dashboard.
package config

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
	"golang.org/x/net/idna"
)

// Config is the whole configuration file.
type Config struct {
	PublicURL      string   `toml:"public_url"`
	Listen         string   `toml:"listen"`
	AdminListen    string   `toml:"admin_listen"`
	AdminURL       string   `toml:"admin_url"`
	TrustedProxies []string `toml:"trusted_proxies"`
	DataDir        string   `toml:"data_dir"`
	Servers        []Server `toml:"server"`
	OAuth          OAuth    `toml:"oauth"`
	Webmail        Webmail  `toml:"webmail"`

	proxies []netip.Prefix
}

// Server describes one mail server and the domains it holds.
type Server struct {
	Name     string   `toml:"name" json:"name,omitempty"`
	Domains  []string `toml:"domains" json:"domains"`
	IMAPHost string   `toml:"imap_host" json:"imap_host"`
	IMAPPort int      `toml:"imap_port" json:"imap_port"`
	IMAPTLS  string   `toml:"imap_tls" json:"imap_tls"`
	SMTPHost string   `toml:"smtp_host" json:"smtp_host"`
	SMTPPort int      `toml:"smtp_port" json:"smtp_port"`
	SMTPTLS  string   `toml:"smtp_tls" json:"smtp_tls"`
	// UsernameFormat is the login name the server wants: "email" or
	// "local_part", the text before the @.
	UsernameFormat string `toml:"username_format" json:"username_format"`
	// AccessMode is "domain" for everyone in the domains, or "listed" for
	// Addresses only.
	AccessMode string   `toml:"access_mode" json:"access_mode"`
	Addresses  []string `toml:"addresses" json:"addresses,omitempty"`
	SaveSent   *bool    `toml:"save_sent" json:"save_sent,omitempty"`
	CAFile     string   `toml:"ca_file" json:"-"`
	Folders    Folders  `toml:"folders" json:"folders"`
	// Preset is the provider whose settings filled in the form.
	Preset string `toml:"-" json:"preset,omitempty"`

	// Set by the registry, not by a setting.
	ID       string `toml:"-" json:"-"`
	Disabled bool   `toml:"-" json:"-"`

	roots *x509.CertPool
}

// Values of UsernameFormat and AccessMode.
const (
	UserEmail    = "email"
	UserLocal    = "local_part"
	AccessDomain = "domain"
	AccessListed = "listed"
)

// Folders names special folders on servers that don't announce them.
type Folders struct {
	Sent   string `toml:"sent" json:"sent,omitempty"`
	Drafts string `toml:"drafts" json:"drafts,omitempty"`
	Trash  string `toml:"trash" json:"trash,omitempty"`
}

// OAuth holds the authorization server switches.
type OAuth struct {
	AllowDynamicRegistration bool `toml:"allow_dynamic_registration"`
}

// Webmail connects a webmail plugin to the portal.
type Webmail struct {
	// KeyFile holds the shared key the plugin uses to read pending counts.
	KeyFile string `toml:"key_file"`
	// URL is where "Edit in webmail" sends the user.
	URL string `toml:"url"`
}

// Load reads and validates a configuration file.
func Load(path string) (*Config, error) {
	var c Config
	md, err := toml.DecodeFile(path, &c)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	if un := md.Undecoded(); len(un) > 0 {
		return nil, fmt.Errorf("config: unknown setting %q", un[0].String())
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return &c, nil
}

// Validate checks the settings and fills in defaults.
func (c *Config) Validate() error {
	u, err := url.Parse(c.PublicURL)
	if err != nil || u.Host == "" {
		return errors.New("public_url must be a full URL such as https://mcp.example.com")
	}
	if u.Scheme != "https" && !isLoopbackHost(u.Hostname()) {
		return errors.New("public_url must use https")
	}
	if strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("public_url must not have a path or query")
	}
	c.PublicURL = u.Scheme + "://" + u.Host
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8090"
	}
	if c.AdminURL == "" {
		c.AdminURL = c.PublicURL
	}
	c.AdminURL = strings.TrimRight(c.AdminURL, "/")
	if a, err := url.Parse(c.AdminURL); err != nil || a.Host == "" || a.Path != "" || (a.Scheme != "https" && !isLoopbackHost(a.Hostname())) {
		return errors.New("admin_url must be an https address without a path")
	} else if net.ParseIP(a.Hostname()) != nil {
		return errors.New("the dashboard needs a host name, because passkeys don't work with an IP address; set admin_url or public_url to a name")
	}
	if c.AdminListen != "" && c.AdminURL == c.PublicURL {
		return errors.New("admin_listen needs admin_url, the address where admins open the dashboard")
	}
	if c.DataDir == "" {
		return errors.New("data_dir is required")
	}
	c.proxies = nil
	for _, p := range c.TrustedProxies {
		pre, err := netip.ParsePrefix(p)
		if err != nil {
			a, err2 := netip.ParseAddr(p)
			if err2 != nil {
				return fmt.Errorf("trusted_proxies: %q is not an address or range", p)
			}
			pre = netip.PrefixFrom(a, a.BitLen())
		}
		c.proxies = append(c.proxies, pre)
	}
	seen := map[string]bool{}
	for i := range c.Servers {
		s := &c.Servers[i]
		if len(s.Domains) == 0 {
			return fmt.Errorf("server %d: domains is required", i+1)
		}
		if err := s.Validate(); err != nil {
			return fmt.Errorf("server %d: %w", i+1, err)
		}
		for _, d := range s.Domains {
			if seen[d] {
				return fmt.Errorf("domain %q is listed twice", d)
			}
			seen[d] = true
		}
	}
	return nil
}

// Validate checks one server and fills in defaults.
func (s *Server) Validate() error {
	if s.IMAPHost == "" || s.SMTPHost == "" {
		return errors.New("imap_host and smtp_host are required")
	}
	if err := s.access(); err != nil {
		return err
	}
	def := func(mode *string, port *int, implicitPort, startPort int, name string) error {
		if *mode == "" {
			*mode = "implicit"
			if *port == startPort {
				*mode = "starttls"
			}
		}
		if *mode != "implicit" && *mode != "starttls" {
			return fmt.Errorf("%s must be implicit or starttls", name)
		}
		if *port == 0 {
			*port = implicitPort
			if *mode == "starttls" {
				*port = startPort
			}
		}
		if *port < 1 || *port > 65535 {
			return fmt.Errorf("%s: invalid port %d", name, *port)
		}
		return nil
	}
	if err := def(&s.IMAPTLS, &s.IMAPPort, 993, 143, "imap_tls"); err != nil {
		return err
	}
	if err := def(&s.SMTPTLS, &s.SMTPPort, 465, 587, "smtp_tls"); err != nil {
		return err
	}
	if s.CAFile != "" {
		pem, err := os.ReadFile(s.CAFile)
		if err != nil {
			return fmt.Errorf("ca_file: %w", err)
		}
		s.roots = x509.NewCertPool()
		if !s.roots.AppendCertsFromPEM(pem) {
			return errors.New("ca_file holds no certificates")
		}
	}
	return nil
}

// SavesSent reports whether the gateway must copy sent mail to Sent.
func (s *Server) SavesSent() bool { return s.SaveSent == nil || *s.SaveSent }

// TLS returns a verifying TLS configuration for host.
func (s *Server) TLS(host string) *tls.Config {
	return &tls.Config{ServerName: host, RootCAs: s.roots, MinVersion: tls.VersionTLS12}
}

// access checks domains, login names and who may sign in.
func (s *Server) access() error {
	for i, d := range s.Domains {
		if d = strings.TrimSpace(d); d != "*" {
			n, err := idna.Lookup.ToASCII(d)
			if err != nil || n == "" || len(n) > 253 || strings.ContainsAny(n, "*@/ ") {
				return fmt.Errorf("invalid domain %q", s.Domains[i])
			}
			d = n
		}
		s.Domains[i] = d
	}
	if s.UsernameFormat == "" {
		s.UsernameFormat = UserEmail
	}
	switch s.UsernameFormat {
	case UserEmail:
	case UserLocal:
		// With two domains, ana@a.com and ana@b.com would be the same login,
		// so one person could act as the other.
		if len(s.Domains) > 1 || slices.Contains(s.Domains, "*") {
			return errors.New("username_format local_part works with one domain only, because the login name doesn't say which domain it means")
		}
	default:
		return errors.New("username_format must be email or local_part")
	}
	if s.AccessMode == "" {
		s.AccessMode = AccessDomain
	}
	switch s.AccessMode {
	case AccessDomain:
		if len(s.Addresses) > 0 {
			return errors.New(`addresses needs access_mode = "listed"`)
		}
	case AccessListed:
		if len(s.Addresses) == 0 {
			return errors.New(`access_mode "listed" needs at least one entry in addresses`)
		}
		for i, a := range s.Addresses {
			l, d, ok := strings.Cut(strings.ToLower(strings.TrimSpace(a)), "@")
			n, err := idna.Lookup.ToASCII(d)
			if !ok || l == "" || strings.ContainsAny(l, " \t\r\n") || err != nil {
				return fmt.Errorf("invalid address %q", a)
			}
			if !slices.Contains(s.Domains, n) && !slices.Contains(s.Domains, "*") {
				return fmt.Errorf("address %q is not in this server's domains", a)
			}
			s.Addresses[i] = l + "@" + n
		}
	default:
		return errors.New("access_mode must be domain or listed")
	}
	return nil
}

// Admits reports whether an address may use this server. The caller has
// checked the domain.
func (s *Server) Admits(address string) bool {
	return s.AccessMode != AccessListed || slices.Contains(s.Addresses, strings.ToLower(address))
}

// Username returns the login name for an address.
func (s *Server) Username(address string) string {
	if i := strings.LastIndexByte(address, '@'); i > 0 && s.UsernameFormat == UserLocal {
		return address[:i]
	}
	return address
}

// Fingerprint identifies where passwords for this server are sent. A stored
// password is only ever used with the fingerprint it was stored with.
func (s *Server) Fingerprint() string {
	h := sha256.Sum256(fmt.Appendf(nil, "%s\x00%d\x00%s\x00%s\x00%d\x00%s", strings.ToLower(s.IMAPHost), s.IMAPPort, s.IMAPTLS, strings.ToLower(s.SMTPHost), s.SMTPPort, s.SMTPTLS))
	return hex.EncodeToString(h[:])
}

// Title is the server's name, or its host.
func (s *Server) Title() string {
	if s.Name != "" {
		return s.Name
	}
	return s.IMAPHost
}

// TrustsProxy reports whether forwarded-for headers from a may be believed.
func (c *Config) TrustsProxy(a netip.Addr) bool {
	for _, p := range c.proxies {
		if p.Contains(a.Unmap()) {
			return true
		}
	}
	return false
}

func isLoopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
