// Package config loads and validates the infrastructure settings. Policies
// are not here: they live in the database and are edited in the dashboard.
package config

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strings"

	"github.com/BurntSushi/toml"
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
	Domains  []string `toml:"domains"`
	IMAPHost string   `toml:"imap_host"`
	IMAPPort int      `toml:"imap_port"`
	IMAPTLS  string   `toml:"imap_tls"`
	SMTPHost string   `toml:"smtp_host"`
	SMTPPort int      `toml:"smtp_port"`
	SMTPTLS  string   `toml:"smtp_tls"`
	SaveSent *bool    `toml:"save_sent"`
	CAFile   string   `toml:"ca_file"`
	Folders  Folders  `toml:"folders"`

	roots *x509.CertPool
}

// Folders names special folders on servers that don't announce them.
type Folders struct {
	Sent   string `toml:"sent"`
	Drafts string `toml:"drafts"`
	Trash  string `toml:"trash"`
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
	if len(c.Servers) == 0 {
		return errors.New("at least one [[server]] is required")
	}
	seen := map[string]bool{}
	for i := range c.Servers {
		s := &c.Servers[i]
		if len(s.Domains) == 0 {
			return fmt.Errorf("server %d: domains is required", i+1)
		}
		for j, d := range s.Domains {
			d = strings.ToLower(strings.TrimSpace(d))
			if d == "" || (d != "*" && strings.ContainsAny(d, "*@/ ")) {
				return fmt.Errorf("server %d: invalid domain %q", i+1, s.Domains[j])
			}
			if seen[d] {
				return fmt.Errorf("domain %q is listed twice", d)
			}
			seen[d] = true
			s.Domains[j] = d
		}
		if err := s.Validate(); err != nil {
			return fmt.Errorf("server %d: %w", i+1, err)
		}
	}
	return nil
}

// Validate checks one server and fills in defaults.
func (s *Server) Validate() error {
	if s.IMAPHost == "" || s.SMTPHost == "" {
		return errors.New("imap_host and smtp_host are required")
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

// ServerFor returns the server holding an address's domain. An exact domain
// wins over "*".
func (c *Config) ServerFor(address string) (*Server, bool) {
	at := strings.LastIndexByte(address, '@')
	if at < 1 || at == len(address)-1 {
		return nil, false
	}
	domain := strings.ToLower(address[at+1:])
	var wild *Server
	for i := range c.Servers {
		for _, d := range c.Servers[i].Domains {
			if d == domain {
				return &c.Servers[i], true
			}
			if d == "*" {
				wild = &c.Servers[i]
			}
		}
	}
	return wild, wild != nil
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
