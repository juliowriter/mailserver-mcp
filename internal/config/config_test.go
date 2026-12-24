package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const good = `
public_url = "https://mcp.example.com/"
data_dir = "/tmp/x"
trusted_proxies = ["127.0.0.1", "10.0.0.0/8"]
[[server]]
domains = ["Example.com"]
imap_host = "mail.example.com"
smtp_host = "mail.example.com"
smtp_port = 587
[[server]]
domains = ["*"]
imap_host = "other.example.net"
smtp_host = "other.example.net"
`

func load(t *testing.T, s string) (*Config, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.toml")
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(p)
}

func TestLoad(t *testing.T) {
	c, err := load(t, good)
	if err != nil {
		t.Fatal(err)
	}
	if c.PublicURL != "https://mcp.example.com" || c.Listen != "127.0.0.1:8090" {
		t.Errorf("defaults: %+v", c)
	}
	s, ok := c.ServerFor("Me@EXAMPLE.com")
	if !ok || s.IMAPHost != "mail.example.com" || s.SMTPTLS != "starttls" || s.IMAPPort != 993 || !s.SavesSent() {
		t.Errorf("exact domain: %+v", s)
	}
	if s, ok = c.ServerFor("me@else.org"); !ok || s.IMAPHost != "other.example.net" {
		t.Error("wildcard domain not used")
	}
	if _, ok = c.ServerFor("nodomain"); ok {
		t.Error("address without a domain accepted")
	}
	if !c.TrustsProxy(netip.MustParseAddr("::ffff:127.0.0.1")) || c.TrustsProxy(netip.MustParseAddr("8.8.8.8")) {
		t.Error("trusted proxies")
	}
}

func TestRejects(t *testing.T) {
	for name, edit := range map[string][2]string{
		"plain http":     {"https://mcp", "http://mcp"},
		"unknown key":    {"data_dir", "insecure_skip_verify = true\ndata_dir"},
		"bad proxy":      {"127.0.0.1", "nope"},
		"twice":          {`["*"]`, `["example.com"]`},
		"bad domain":     {`["*"]`, `["*.example.com"]`},
		"no imap":        {`imap_host = "mail.example.com"`, ""},
		"path in url":    {"example.com/\"", "example.com/x\""},
		"bad port":       {"587", "99999"},
		"missing ca":     {"smtp_port = 587", `ca_file = "/nonexistent"`},
		"no data dir":    {`data_dir = "/tmp/x"`, ""},
		"bad public url": {"https://mcp.example.com/", "mcp"},
	} {
		if _, err := load(t, strings.Replace(good, edit[0], edit[1], 1)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
