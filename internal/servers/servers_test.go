package servers

import (
	"testing"

	"github.com/juliowriter/mailserver-mcp/internal/config"
)

func server(t *testing.T, host string, domains ...string) config.Server {
	t.Helper()
	s := config.Server{Domains: domains, IMAPHost: host, SMTPHost: host}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestFor(t *testing.T) {
	r := New([]config.Server{server(t, "rest", "*"), server(t, "a", "example.com", "münchen.example")})
	for address, want := range map[string]string{
		"me@example.com": "a", "Me@EXAMPLE.com": "a", "me@xn--mnchen-3ya.example": "a", "me@else.org": "rest",
		"nodomain": "", "@example.com": "", "me@": "",
	} {
		s, ok := r.For(address)
		if ok != (want != "") || (ok && s.IMAPHost != want) {
			t.Errorf("%q: %v %v", address, s, ok)
		}
	}
	if id := r.All()[1].ID; id != "config:example.com" {
		t.Error(id)
	}
}
