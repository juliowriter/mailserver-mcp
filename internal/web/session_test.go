package web

import "testing"

func TestSafePath(t *testing.T) {
	for _, p := range []string{"/portal", "/portal/agents", "/portal/review/3?x=1"} {
		if got := SafePath(p, "/portal"); got != p {
			t.Errorf("SafePath(%q) = %q", p, got)
		}
	}
	for _, p := range []string{
		"", "/", "/admin", "/portalx", "//evil.example/portal", "///portal/x", "////portal", "https://evil.example/portal",
		`/portal\evil`, `/\evil.example`, "/portal/../admin", "/portal/%2e%2e/admin", "/portal\r\nX: y", "javascript:/portal",
	} {
		if got := SafePath(p, "/portal"); got != "/portal" {
			t.Errorf("SafePath(%q) = %q, want the default", p, got)
		}
	}
}
