package oauth

import (
	"net/netip"
	"testing"
)

func TestPublic(t *testing.T) {
	for a, want := range map[string]bool{
		"8.8.8.8": true, "2606:4700::1111": true, "127.0.0.1": false, "10.1.2.3": false, "172.16.0.1": false, "192.168.1.1": false, "169.254.169.254": false,
		"100.64.0.1": false, "0.0.0.0": false, "::1": false, "fe80::1": false, "fd00::1": false, "::ffff:10.0.0.1": false, "64:ff9b::a00:1": false, "2002:a00:1::": false,
		"224.0.0.1": false, "255.255.255.255": false,
	} {
		if got := public(netip.MustParseAddr(a)); got != want {
			t.Errorf("public(%s) = %v", a, got)
		}
	}
}

func TestFetcherRefusesInternalAddresses(t *testing.T) {
	c := newFetcher()
	for _, u := range []string{"https://127.0.0.1/x", "https://localhost/x", "https://[::1]/x", "https://10.0.0.1/x"} {
		if res, err := c.Get(u); err == nil {
			res.Body.Close()
			t.Errorf("%s was fetched", u)
		}
	}
}

func TestRedirectAllowed(t *testing.T) {
	reg := []string{"https://a.example/cb", "http://127.0.0.1/cb", "http://localhost:3000/cb"}
	for u, want := range map[string]bool{
		"https://a.example/cb": true, "https://a.example:444/cb": false, "https://a.example/CB": false, "https://a.example.evil/cb": false,
		"http://127.0.0.1:5555/cb": true, "http://localhost:9/cb": true, "http://127.0.0.1:5555/other": false, "http://127.0.0.1.evil.example/cb": false, "https://a.example/cb#x": false,
	} {
		if got := redirectAllowed(reg, u); got != want {
			t.Errorf("%s: %v", u, got)
		}
	}
}

func TestMetadataURL(t *testing.T) {
	for u, want := range map[string]bool{
		"https://a.example/client.json": true, "https://a.example": false, "https://a.example/": false, "http://a.example/c": false,
		"https://u:p@a.example/c": false, "https://a.example/../c": false, "https://a.example:8443/c": false, "https://a.example/c#f": false,
	} {
		if got := isMetadataURL(u); got != want {
			t.Errorf("%s: %v", u, got)
		}
	}
}
