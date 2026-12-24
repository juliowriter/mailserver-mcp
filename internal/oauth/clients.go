package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/juliowriter/mailserver-mcp/internal/mail/mime/plain"
	"github.com/juliowriter/mailserver-mcp/internal/store"
)

const (
	metadataMax = 64 << 10
	metadataTTL = time.Hour
	maxURIs     = 20
)

var errClient = errors.New("unknown client")

var blockedNets = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
		"64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "fec0::/10",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// public reports whether an address is on the open internet.
func public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return false
	}
	return !slices.ContainsFunc(blockedNets, func(p netip.Prefix) bool { return p.Contains(a) })
}

// newFetcher returns a client for metadata documents. The address is checked
// at connection time, after DNS, so a name can't be switched to an internal
// address between check and use.
func newFetcher() *http.Client {
	d := &net.Dialer{Timeout: 5 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || !public(ap.Addr()) || ap.Port() != 443 {
			return errors.New("address not allowed")
		}
		return nil
	}}
	return &http.Client{
		Timeout:       8 * time.Second,
		Transport:     &http.Transport{DialContext: d.DialContext, TLSHandshakeTimeout: 5 * time.Second, DisableKeepAlives: true, MaxResponseHeaderBytes: 32 << 10},
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirects are not followed") },
	}
}

func isMetadataURL(id string) bool {
	u, err := url.Parse(id)
	return err == nil && len(id) <= 500 && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Fragment == "" && !strings.Contains(id, "#") &&
		(u.Port() == "" || u.Port() == "443") && len(u.Path) > 1 && !strings.Contains(u.Path, "/.") && u.String() == id
}

type metadata struct {
	ClientID     string   `json:"client_id"`
	Name         string   `json:"client_name"`
	RedirectURIs []string `json:"redirect_uris"`
}

// client finds a registered client or loads its metadata document.
func (s *Server) client(ctx context.Context, id string) (*store.Client, error) {
	if id == "" || len(id) > 500 {
		return nil, errClient
	}
	c, err := s.Store.Client(ctx, id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if c != nil && (c.Kind == store.KindRegistered || s.Store.Now().Sub(c.FetchedAt) < metadataTTL) {
		return c, nil
	}
	if !isMetadataURL(id) {
		return nil, errClient
	}
	m, err := s.fetch(ctx, id)
	if err != nil {
		if s.Log != nil {
			s.Log.WarnContext(ctx, "client metadata not usable", "client_id", id, "error", err)
		}
		return nil, errClient
	}
	n := store.Client{ID: id, Name: clientName(m.Name), Kind: store.KindMetadata, RedirectURIs: m.RedirectURIs, FetchedAt: s.Store.Now()}
	return &n, s.Store.SaveClient(ctx, n)
}

func (s *Server) fetch(ctx context.Context, id string) (*metadata, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, id, nil) //nolint:gosec // fetching this URL is the feature; newFetcher blocks internal addresses
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "mailserver-mcp")
	res, err := s.fetcher.Do(req) //nolint:gosec // see above
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", res.StatusCode)
	}
	if t, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type")); t != "application/json" && !strings.HasSuffix(t, "+json") {
		return nil, errors.New("not JSON")
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, metadataMax+1))
	if err != nil {
		return nil, err
	}
	if len(b) > metadataMax {
		return nil, errors.New("document too large")
	}
	var m metadata
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	if m.ClientID != id {
		return nil, errors.New("client_id doesn't match the document's address")
	}
	return &m, checkURIs(m.RedirectURIs)
}

func clientName(s string) string {
	s = plain.Line(s)
	if r := []rune(s); len(r) > 60 {
		s = string(r[:60])
	}
	if s == "" {
		return "Unnamed app"
	}
	return s
}

var customScheme = regexp.MustCompile(`^[a-z][a-z0-9+.-]{2,40}$`)

func checkURIs(uris []string) error {
	if len(uris) == 0 || len(uris) > maxURIs {
		return errors.New("redirect_uris must hold 1 to 20 addresses")
	}
	for _, s := range uris {
		if _, err := parseRedirect(s); err != nil {
			return err
		}
	}
	return nil
}

func parseRedirect(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil || len(s) > 1000 || strings.Contains(s, "#") || u.User != nil || strings.ContainsAny(s, " \t\r\n\"'<>\\;,") {
		return nil, errors.New("invalid redirect URI")
	}
	switch {
	case u.Scheme == "https" && u.Host != "":
	case u.Scheme == "http" && loopback(u.Hostname()):
	case customScheme.MatchString(u.Scheme) && !slices.Contains([]string{"http", "https", "javascript", "data", "file", "vbscript", "blob", "about", "ftp", "mailto"}, u.Scheme):
	default:
		return nil, errors.New("redirect URIs must use https, a loopback address or an app's own scheme")
	}
	return u, nil
}

func loopback(host string) bool { return host == "localhost" || host == "127.0.0.1" || host == "::1" }

// redirectAllowed compares exactly, except that local apps may use any port
// (RFC 8252, section 7.3).
func redirectAllowed(registered []string, got string) bool {
	if slices.Contains(registered, got) {
		return true
	}
	g, err := parseRedirect(got)
	if err != nil || g.Scheme != "http" {
		return false
	}
	for _, r := range registered {
		u, err := parseRedirect(r)
		if err == nil && u.Scheme == "http" && u.Hostname() == g.Hostname() && u.EscapedPath() == g.EscapedPath() && u.RawQuery == g.RawQuery {
			return true
		}
	}
	return false
}
