package web

import (
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Cookie holds a session token. Its name and flags depend on whether the
// service runs over HTTPS.
type Cookie struct {
	Name   string
	Secure bool
	Strict bool // never sent when arriving from another site
}

func (c Cookie) name() string {
	if c.Secure {
		return "__Host-" + c.Name
	}
	return c.Name
}

// Set stores a token.
func (c Cookie) Set(w http.ResponseWriter, token string, life time.Duration) {
	mode := http.SameSiteLaxMode
	if c.Strict {
		mode = http.SameSiteStrictMode
	}
	//nolint:gosec // Secure is off only for http://localhost
	http.SetCookie(w, &http.Cookie{Name: c.name(), Value: token, Path: "/", MaxAge: int(life.Seconds()), HttpOnly: true, Secure: c.Secure, SameSite: mode})
}

// Clear removes the cookie.
func (c Cookie) Clear(w http.ResponseWriter) {
	//nolint:gosec // same
	http.SetCookie(w, &http.Cookie{Name: c.name(), Path: "/", MaxAge: -1, HttpOnly: true, Secure: c.Secure, SameSite: http.SameSiteLaxMode})
}

// Get returns the token, or "".
func (c Cookie) Get(r *http.Request) string {
	k, err := r.Cookie(c.name())
	if err != nil {
		return ""
	}
	return k.Value
}

// SafePath returns p if it stays under prefix on this site, or prefix.
func SafePath(p, prefix string) string {
	u, err := url.Parse(p)
	// The text itself must start with prefix: browsers read "///x" as a host.
	if err != nil || !strings.HasPrefix(p, prefix) || u.Host != "" || u.Scheme != "" || strings.ContainsAny(p, "\\\r\n") || strings.Contains(u.Path, "..") ||
		(u.Path != prefix && !strings.HasPrefix(u.Path, prefix+"/")) {
		return prefix
	}
	return p
}
