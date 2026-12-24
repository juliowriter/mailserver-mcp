// Package web holds what the consent page, the portal and the dashboard
// share: templates, styles, security headers and request helpers.
package web

import (
	"bytes"
	"embed"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/juliowriter/mailserver-mcp/internal/config"
)

//go:embed static
var static embed.FS

//go:embed templates/*.html
var templates embed.FS

// Pages renders the embedded templates.
type Pages struct {
	pages map[string]*template.Template
	log   *slog.Logger
}

// NewPages parses every template once.
func NewPages(log *slog.Logger) (*Pages, error) {
	p := &Pages{pages: map[string]*template.Template{}, log: log}
	names, err := fs.Glob(templates, "templates/*.html")
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		base := strings.TrimSuffix(strings.TrimPrefix(n, "templates/"), ".html")
		if strings.HasPrefix(base, "_") {
			continue
		}
		t, err := template.New(base).Funcs(funcs).ParseFS(templates, "templates/_*.html", n)
		if err != nil {
			return nil, err
		}
		p.pages[base] = t
	}
	return p, nil
}

var funcs = template.FuncMap{
	"ago":  Ago,
	"date": func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") },
	"join": strings.Join,
}

// Ago describes a past time in a few words.
func Ago(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := time.Since(t)
	unit := func(n int, s string) string {
		if n == 1 {
			return "1 " + s + " ago"
		}
		return itoa(n) + " " + s + "s ago"
	}
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return unit(int(d.Minutes()), "minute")
	case d < 48*time.Hour:
		return unit(int(d.Hours()), "hour")
	default:
		return unit(int(d.Hours()/24), "day")
	}
}

func itoa(n int) string {
	var b [20]byte
	i := len(b)
	for {
		i--
		b[i] = byte('0' + n%10) //nolint:gosec // a digit
		if n /= 10; n == 0 {
			return string(b[i:])
		}
	}
}

// Render writes a page.
func (p *Pages) Render(w http.ResponseWriter, status int, page string, data any) {
	p.block(w, status, page, "layout", data)
}

// Fragment writes one named block of a page, for htmx.
func (p *Pages) Fragment(w http.ResponseWriter, status int, page, block string, data any) {
	p.block(w, status, page, block, data)
}

func (p *Pages) block(w http.ResponseWriter, status int, page, block string, data any) {
	t := p.pages[page]
	var b bytes.Buffer
	if t == nil {
		p.log.Error("missing page", "page", page)
		http.Error(w, "Something went wrong.", http.StatusInternalServerError)
		return
	}
	if err := t.ExecuteTemplate(&b, block, data); err != nil {
		p.log.Error("render page", "page", page, "error", err)
		http.Error(w, "Something went wrong.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = b.WriteTo(w)
}

// Message is the data for a page that only says something.
type Message struct {
	Title, Heading, Text string
	Link, LinkText       string
}

// Say renders a simple message page.
func (p *Pages) Say(w http.ResponseWriter, status int, m Message) {
	if m.Title == "" {
		m.Title = m.Heading
	}
	p.Render(w, status, "message", m)
}

// Static serves the embedded style sheet, scripts and icons.
func Static() http.Handler {
	h := http.FileServerFS(static)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=3600")
		h.ServeHTTP(w, r)
	})
}

// SetCSP sets the content security policy. formTarget is an extra origin a
// form may lead to, for redirects back to an OAuth client.
func SetCSP(h http.Header, formTarget string) {
	form := "'self'"
	if formTarget != "" {
		form += " " + formTarget
	}
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; connect-src 'self'; font-src 'self'; form-action "+form+"; base-uri 'none'; frame-ancestors 'none'")
}

// Secure adds security headers and refuses cross-site form posts.
func Secure(https bool, next http.Handler) http.Handler {
	cross := http.NewCrossOriginProtection()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		SetCSP(h, "")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		if https {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if err := cross.Check(r); err != nil {
			http.Error(w, "This form was sent from another site.", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ClientIP returns the address of the person behind trusted proxies.
func ClientIP(c *config.Config, r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	ip := ap.Addr().Unmap()
	if !c.TrustsProxy(ip) {
		return ip
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		ip = a.Unmap()
		if !c.TrustsProxy(ip) {
			break
		}
	}
	return ip
}
