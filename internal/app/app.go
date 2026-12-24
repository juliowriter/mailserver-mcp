// Package app puts the HTTP service together.
package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/juliowriter/mailserver-mcp/internal/admin"
	"github.com/juliowriter/mailserver-mcp/internal/approval"
	"github.com/juliowriter/mailserver-mcp/internal/audit"
	"github.com/juliowriter/mailserver-mcp/internal/config"
	"github.com/juliowriter/mailserver-mcp/internal/mail"
	"github.com/juliowriter/mailserver-mcp/internal/mail/imap"
	"github.com/juliowriter/mailserver-mcp/internal/mail/smtp"
	"github.com/juliowriter/mailserver-mcp/internal/mcpserver"
	"github.com/juliowriter/mailserver-mcp/internal/oauth"
	"github.com/juliowriter/mailserver-mcp/internal/policy"
	"github.com/juliowriter/mailserver-mcp/internal/portal"
	"github.com/juliowriter/mailserver-mcp/internal/providers"
	"github.com/juliowriter/mailserver-mcp/internal/servers"
	"github.com/juliowriter/mailserver-mcp/internal/signin"
	"github.com/juliowriter/mailserver-mcp/internal/store"
	"github.com/juliowriter/mailserver-mcp/internal/vault"
	"github.com/juliowriter/mailserver-mcp/internal/web"
)

const maxRequest = 16 << 20 // room for 10 MB of files in base64

// App is a running gateway.
type App struct {
	cfg     *config.Config
	log     *slog.Logger
	version string
	Store   *store.Store
	vault   *vault.Vault
	pool    *imap.Pool
	pages   *web.Pages
	OAuth   *oauth.Server
	signin  *signin.Service
	rules   policy.Rules
	audit   *audit.Recorder
	sends   *approval.Service
	ids     []byte
	marks   []byte
	sizes   sync.Map // server fingerprint -> sizeEntry
	servers *servers.Registry
	host    string
	handler http.Handler
	admin   http.Handler // set when the dashboard has its own address
	dash    *admin.Dashboard
	portal  *portal.Portal

	healthMu  sync.Mutex
	healthOld atomic.Bool // the servers changed since the last check
	health    admin.Health
}

type sizeEntry struct {
	n  int64
	at time.Time
}

// New opens the data directory and prepares every endpoint.
func New(ctx context.Context, cfg *config.Config, log *slog.Logger, version string) (*App, error) {
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("data_dir: %w", err)
	}
	v, err := vault.Load(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	st, err := store.Open(ctx, cfg.DataDir)
	if err != nil {
		return nil, err
	}
	pages, err := web.NewPages(log)
	if err != nil {
		return nil, errors.Join(err, st.Close())
	}
	u, err := url.Parse(cfg.PublicURL)
	if err != nil {
		return nil, errors.Join(err, st.Close())
	}
	reg, err := servers.Open(ctx, cfg.Servers, st)
	if err != nil {
		return nil, errors.Join(err, st.Close())
	}
	for _, s := range reg.All() {
		if i := slices.IndexFunc(s.Domains, providers.Public); i >= 0 && s.AccessMode != config.AccessListed {
			log.Warn("anyone with a mailbox at this provider can sign in; consider access_mode = \"listed\"", "domain", s.Domains[i])
		}
	}
	if strict, err := st.ApprovesClients(ctx); err != nil {
		return nil, errors.Join(err, st.Close())
	} else if !strict {
		log.Warn("any app can ask users to connect it; an owner can require approval under Agents in the dashboard")
	}
	a := &App{cfg: cfg, servers: reg, log: log, version: version, Store: st, vault: v, pool: imap.NewPool(), pages: pages, host: u.Host,
		ids: v.Subkey("message-ids"), marks: v.Subkey("draft-marks"), signin: signin.New(reg, log, imap.Login),
		rules: live{st, reg}, audit: &audit.Recorder{Store: st, Log: log}}
	a.sends = &approval.Service{Store: st, Rules: a.rules, Recorder: a.audit, Log: log, Sender: a.sender}
	a.OAuth = &oauth.Server{Store: st, Vault: v, Pages: pages, SignIn: a.signin, Servers: reg, Log: log, PublicURL: cfg.PublicURL,
		Registration: cfg.OAuth.AllowDynamicRegistration, ClientIP: a.clientIP, Admit: a.admit, Revoked: a.pool.CloseKey}
	a.OAuth.Init()
	https := strings.HasPrefix(cfg.PublicURL, "https:")
	key := ""
	if cfg.Webmail.KeyFile != "" {
		b, err := os.ReadFile(cfg.Webmail.KeyFile)
		if key = strings.TrimSpace(string(b)); err == nil && len(key) < 32 {
			err = errors.New("the key must have at least 32 characters")
		}
		if err != nil {
			return nil, errors.Join(fmt.Errorf("webmail key_file: %w", err), st.Close())
		}
	}
	a.portal = &portal.Portal{Store: st, Vault: v, Pages: pages, Log: log, SignIn: a.signin, Servers: reg, Sends: a.sends, ClientIP: a.clientIP,
		Resource: a.OAuth.Resource(), Webmail: cfg.Webmail.URL, Key: key, HTTPS: https, Close: a.pool.CloseKey, Revoke: a.OAuth.End,
		Box: func(key string, acct mail.Account) (mail.Mailbox, error) {
			if acct.Server.Disabled {
				return nil, policy.ErrServerOff
			}
			return a.pool.Mailbox(key, acct.Server, acct), nil
		}}
	a.dash = &admin.Dashboard{Store: st, Pages: pages, Log: log, URL: cfg.AdminURL, ClientIP: a.clientIP, Version: version, Revoke: a.OAuth.End, Health: a.Health,
		Servers: reg, Test: testServer,
		Detect: func(ctx context.Context, domain string) providers.Found {
			return providers.Detect(ctx, net.DefaultResolver, domain)
		}}
	if err := a.dash.Init(); err != nil {
		return nil, errors.Join(fmt.Errorf("dashboard: %w", err), st.Close())
	}
	reg.Changed = func(ctx context.Context) error {
		a.healthOld.Store(true)
		return a.reconcile(ctx)
	}
	if err := a.reconcile(ctx); err != nil {
		return nil, errors.Join(fmt.Errorf("check saved passwords: %w", err), st.Close())
	}
	a.handler = a.routes(https)
	if cfg.AdminListen != "" {
		mux := http.NewServeMux()
		a.dash.Routes(mux)
		mux.Handle("GET /static/", web.Static())
		mux.Handle("GET /{$}", http.RedirectHandler("/admin", http.StatusSeeOther))
		au, err := url.Parse(cfg.AdminURL)
		if err != nil {
			return nil, errors.Join(err, st.Close())
		}
		a.admin = a.recoverer(onlyHost(au.Host, web.Secure(au.Scheme == "https", mux)))
	}
	return a, nil
}

// Close stops background work and closes the database.
func (a *App) Close() error {
	a.pool.Close()
	return a.Store.Close()
}

// Handler serves everything.
func (a *App) Handler() http.Handler { return a.handler }

func (a *App) sender(acct mail.Account) (mail.Sender, error) {
	hello, _, _ := net.SplitHostPort(a.host)
	if hello == "" {
		hello = a.host
	}
	return &smtp.Sender{Server: acct.Server, Account: acct, Hello: hello}, nil
}

// admit decides whether a mailbox may connect a client.
func (a *App) admit(ctx context.Context, mailbox, client string) error {
	_, err := a.rules.For(ctx, policy.Caller{Mailbox: mailbox, ClientID: client})
	if errors.Is(err, policy.ErrPaused) {
		return nil // pausing stops calls, not new connections
	}
	if errors.Is(err, policy.ErrClientWaiting) {
		if err := a.Store.AskForClient(ctx, client); err != nil {
			return err
		}
	}
	return err
}

func (a *App) clientIP(r *http.Request) netip.Addr { return web.ClientIP(a.cfg, r) }

func (a *App) routes(https bool) http.Handler {
	mux, pages := http.NewServeMux(), http.NewServeMux()
	a.OAuth.Routes(mux, pages)
	pages.Handle("GET /static/", web.Static())
	a.portal.Routes(pages)
	if a.cfg.AdminListen == "" {
		a.dash.Routes(pages)
	}
	pages.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		a.pages.Say(w, http.StatusOK, web.Message{Title: "Mailserver MCP", Heading: "Connect an AI agent to your mailbox",
			Text: "In your AI app, add a custom connector with this address: " + a.OAuth.Resource(), Link: "/portal", LinkText: "Manage your agents"})
	})
	pages.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		a.pages.Say(w, http.StatusNotFound, web.Message{Heading: "Page not found", Text: "Check the address and try again."})
	})
	mux.Handle("/", web.Secure(https, pages))
	mux.Handle("/mcp", a.mcp())

	top := http.NewServeMux()
	top.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	top.Handle("/", onlyHost(a.host, mux))
	return a.recoverer(top)
}

// onlyHost refuses requests for other names, which defeats DNS rebinding.
func onlyHost(host string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Host, host) {
			http.Error(w, "This server answers only at its own address.", http.StatusMisdirectedRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *App) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if e := recover(); e != nil {
				if e == http.ErrAbortHandler { //nolint:errorlint // a sentinel, compared as documented
					panic(e)
				}
				a.log.Error("request crashed", "path", r.URL.Path, "panic", fmt.Sprint(e))
				http.Error(w, "Something went wrong.", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (a *App) mcp() http.Handler {
	h := mcp.NewStreamableHTTPHandler(a.server, &mcp.StreamableHTTPOptions{
		Stateless: true, JSONResponse: true, Logger: a.log, MaxRequestBodyBytes: maxRequest,
		// onlyHost does this check. The built-in one would refuse every
		// request that comes through a proxy on the same machine.
		DisableLocalhostProtection: true,
	})
	checked := auth.RequireBearerToken(a.OAuth.Verify, &auth.RequireBearerTokenOptions{ResourceMetadataURL: a.OAuth.MetadataURL()})(a.scopes(h))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			a.challenge(w, http.StatusUnauthorized, "", policy.ScopeRead)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxRequest)
		checked.ServeHTTP(w, r)
	})
}

func (a *App) challenge(w http.ResponseWriter, status int, code, scope string) {
	v := fmt.Sprintf("Bearer resource_metadata=%q, scope=%q", a.OAuth.MetadataURL(), scope)
	if code != "" {
		v += fmt.Sprintf(", error=%q", code)
	}
	w.Header().Set("WWW-Authenticate", v)
	http.Error(w, http.StatusText(status), status)
}

// scopes answers 403 when a tool needs a scope the user hasn't granted, so
// that clients can ask for it. The policy gate checks again.
func (a *App) scopes(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			next.ServeHTTP(w, r)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "Request too large", http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		var m struct {
			Method string `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		id, ok := oauth.FromContext(r.Context())
		if ok && json.Unmarshal(body, &m) == nil && m.Method == "tools/call" {
			need := policy.ToolScopes[m.Params.Name]
			if need != "" && !slices.Contains(id.Caller.Scopes, need) {
				allowed, err := (&policy.Gate{Rules: a.rules}).Allowed(r.Context(), id.Caller)
				if err == nil && allowed[m.Params.Name] {
					a.challenge(w, http.StatusForbidden, "insufficient_scope", strings.Join(append(slices.Clone(id.Caller.Scopes), need), " "))
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

// server builds the tools for one request.
func (a *App) server(r *http.Request) *mcp.Server {
	id, ok := oauth.FromContext(r.Context())
	if !ok {
		return nil
	}
	s, err := mcpserver.New(r.Context(), a.gate(id), id.Caller, a.version)
	if err != nil {
		a.log.Error("build tools", "error", err)
		return nil
	}
	return s
}

func (a *App) gate(id *oauth.Identity) *policy.Gate {
	return &policy.Gate{
		Rules: a.rules, Log: a.log, Recorder: a.audit,
		Submit: func(ctx context.Context, eff policy.Effective, c policy.Caller, x *policy.Access, m policy.Message, rec *policy.Record) (policy.Outcome, error) {
			return a.sends.Submit(ctx, eff, c, x, id.Account(), m, rec)
		},
		Open: func(_ context.Context, c policy.Caller) (*policy.Access, error) {
			acct := id.Account()
			return &policy.Access{
				Box: a.pool.Mailbox(c.Grant, acct.Server, acct), IDs: mail.NewIDs(a.ids, c.Mailbox), MarkKey: a.marks,
				Address: mail.Address{Email: c.Mailbox}, MaxMessage: func(ctx context.Context) int64 { return a.maxMessage(ctx, acct.Server) },
			}, nil
		},
		Rejected: func(ctx context.Context, c policy.Caller) {
			if err := a.OAuth.End(context.WithoutCancel(ctx), c.Grant, "mail password changed"); err != nil {
				a.log.Error("revoke grant", "error", err)
			}
		},
	}
}

// maxMessage asks a server for its size limit once an hour.
func (a *App) maxMessage(ctx context.Context, srv *config.Server) int64 {
	key := srv.Fingerprint()
	if e, ok := a.sizes.Load(key); ok && time.Since(e.(sizeEntry).at) < time.Hour {
		return e.(sizeEntry).n
	}
	n, err := (&smtp.Sender{Server: srv}).MaxSize(ctx)
	if err != nil {
		a.log.Warn("read message size limit", "error", errors.Unwrap(err))
		return 0
	}
	a.sizes.Store(key, sizeEntry{n, time.Now()})
	return n
}

// Run listens until ctx ends.
func (a *App) Run(ctx context.Context) error {
	var servers []*http.Server
	done := make(chan error, 2)
	for _, x := range []struct {
		address, url string
		h            http.Handler
	}{{a.cfg.Listen, a.cfg.PublicURL, a.handler}, {a.cfg.AdminListen, a.cfg.AdminURL, a.admin}} {
		if x.address == "" {
			continue
		}
		srv := &http.Server{Handler: x.h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 2 * time.Minute, WriteTimeout: 5 * time.Minute,
			IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10, ErrorLog: slog.NewLogLogger(a.log.Handler(), slog.LevelDebug)}
		l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", x.address)
		if err != nil {
			return err
		}
		a.log.Info("listening", "address", x.address, "url", x.url, "version", a.version)
		servers = append(servers, srv)
		go func() { done <- srv.Serve(l) }()
	}
	go a.maintain(ctx)
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}
	a.log.Info("stopping")
	var err error
	stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	for _, s := range servers {
		err = errors.Join(err, s.Shutdown(stop))
	}
	return err
}

// maintain removes expired secrets and notices grants that the command line
// revoked.
func (a *App) maintain(ctx context.Context) {
	fast, slow := time.NewTicker(2*time.Second), time.NewTicker(15*time.Second)
	defer fast.Stop()
	defer slow.Stop()
	since := a.Store.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-fast.C:
			now := a.Store.Now()
			ids, err := a.Store.RevokedSince(ctx, since)
			if err != nil {
				a.log.Error("look for revoked grants", "error", err)
				continue
			}
			since = now
			for _, id := range ids {
				a.pool.CloseKey(id)
			}
		case <-slow.C:
			if err := a.Maintain(ctx); err != nil && ctx.Err() == nil {
				a.log.Error("clean up", "error", err)
			}
		}
	}
}

// Maintain runs one round of cleaning up.
func (a *App) Maintain(ctx context.Context) error {
	ended, err := a.Store.Cleanup(ctx, oauth.RetryWindow)
	for _, id := range ended {
		a.pool.CloseKey(id)
	}
	return errors.Join(err, a.Store.CleanSends(ctx), a.Store.CleanActivity(ctx), a.Store.CleanWeb(ctx))
}
