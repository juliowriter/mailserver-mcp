package admin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/juliowriter/mailserver-mcp/internal/store"
	"github.com/juliowriter/mailserver-mcp/internal/vault"
	"github.com/juliowriter/mailserver-mcp/internal/web"
)

// ceremonies remembers passkey challenges between two requests.
type ceremonies struct {
	mu  sync.Mutex
	all map[string]ceremony
}

type ceremony struct {
	kind    string
	admin   string
	data    *webauthn.SessionData
	expires time.Time
}

func (c *ceremonies) add(x ceremony) string {
	id := vault.NewToken("")
	x.expires = time.Now().Add(5 * time.Minute)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.all == nil {
		c.all = map[string]ceremony{}
	}
	for k, v := range c.all {
		if time.Now().After(v.expires) {
			delete(c.all, k)
		}
	}
	c.all[id] = x
	return id
}

// take returns a challenge once.
func (c *ceremonies) take(id, kind string) (ceremony, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	x, ok := c.all[id]
	delete(c.all, id)
	return x, ok && x.kind == kind && time.Now().Before(x.expires)
}

type user struct {
	admin *store.Admin
	keys  []webauthn.Credential
}

func (u *user) WebAuthnID() []byte                         { return []byte(u.admin.ID) }
func (u *user) WebAuthnName() string                       { return u.admin.Name }
func (u *user) WebAuthnDisplayName() string                { return u.admin.Name }
func (u *user) WebAuthnCredentials() []webauthn.Credential { return u.keys }

func (d *Dashboard) loadUser(ctx context.Context, id string) (*user, error) {
	a, err := d.Store.Admin(ctx, id)
	if err != nil {
		return nil, err
	}
	ps, err := d.Store.Passkeys(ctx, a.ID)
	if err != nil {
		return nil, err
	}
	u := &user{admin: a}
	for _, p := range ps {
		var c webauthn.Credential
		if err := json.Unmarshal(p.Data, &c); err != nil {
			return nil, err
		}
		u.keys = append(u.keys, c)
	}
	return u, nil
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

var (
	errPasskey = &failure{http.StatusUnauthorized, "That passkey didn't work."}
	errInvite  = &failure{http.StatusGone, "This setup link was already used or has expired. Ask for a new one."}
)

func (d *Dashboard) limit(r *request) error {
	if !d.tries.Take(web.IPKey(d.ClientIP(r.Request))) {
		return &failure{http.StatusTooManyRequests, "Too many attempts. Wait 15 minutes and try again."}
	}
	return nil
}

func (d *Dashboard) showLogin(w http.ResponseWriter, r *request) error {
	next := web.SafePath(r.URL.Query().Get("next"), "/admin")
	if r.admin != nil {
		http.Redirect(w, r.Request, next, http.StatusSeeOther)
		return nil
	}
	d.Pages.Render(w, http.StatusOK, "admin_login", map[string]any{"Title": "Sign in", "Next": next})
	return nil
}

func (d *Dashboard) beginLogin(w http.ResponseWriter, r *request) error {
	if err := d.limit(r); err != nil {
		return err
	}
	opts, data, err := d.auth.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return err
	}
	reply(w, http.StatusOK, map[string]any{"id": d.ceremonies.add(ceremony{kind: "login", data: data}), "options": opts})
	return nil
}

func (d *Dashboard) finishLogin(w http.ResponseWriter, r *request) error {
	c, ok := d.ceremonies.take(r.URL.Query().Get("id"), "login")
	if !ok {
		return errPasskey
	}
	var u *user
	cred, err := d.auth.FinishDiscoverableLogin(func(_, handle []byte) (webauthn.User, error) {
		var err error
		u, err = d.loadUser(r.Context(), string(handle))
		return u, err
	}, *c.data, r.Request)
	if err != nil || u == nil || cred.Authenticator.CloneWarning {
		d.Log.WarnContext(r.Context(), "login failed", "ip", d.ClientIP(r.Request).String(), "mailbox", "admin", "reason", "passkey refused", "error", err)
		return errPasskey
	}
	if err := d.keep(r.Context(), cred); err != nil {
		return err
	}
	return d.signIn(w, r, u.admin)
}

func (d *Dashboard) keep(ctx context.Context, c *webauthn.Credential) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return d.Store.UpdatePasskey(ctx, store.Passkey{ID: c.ID, Data: b})
}

func (d *Dashboard) signIn(w http.ResponseWriter, r *request, a *store.Admin) error {
	token := vault.NewToken("")
	if err := d.Store.AddAdminSession(r.Context(), vault.Hash(token), a.ID, d.Store.Now().Add(sessionLife)); err != nil {
		return err
	}
	d.cookie.Set(w, token, sessionLife)
	r.admin = a
	if err := d.log(r, "signed in", "", ""); err != nil {
		return err
	}
	reply(w, http.StatusOK, map[string]bool{"ok": true})
	return nil
}

// showSetup serves a page that reads the token from the address fragment,
// which browsers never send, so it stays out of access logs.
func (d *Dashboard) showSetup(w http.ResponseWriter, _ *request) error {
	d.Pages.Render(w, http.StatusOK, "admin_setup", map[string]any{"Title": "Set up your passkey"})
	return nil
}

func (d *Dashboard) invited(r *request) (*store.Admin, []byte, error) {
	token := vault.Hash(r.Header.Get("X-Setup-Token"))
	a, err := d.Store.Invite(r.Context(), token)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil, errInvite
	}
	return a, token, err
}

func (d *Dashboard) beginSetup(w http.ResponseWriter, r *request) error {
	if err := d.limit(r); err != nil {
		return err
	}
	a, _, err := d.invited(r)
	if err != nil {
		return err
	}
	opts, data, err := d.auth.BeginRegistration(&user{admin: a}, webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
		ResidentKey: protocol.ResidentKeyRequirementRequired, UserVerification: protocol.VerificationRequired,
	}))
	if err != nil {
		return err
	}
	reply(w, http.StatusOK, map[string]any{"id": d.ceremonies.add(ceremony{kind: "setup", admin: a.ID, data: data}), "options": opts, "name": a.Name})
	return nil
}

func (d *Dashboard) finishSetup(w http.ResponseWriter, r *request) error {
	a, token, err := d.invited(r)
	if err != nil {
		return err
	}
	c, ok := d.ceremonies.take(r.URL.Query().Get("id"), "setup")
	if !ok || c.admin != a.ID {
		return errPasskey
	}
	cred, err := d.auth.FinishRegistration(&user{admin: a}, *c.data, r.Request)
	if err != nil {
		d.Log.WarnContext(r.Context(), "passkey setup failed", "error", err)
		return errPasskey
	}
	b, err := json.Marshal(cred)
	if err != nil {
		return err
	}
	if err := d.Store.AcceptInvite(r.Context(), token, a.ID, store.Passkey{ID: cred.ID, Data: b}); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return errInvite
		}
		return err
	}
	return d.signIn(w, r, a)
}

func (d *Dashboard) beginConfirm(w http.ResponseWriter, r *request) error {
	if err := d.limit(r); err != nil {
		return err
	}
	u, err := d.loadUser(r.Context(), r.admin.ID)
	if err != nil {
		return err
	}
	opts, data, err := d.auth.BeginLogin(u, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return err
	}
	reply(w, http.StatusOK, map[string]any{"id": d.ceremonies.add(ceremony{kind: "confirm", admin: r.admin.ID, data: data}), "options": opts})
	return nil
}

func (d *Dashboard) finishConfirm(w http.ResponseWriter, r *request) error {
	c, ok := d.ceremonies.take(r.URL.Query().Get("id"), "confirm")
	if !ok || c.admin != r.admin.ID {
		return errPasskey
	}
	u, err := d.loadUser(r.Context(), r.admin.ID)
	if err != nil {
		return err
	}
	cred, err := d.auth.FinishLogin(u, *c.data, r.Request)
	if err != nil || cred.Authenticator.CloneWarning {
		return errPasskey
	}
	if err := errors.Join(d.keep(r.Context(), cred), d.Store.ConfirmSession(r.Context(), r.session)); err != nil {
		return err
	}
	reply(w, http.StatusOK, map[string]bool{"ok": true})
	return nil
}

func (d *Dashboard) logout(w http.ResponseWriter, r *request) error {
	if err := d.Store.EndAdminSession(r.Context(), r.session); err != nil {
		return err
	}
	d.cookie.Clear(w)
	http.Redirect(w, r.Request, "/admin/login", http.StatusSeeOther)
	return nil
}
