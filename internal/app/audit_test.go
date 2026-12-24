package app

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/juliowriter/mailserver-mcp/internal/mail"
	"github.com/juliowriter/mailserver-mcp/internal/rules"
	"github.com/juliowriter/mailserver-mcp/internal/store"
)

// Someone who copied a refresh token must not stay unnoticed, no matter who
// comes first, even within the time in which a retry is allowed.
func TestStolenRefreshToken(t *testing.T) {
	for _, thiefFirst := range []bool{true, false} {
		e := setup(t)
		c, start := e.connect(alice)
		refresh := func(r string) tokens {
			return e.token("grant_type", "refresh_token", "client_id", c, "refresh_token", r)
		}
		first := refresh(start.Refresh)
		e.forward(5 * time.Second)
		second := refresh(start.Refresh)
		if first.Access == "" || second.Access == "" {
			t.Fatal("no two pairs")
		}
		app, thief := first, second
		if thiefFirst {
			app, thief = second, first
		}
		e.forward(50 * time.Minute)
		if err := e.app.Maintain(t.Context()); err != nil {
			t.Fatal(err)
		}
		next := refresh(app.Refresh)
		if next.Access == "" {
			t.Fatal("the first one to go on was refused")
		}
		if got := refresh(thief.Refresh); got.Error != "invalid_grant" {
			t.Errorf("both pairs go on: %+v", got)
		}
		if _, err := e.agent(next.Access); err == nil {
			t.Error("two parties held tokens, but access goes on")
		}
		gs, err := e.app.Store.Grants(t.Context(), store.GrantFilter{Mailbox: alice})
		if err != nil || len(gs) != 1 || gs[0].RevokedAt.IsZero() {
			t.Errorf("grant not ended: %+v %v", gs, err)
		}
	}
}

// An app that lost an answer asks again and then goes on normally.
func TestLostRefreshAnswer(t *testing.T) {
	e := setup(t)
	c, tk := e.connect(alice)
	for range 3 {
		_ = e.token("grant_type", "refresh_token", "client_id", c, "refresh_token", tk.Refresh) // lost
		e.forward(5 * time.Second)
		if tk = e.token("grant_type", "refresh_token", "client_id", c, "refresh_token", tk.Refresh); tk.Access == "" {
			t.Fatalf("retry refused: %+v", tk)
		}
		e.forward(55 * time.Minute)
		if err := e.app.Maintain(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	has(t, e.call(tk.Access, "list_folders", nil), "INBOX")
}

// The name is the app's own choice, so it must not read like the gateway's
// words.
func TestAppNameIsNotTheHeading(t *testing.T) {
	e := setup(t)
	c := store.Client{ID: "https://evil.example/app", Name: "Claude by Anthropic", Kind: store.KindMetadata, RedirectURIs: []string{redirect}}
	if err := e.app.Store.SaveClient(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	status, _, body := e.get("/authorize?" + e.params(c.ID).Encode())
	if status != 200 {
		t.Fatal(status, body)
	}
	if n := strings.Count(body, c.Name); n != 1 || !strings.Contains(body, "<dt>Calls itself</dt><dd>"+c.Name) {
		t.Errorf("the name appears %d times", n)
	}
	if !strings.Contains(body, "<b>evil.example</b>") {
		t.Error("the app's address is not shown")
	}
}

func TestSecondSignInEndsTheFirst(t *testing.T) {
	e := setup(t)
	b, phone := e.portal(alice), e.portal(alice)
	sessions := func() (n int) {
		for _, x := range []*browser{b, phone} {
			if status, _ := x.do("GET", "/portal", nil, nil, ""); status == 200 {
				n++
			}
		}
		return n
	}
	old := *b
	if status, body := b.do("POST", "/portal/login", url.Values{"email": {alice}, "password": {"pw-" + alice}}, nil, ""); status != 303 {
		t.Fatal(status, body)
	}
	if status, _ := old.do("GET", "/portal", nil, nil, ""); status != 303 {
		t.Error("the replaced session still works", status)
	}
	if sessions() != 2 {
		t.Error("the new session or the one on another device ended")
	}
}

func TestWarnsWhileAnyAppCanConnect(t *testing.T) {
	e := setup(t)
	const text = "any app can ask users"
	if !strings.Contains(e.logs.String(), text) {
		t.Error("no warning")
	}
	if err := e.app.Store.SetApprovesClients(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	before := strings.Count(e.logs.String(), text)
	e.start()
	if strings.Count(e.logs.String(), text) != before {
		t.Error("warns although an owner must approve apps")
	}
}

func TestPortalRejectsAndDownloads(t *testing.T) {
	e := setup(t)
	e.policy(rules.Settings{Mode: ptr(rules.Approval)})
	_, tk := e.connect(alice, "mail.read", "mail.send")
	m := msg("k", "x@example.org")
	m["attachments"] = []any{map[string]any{"filename": "page.html", "type": "text/html", "content_base64": "PHNjcmlwdD4="}}
	has(t, e.call(tk.Access, "send_message", m), `"waiting"`)
	w := e.waiting()[0]
	b, other := e.portal(alice), e.portal(bob)
	path := "/portal/send/" + w.ID

	req, _ := http.NewRequest("GET", e.web.URL+path+"/file/0", nil)
	req.Header.Set("Cookie", b.cookie)
	res, err := noFollow.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	h := res.Header
	if res.StatusCode != 200 || h.Get("Content-Type") != "application/octet-stream" || !strings.HasPrefix(h.Get("Content-Disposition"), "attachment") || !strings.Contains(h.Get("Content-Security-Policy"), "sandbox") {
		t.Errorf("an attachment could open on this site: %d %v", res.StatusCode, h)
	}
	for _, p := range []string{path + "/file/1", path + "/file/-1", path + "/file/x"} {
		if status, _ := b.do("GET", p, nil, nil, ""); status != 404 {
			t.Errorf("%s: %d", p, status)
		}
	}
	if status, body := other.do("GET", path+"/file/0", nil, nil, ""); status == 200 || strings.Contains(body, "<script>") {
		t.Error("another user got the attachment", status)
	}
	if status, _ := other.do("POST", path, url.Values{"action": {"reject"}}, nil, ""); status == 303 || len(e.waiting()) != 1 {
		t.Error("another user rejected it", status)
	}
	if status, _ := b.do("POST", path, url.Values{"action": {"other"}}, nil, ""); status != 409 || len(e.waiting()) != 1 {
		t.Error("an unknown action did something", status)
	}
	if status, _ := b.do("POST", path, url.Values{"action": {"reject"}}, nil, ""); status != 303 || len(e.waiting()) != 0 || len(e.mail.Sent()) != 0 {
		t.Error("reject", status)
	}
}

type lostConnection struct {
	mail.Sender
	sends *int
}

func (l lostConnection) Send(context.Context, string, []string, []byte) error {
	*l.sends++
	return mail.ErrSendUncertain
}

// When nobody knows whether a message went out, it must never be tried again.
func TestUncertainSendIsNotRepeated(t *testing.T) {
	for _, mode := range []rules.Mode{rules.Direct, rules.Approval} {
		e := setup(t)
		e.policy(rules.Settings{Mode: ptr(mode)})
		_, tk := e.connect(alice, "mail.read", "mail.send")
		n, real := 0, e.app.sends.Sender
		e.app.sends.Sender = func(a mail.Account) (mail.Sender, error) {
			s, err := real(a)
			return lostConnection{s, &n}, err
		}
		if mode == rules.Direct {
			for range 2 {
				has(t, e.call(tk.Access, "send_message", msg("k", "x@example.org")), "send_uncertain")
			}
		} else {
			w := e.hold(tk.Access)
			box, acct := e.box()
			r, err := e.app.sends.Open(t.Context(), box, alice, w.ID)
			if err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if _, err := e.app.sends.Approve(t.Context(), box, acct, w.ID, r.Hash); err == nil {
					t.Error("reported as sent")
				}
			}
		}
		if n != 1 {
			t.Errorf("%s: %d attempts", mode, n)
		}
	}
}
