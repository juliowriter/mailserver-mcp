package app

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/juliowriter/mailserver-mcp/internal/admin"
	"github.com/juliowriter/mailserver-mcp/internal/providers"
	"github.com/juliowriter/mailserver-mcp/internal/rules"
	"github.com/juliowriter/mailserver-mcp/internal/store"
)

// TestDemo serves the whole application with sample data until the file named
// by MSM_DEMO is deleted. The file receives the address, a setup link for an
// owner and the mailbox login. See CONTRIBUTING.md.
func TestDemo(t *testing.T) {
	file := os.Getenv("MSM_DEMO")
	if file == "" {
		t.Skip("set MSM_DEMO to a file name to run the demo")
	}
	e := setup(t)
	ctx := context.Background()
	e.policy(rules.Settings{Mode: ptr(rules.Approval)})
	_, tk := e.connect(alice, "mail.read", "mail.draft", "mail.organize", "mail.send")
	_, tb := e.connect(bob, "mail.read", "mail.draft")
	send := func(key, subject, body, to string, files ...any) {
		e.call(tk.Access, "send_message", map[string]any{"to": []string{to}, "subject": subject, "body": body, "idempotency_key": key, "attachments": files})
	}
	send("1", "Re: Offer for the new office chairs", "Hi Marta,\n\nThank you for the offer. We'd like to go ahead with twelve chairs, delivered in the second week of January.\n\nCould you confirm the total including delivery?\n\nBest regards,\nAlice", "Marta Lind <marta@chairs.example>",
		map[string]any{"filename": "order-form.pdf", "type": "application/pdf", "content_base64": "JVBERi0xLjQ="})
	send("2", "Meeting on Thursday", "Hello Tom,\n\nThursday at 10 works for me.\n\nAlice", "tom@partner.example")
	e.call(tk.Access, "search_messages", map[string]any{"subject": "invoice"})
	e.call(tk.Access, "get_message", map[string]any{"message_id": "wrong"})
	e.call(tb.Access, "list_folders", nil)
	_ = e.app.Store.SetPolicy(ctx, "example.com", rules.Settings{SendsPerHour: ptr(10), Recipients: ptr([]string{"partner.example", "chairs.example"})})
	_ = e.app.Store.SetPolicy(ctx, bob, rules.Settings{Mode: ptr(rules.DraftsOnly)})
	a, token, link, err := admin.NewInvite(e.web.URL, "Ana Costa", store.RoleOwner, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.app.Store.InviteAdmin(ctx, a, token, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	e.app.dash.Detect = func(_ context.Context, domain string) providers.Found {
		if p, ok := providers.Get("namecheap-privateemail"); ok && domain == "example.org" {
			return providers.Found{Presets: []providers.Preset{p}}
		}
		s := *e.mail.Config
		return providers.Found{Server: &s}
	}
	c := e.register(redirect)
	if err := os.WriteFile(file, []byte(strings.Join([]string{e.web.URL, link, alice, "pw-" + alice, e.web.URL + "/authorize?" + e.params(c).Encode()}, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(file); err != nil {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
}
