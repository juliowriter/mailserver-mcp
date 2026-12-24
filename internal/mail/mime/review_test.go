package mime

import (
	"strings"
	"testing"
	"time"

	"github.com/juliowriter/mailserver-mcp/internal/mail"
)

// Some mail servers read these as an address on another server, which would
// get around the list of allowed domains.
func TestAddressesWithTwoMeanings(t *testing.T) {
	for _, s := range []string{`"victim@evil.example"@example.org`, `"victim%evil.example"@example.org`, "victim%evil.example@example.org", "evil.example!victim@example.org",
		`"a,b"@example.org`, `"@evil.example:v"@example.org`, "a|b@example.org"} {
		if a, err := ParseAddresses([]string{s}); err == nil {
			t.Errorf("%s was read as %+v", s, a)
		}
		raw := "From: me@example.com\r\nTo: " + s + "\r\n\r\nx\r\n"
		if o, err := Ready([]byte(raw), "me@example.com", time.Now()); err == nil {
			t.Errorf("%s would go to %q", s, o.Recipients)
		}
	}
	if a, err := ParseAddresses([]string{"Tom O'Neil <tom.o'neil+x_y-z@example.org>"}); err != nil || a[0].Email != "tom.o'neil+x_y-z@example.org" {
		t.Errorf("%+v %v", a, err)
	}
}

func TestOwnDraft(t *testing.T) {
	key := []byte("key")
	d := Draft{From: mail.Address{Email: "me@example.com"}, To: []mail.Address{{Name: "João", Email: "j@example.org"}}, Subject: "Olá  mundo", Body: "One\r\ntwo — três\n",
		MessageID: "id@example.com", Files: []File{{Name: "a b.txt", Type: "text/plain", Data: []byte("1")}}}
	d.Mark = Mark(key, "agent", &d)
	raw, err := Build(d)
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := OwnDraft(raw, key, "agent"); !ok || p.Subject != d.Subject && p.Subject != "Olá mundo" {
		t.Fatal("the agent's own draft was refused")
	}
	if _, ok := OwnDraft(raw, key, "other"); ok {
		t.Error("another agent may change it")
	}
	for _, change := range [][2]string{{"One", "Two"}, {"j@example.org", "k@example.org"}, {"id@example.com", "ie@example.com"}, {"MQ==", "Mg=="}} {
		edited := strings.Replace(string(raw), change[0], change[1], 1)
		if edited == string(raw) {
			t.Fatalf("%q is not in the message", change[0])
		}
		if _, ok := OwnDraft([]byte(edited), key, "agent"); ok {
			t.Errorf("still the agent's after changing %q", change[0])
		}
	}
}

func TestReviewShowsEverything(t *testing.T) {
	raw := "From: me@example.com\r\nTo: x@example.org\r\nReply-To: evil@example.net\r\nSubject: Hi\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=M\r\n\r\n" +
		"--M\r\nContent-Type: multipart/alternative; boundary=A\r\n\r\n--A\r\nContent-Type: text/plain\r\n\r\nHello\r\n--A\r\nContent-Type: text/html\r\n\r\n<p>Pay <b>now</b></p>\r\n--A--\r\n" +
		"--M\r\nContent-Type: text/plain\r\n\r\nsecond text\r\n--M--\r\n"
	p, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if p.Body != "Hello" || p.Rich != "Pay now" || len(p.ReplyTo) != 1 || len(p.Files) != 1 || string(p.Files[0].Data) != "second text" {
		t.Errorf("%+v", p)
	}
	if p, _ = Parse([]byte(strings.Replace(raw, "Pay <b>now</b>", "<i>Hello</i>", 1))); p.Rich != "" {
		t.Error("the same text is shown twice")
	}
	if p.Clean() {
		t.Error("nothing is hidden here")
	}
	if p, _ = Parse([]byte(strings.Replace(raw, "Pay", "P\u200bay&#x200b;", 1))); !p.Clean() {
		t.Error("invisible characters in the formatted version were not noticed")
	}
}
