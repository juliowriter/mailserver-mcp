package mime

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	stdmime "mime"
	netmail "net/mail"
	"path/filepath"
	"strings"
	"time"

	gomail "github.com/emersion/go-message/mail"
	"golang.org/x/net/idna"

	"github.com/juliowriter/mailserver-mcp/internal/mail"
)

// DraftHeader marks a draft written by an agent. It is removed before sending.
const DraftHeader = "X-Mailserver-Mcp-Draft"

// File is an outgoing attachment.
type File struct {
	Name string
	Type string
	Data []byte
}

// Draft is a message to build.
type Draft struct {
	From        mail.Address
	To, Cc, Bcc []mail.Address
	Subject     string
	Body        string
	InReplyTo   string
	References  []string
	Files       []File
	Date        time.Time
	Mark        string // value of DraftHeader
	MessageID   string // generated when empty
}

// NewMessageID returns a random Message-ID, without angle brackets, in the
// sender's own domain.
func NewMessageID(from string) string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	domain := "localhost"
	if i := strings.LastIndexByte(from, '@'); i >= 0 {
		domain = from[i+1:]
	}
	return hex.EncodeToString(b[:]) + "@" + domain
}

// Build renders a draft as an Internet message.
func Build(d Draft) ([]byte, error) {
	var h gomail.Header
	h.SetDate(d.Date)
	h.SetSubject(oneLine(d.Subject))
	h.SetAddressList("From", list([]mail.Address{d.From}))
	for _, f := range []struct {
		name string
		a    []mail.Address
	}{{"To", d.To}, {"Cc", d.Cc}, {"Bcc", d.Bcc}} {
		if len(f.a) > 0 {
			h.SetAddressList(f.name, list(f.a))
		}
	}
	if d.MessageID == "" {
		d.MessageID = NewMessageID(d.From.Email)
	}
	h.SetMessageID(d.MessageID)
	if id := cleanID(d.InReplyTo); id != "" {
		h.SetMsgIDList("In-Reply-To", []string{id})
	}
	var refs []string
	for _, r := range d.References {
		if r = cleanID(r); r != "" {
			refs = append(refs, r)
		}
	}
	if len(refs) > 0 {
		h.SetMsgIDList("References", refs)
	}
	if d.Mark != "" {
		h.Set(DraftHeader, d.Mark)
	}
	h.Set("Mime-Version", "1.0")

	var out bytes.Buffer
	body := strings.ReplaceAll(strings.ReplaceAll(d.Body, "\r\n", "\n"), "\n", "\r\n")
	if len(d.Files) == 0 {
		h.SetContentType("text/plain", map[string]string{"charset": "utf-8"})
		h.Set("Content-Transfer-Encoding", "quoted-printable")
		w, err := gomail.CreateSingleInlineWriter(&out, h)
		if err != nil {
			return nil, err
		}
		if _, err = io.WriteString(w, body); err != nil {
			return nil, err
		}
		if err = w.Close(); err != nil {
			return nil, err
		}
		return out.Bytes(), nil
	}
	w, err := gomail.CreateWriter(&out, h)
	if err != nil {
		return nil, err
	}
	var ih gomail.InlineHeader
	ih.SetContentType("text/plain", map[string]string{"charset": "utf-8"})
	ih.Set("Content-Transfer-Encoding", "quoted-printable")
	tw, err := w.CreateSingleInline(ih)
	if err != nil {
		return nil, err
	}
	if _, err = io.WriteString(tw, body); err != nil {
		return nil, err
	}
	if err = tw.Close(); err != nil {
		return nil, err
	}
	for _, f := range d.Files {
		var ah gomail.AttachmentHeader
		typ, _, err := stdmime.ParseMediaType(f.Type)
		if err != nil || strings.HasPrefix(typ, "multipart/") || strings.HasPrefix(typ, "message/") {
			typ = "application/octet-stream"
		}
		ah.SetContentType(typ, nil)
		ah.SetFilename(SafeFilename(f.Name))
		ah.Set("Content-Transfer-Encoding", "base64")
		aw, err := w.CreateAttachment(ah)
		if err != nil {
			return nil, err
		}
		if _, err = aw.Write(f.Data); err != nil {
			return nil, err
		}
		if err = aw.Close(); err != nil {
			return nil, err
		}
	}
	if err = w.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// Parsed is a stored message read back in full.
type Parsed struct {
	Draft
	MessageID string
}

// Parse reads a whole message, such as a draft about to be changed or sent.
func Parse(raw []byte) (*Parsed, error) {
	r, err := gomail.CreateReader(bytes.NewReader(raw))
	if err != nil && r == nil {
		return nil, fmt.Errorf("parse message: %w", err)
	}
	defer r.Close()
	p := &Parsed{}
	get := func(k string) []mail.Address {
		l, _ := r.Header.AddressList(k)
		var out []mail.Address
		for _, a := range l {
			out = append(out, mail.Address{Name: a.Name, Email: a.Address})
		}
		return out
	}
	if f := get("From"); len(f) > 0 {
		p.From = f[0]
	}
	p.To, p.Cc, p.Bcc = get("To"), get("Cc"), get("Bcc")
	p.Subject, _ = r.Header.Subject()
	p.Date, _ = r.Header.Date()
	p.MessageID, _ = r.Header.MessageID()
	p.Draft.MessageID = p.MessageID
	if l, _ := r.Header.MsgIDList("In-Reply-To"); len(l) > 0 {
		p.InReplyTo = l[0]
	}
	p.References, _ = r.Header.MsgIDList("References")
	p.Mark = r.Header.Get(DraftHeader)
	var plain, rich string
	for range 200 {
		part, err := r.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if part == nil {
			break
		}
		data, _ := io.ReadAll(part.Body)
		switch ph := part.Header.(type) {
		case *gomail.InlineHeader:
			t, _, _ := ph.ContentType()
			switch {
			case t == "text/plain" && plain == "":
				plain = strings.ToValidUTF8(string(data), "\uFFFD")
			case t == "text/html" && rich == "":
				rich = strings.ToValidUTF8(string(data), "\uFFFD")
			case t != "text/plain" && t != "text/html":
				p.Files = append(p.Files, File{Name: "inline", Type: t, Data: data})
			}
		case *gomail.AttachmentHeader:
			t, _, _ := ph.ContentType()
			name, _ := ph.Filename()
			p.Files = append(p.Files, File{Name: name, Type: t, Data: data})
		}
	}
	p.Body = strings.ReplaceAll(plain, "\r\n", "\n")
	if strings.TrimSpace(plain) == "" && rich != "" {
		p.Body = HTMLToText(rich)
	}
	return p, nil
}

// WithoutHeaders returns raw with some header fields removed and everything
// else byte for byte the same.
func WithoutHeaders(raw []byte, names ...string) []byte {
	out := make([]byte, 0, len(raw))
	skip := false
	for rest := raw; len(rest) > 0; {
		i := bytes.IndexByte(rest, '\n') + 1
		if i == 0 {
			i = len(rest)
		}
		line := rest[:i]
		if len(bytes.TrimRight(line, "\r\n")) == 0 {
			return append(out, rest...)
		}
		if line[0] != ' ' && line[0] != '\t' {
			skip = false
			if k, _, ok := bytes.Cut(line, []byte(":")); ok {
				for _, n := range names {
					skip = skip || strings.EqualFold(string(bytes.TrimSpace(k)), n)
				}
			}
		}
		if !skip {
			out = append(out, line...)
		}
		rest = rest[i:]
	}
	return out
}

// Mark signs a Message-ID for one agent, so the gateway can later tell that
// the agent wrote the draft.
func Mark(key []byte, agent, messageID string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("draft\x00" + agent + "\x00" + messageID))
	return hex.EncodeToString(m.Sum(nil)[:16])
}

// ParseAddresses reads recipients typed by an agent.
func ParseAddresses(in []string) ([]mail.Address, error) {
	var out []mail.Address
	for _, s := range in {
		if strings.ContainsAny(s, "\r\n\x00") {
			return nil, mail.Invalid("Addresses can't contain line breaks.")
		}
		l, err := netmail.ParseAddressList(s)
		if err != nil {
			return nil, mail.Invalid(fmt.Sprintf("%.100q is not a valid email address.", s))
		}
		for _, a := range l {
			at := strings.LastIndexByte(a.Address, '@')
			domain, err := idna.Lookup.ToASCII(a.Address[at+1:])
			if err != nil || !strings.Contains(domain, ".") {
				return nil, mail.Invalid(fmt.Sprintf("%.100q is not a valid email address.", s))
			}
			out = append(out, mail.Address{Name: oneLine(a.Name), Email: a.Address[:at] + "@" + strings.ToLower(domain)})
		}
	}
	return out, nil
}

// SafeFilename keeps the last path element of a name and drops characters
// that are unsafe in headers and file systems.
func SafeFilename(n string) string {
	n = filepath.Base(strings.ReplaceAll(CleanText(oneLine(n)), "\\", "/"))
	n = strings.Map(func(r rune) rune {
		if strings.ContainsRune(`"<>:|?*/`, r) {
			return '_'
		}
		return r
	}, n)
	if n == "." || n == "" || n == "_" {
		return "attachment"
	}
	if r := []rune(n); len(r) > 150 {
		n = string(r[len(r)-150:])
	}
	return n
}

func list(in []mail.Address) []*gomail.Address {
	out := make([]*gomail.Address, len(in))
	for i, a := range in {
		out[i] = &gomail.Address{Name: oneLine(a.Name), Address: a.Email}
	}
	return out
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(s, "\x00", "")), " ")
}

func cleanID(s string) string {
	s = strings.Trim(strings.TrimSpace(s), "<>")
	if s == "" || len(s) > 900 || strings.ContainsAny(s, " \t\r\n<>\x00") {
		return ""
	}
	return s
}

// SameMark compares two marks in constant time.
func SameMark(a, b string) bool { return a != "" && hmac.Equal([]byte(a), []byte(b)) }

// Outgoing is a stored draft made ready to send.
type Outgoing struct {
	Recipients []string
	Wire       []byte // what goes to the server, without Bcc
	Copy       []byte // what goes to the Sent folder
}

// ErrDraft means a draft can't be sent as it is.
var ErrDraft = &mail.Error{Code: "draft_not_sendable", Message: "This draft can't be sent from here. Its sender or recipients are missing or unusual. Send it from your mail app instead."}

// Ready checks a stored draft and prepares it for sending. The sender must be
// the mailbox itself. Apart from a few header fields, the content stays byte
// for byte what the user reviewed.
func Ready(raw []byte, mailbox string, now time.Time) (*Outgoing, error) {
	r, err := gomail.CreateReader(bytes.NewReader(raw))
	if r == nil {
		return nil, ErrDraft.With(err)
	}
	defer r.Close()
	// A repeated field could show one thing and send another.
	for _, k := range []string{"From", "To", "Cc", "Bcc", "Subject", "Content-Type"} {
		n := 0
		for f := r.Header.FieldsByKey(k); f.Next(); {
			n++
		}
		if n > 1 {
			return nil, ErrDraft
		}
	}
	from, err := r.Header.AddressList("From")
	if err != nil || len(from) != 1 || !strings.EqualFold(from[0].Address, mailbox) {
		return nil, ErrDraft.With(err)
	}
	out := &Outgoing{}
	seen := map[string]bool{}
	for _, k := range []string{"To", "Cc", "Bcc"} {
		l, err := r.Header.AddressList(k)
		if err != nil {
			return nil, ErrDraft.With(err)
		}
		for _, a := range l {
			if !strings.Contains(a.Address, "@") || strings.ContainsAny(a.Address, "\r\n<> ") {
				return nil, ErrDraft
			}
			if k := strings.ToLower(a.Address); !seen[k] {
				seen[k] = true
				out.Recipients = append(out.Recipients, a.Address)
			}
		}
	}
	if len(out.Recipients) == 0 {
		return nil, mail.Invalid("The message has no recipients.")
	}
	head := "Date: " + now.Format(time.RFC1123Z) + "\r\n"
	if id, _ := r.Header.MessageID(); id == "" {
		head += "Message-ID: <" + NewMessageID(mailbox) + ">\r\n"
	}
	out.Copy = append([]byte(head), WithoutHeaders(raw, "Date", "Sender", "Return-Path", DraftHeader)...)
	out.Wire = WithoutHeaders(out.Copy, "Bcc")
	return out, nil
}
