// Package rules defines sending modes, scopes and limits, and how the levels
// combine. It knows nothing about mail, so the admin dashboard can use it
// without any path to a mailbox.
package rules

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/net/idna"
)

// Scopes an agent can be granted.
const (
	ScopeRead     = "mail.read"
	ScopeDraft    = "mail.draft"
	ScopeOrganize = "mail.organize"
	ScopeSend     = "mail.send"
)

// AllScopes lists every scope, from least to most powerful.
var AllScopes = []string{ScopeRead, ScopeDraft, ScopeOrganize, ScopeSend}

// ToolScopes maps each tool to the scope it needs. A tool that isn't listed
// can't run.
var ToolScopes = map[string]string{
	"list_folders":    ScopeRead,
	"search_messages": ScopeRead,
	"get_message":     ScopeRead,
	"get_thread":      ScopeRead,
	"get_attachment":  ScopeRead,
	"create_draft":    ScopeDraft,
	"update_draft":    ScopeDraft,
	"set_flags":       ScopeOrganize,
	"move_messages":   ScopeOrganize,
	"trash_messages":  ScopeOrganize,
	"send_message":    ScopeSend,
}

// Mode says what happens when an agent sends.
type Mode string

// Sending modes, from strictest to loosest.
const (
	DraftsOnly Mode = "drafts"
	Approval   Mode = "approval"
	Direct     Mode = "direct"
)

// Modes lists the sending modes from strictest to loosest.
var Modes = []Mode{DraftsOnly, Approval, Direct}

// Sends reports whether agents may use send_message at all.
func (m Mode) Sends() bool { return m == Approval || m == Direct }

// States of a send.
const (
	SendStarted   = "started"   // accepted, not finished
	SendWaiting   = "waiting"   // for the user's approval
	SendSent      = "sent"      // the server took it
	SendFailed    = "failed"    // certainly not sent
	SendUncertain = "uncertain" // may have been sent
	SendRejected  = "rejected"  // by the user
	SendExpired   = "expired"   // nobody approved it in time
	SendCancelled = "cancelled" // the agent's access ended
)

// Largest limits an admin can set.
const (
	MostRecipients = 100
	MostSends      = 1000
)

// Settings is the policy at one level. Fields that are nil come from the level
// above.
type Settings struct {
	Mode          *Mode     `json:"mode,omitempty"`
	Scopes        *[]string `json:"scopes,omitempty"`
	MaxRecipients *int      `json:"max_recipients,omitempty"`
	SendsPerHour  *int      `json:"sends_per_hour,omitempty"`
	// Recipients lists the domains mail may go to. An empty list allows all.
	Recipients *[]string `json:"recipient_domains,omitempty"`
}

// Field names, used for locks.
const (
	FieldMode          = "mode"
	FieldScopes        = "scopes"
	FieldMaxRecipients = "max_recipients"
	FieldSendsPerHour  = "sends_per_hour"
	FieldRecipients    = "recipient_domains"
)

// Fields lists every setting.
var Fields = []string{FieldMode, FieldScopes, FieldMaxRecipients, FieldSendsPerHour, FieldRecipients}

// Global is the policy for everyone. A locked field can't be loosened by a
// domain or mailbox.
type Global struct {
	Settings
	Locked []string `json:"locked,omitempty"`
}

// Effective is the policy that applies to one mailbox.
type Effective struct {
	Mode          Mode
	Scopes        []string
	MaxRecipients int
	SendsPerHour  int
	// Recipients lists allowed recipient domains. Nil allows all; an empty
	// list allows none.
	Recipients []string
}

// Defaults is the policy of a new installation.
func Defaults() Effective {
	return Effective{Mode: DraftsOnly, Scopes: slices.Clone(AllScopes), MaxRecipients: 10, SendsPerHour: 20}
}

// Resolve combines the levels: a mailbox overrides its domain, which overrides
// the global policy, except for locked fields.
func Resolve(g Global, domain, mailbox Settings) Effective {
	e := apply(Defaults(), g.Settings, nil)
	return apply(apply(e, domain, g.Locked), mailbox, g.Locked)
}

func apply(e Effective, s Settings, locked []string) Effective {
	lock := func(f string) bool { return slices.Contains(locked, f) }
	if s.Mode != nil && (!lock(FieldMode) || slices.Index(Modes, *s.Mode) < slices.Index(Modes, e.Mode)) {
		e.Mode = *s.Mode
	}
	if s.Scopes != nil {
		if lock(FieldScopes) {
			e.Scopes = both(e.Scopes, *s.Scopes)
		} else {
			e.Scopes = slices.Clone(*s.Scopes)
		}
	}
	if s.MaxRecipients != nil && (!lock(FieldMaxRecipients) || *s.MaxRecipients < e.MaxRecipients) {
		e.MaxRecipients = *s.MaxRecipients
	}
	if s.SendsPerHour != nil && (!lock(FieldSendsPerHour) || *s.SendsPerHour < e.SendsPerHour) {
		e.SendsPerHour = *s.SendsPerHour
	}
	if s.Recipients != nil {
		var list []string
		if len(*s.Recipients) > 0 {
			list = slices.Clone(*s.Recipients)
		}
		switch {
		case !lock(FieldRecipients) || e.Recipients == nil:
			e.Recipients = list
		case list != nil:
			e.Recipients = both(e.Recipients, list)
		}
	}
	return e
}

// both returns what is in a and b. It is never nil.
func both(a, b []string) []string {
	out := []string{}
	for _, x := range a {
		if slices.Contains(b, x) {
			out = append(out, x)
		}
	}
	return out
}

// Allows reports whether the policy lets agents use a scope.
func (e Effective) Allows(scope string) bool {
	return slices.Contains(e.Scopes, scope) && (scope != ScopeSend || e.Mode.Sends())
}

// Looser reports whether b allows anything that a doesn't.
func Looser(a, b Effective) bool {
	if slices.Index(Modes, b.Mode) > slices.Index(Modes, a.Mode) || b.MaxRecipients > a.MaxRecipients || b.SendsPerHour > a.SendsPerHour {
		return true
	}
	if slices.ContainsFunc(b.Scopes, func(s string) bool { return !slices.Contains(a.Scopes, s) }) {
		return true
	}
	return a.Recipients != nil && (b.Recipients == nil || slices.ContainsFunc(b.Recipients, func(d string) bool { return !slices.Contains(a.Recipients, d) }))
}

// Check validates settings and puts lists in a standard form.
func (s *Settings) Check() error {
	if s.Mode != nil && !slices.Contains(Modes, *s.Mode) {
		return fmt.Errorf("sending mode must be drafts, approval or direct, not %q", *s.Mode)
	}
	if s.Scopes != nil {
		for _, sc := range *s.Scopes {
			if !slices.Contains(AllScopes, sc) {
				return fmt.Errorf("unknown permission %q", sc)
			}
		}
		l := both(AllScopes, *s.Scopes)
		s.Scopes = &l
	}
	if n := s.MaxRecipients; n != nil && (*n < 1 || *n > MostRecipients) {
		return fmt.Errorf("recipients for each message must be between 1 and %d", MostRecipients)
	}
	if n := s.SendsPerHour; n != nil && (*n < 1 || *n > MostSends) {
		return fmt.Errorf("messages in an hour must be between 1 and %d", MostSends)
	}
	if s.Recipients != nil {
		l := []string{}
		for _, d := range *s.Recipients {
			n, err := Domain(d)
			if err != nil {
				return err
			}
			if !slices.Contains(l, n) {
				l = append(l, n)
			}
		}
		slices.Sort(l)
		s.Recipients = &l
	}
	return nil
}

// Empty reports whether nothing is set.
func (s Settings) Empty() bool { return s == Settings{} }

// Domain checks a domain name and returns its standard form.
func Domain(d string) (string, error) {
	n, err := idna.Lookup.ToASCII(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(d), "@")))
	if err != nil || !strings.Contains(n, ".") || len(n) > 253 || strings.ContainsAny(n, "@/*: ") {
		return "", fmt.Errorf("%.100q is not a domain", d)
	}
	return strings.ToLower(n), nil
}

// Policies is every policy, as exported to a file.
type Policies struct {
	Global    Global              `json:"global"`
	Domains   map[string]Settings `json:"domains,omitempty"`
	Mailboxes map[string]Settings `json:"mailboxes,omitempty"`
}

// Check validates a whole set of policies.
func (p *Policies) Check() error {
	if err := p.Global.Check(); err != nil {
		return fmt.Errorf("global: %w", err)
	}
	for _, f := range p.Global.Locked {
		if !slices.Contains(Fields, f) {
			return fmt.Errorf("unknown locked setting %q", f)
		}
	}
	for d, s := range p.Domains {
		if n, err := Domain(d); err != nil || n != d {
			return fmt.Errorf("%q is not a domain in lower case", d)
		}
		if err := s.Check(); err != nil {
			return fmt.Errorf("%s: %w", d, err)
		}
		p.Domains[d] = s
	}
	for m, s := range p.Mailboxes {
		_, d, ok := strings.Cut(m, "@")
		if n, err := Domain(d); !ok || err != nil || n != d || m != strings.ToLower(m) {
			return fmt.Errorf("%q is not a mailbox in lower case", m)
		}
		if err := s.Check(); err != nil {
			return fmt.Errorf("%s: %w", m, err)
		}
		p.Mailboxes[m] = s
	}
	return nil
}

// ErrEmpty is returned for a policy file without content.
var ErrEmpty = errors.New("the file holds no policies")
