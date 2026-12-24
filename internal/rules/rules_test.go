package rules

import (
	"slices"
	"testing"
)

func p[T any](v T) *T { return &v }

func TestResolveOrder(t *testing.T) {
	g := Global{Settings: Settings{Mode: p(Approval), SendsPerHour: p(50)}}
	e := Resolve(g, Settings{Mode: p(DraftsOnly), SendsPerHour: p(5)}, Settings{Mode: p(Direct)})
	if e.Mode != Direct || e.SendsPerHour != 5 || e.MaxRecipients != 10 {
		t.Errorf("%+v", e)
	}
	if d := Resolve(Global{}, Settings{}, Settings{}); d.Mode != DraftsOnly || d.Allows(ScopeSend) || !d.Allows(ScopeRead) {
		t.Errorf("defaults: %+v", d)
	}
}

// A locked field can be tightened below, never loosened.
func TestLocks(t *testing.T) {
	g := Global{Settings: Settings{Mode: p(Approval), Scopes: p([]string{ScopeRead, ScopeDraft}), MaxRecipients: p(5), SendsPerHour: p(5), Recipients: p([]string{"a.com", "b.com"})}, Locked: Fields}
	loose := Settings{Mode: p(Direct), Scopes: p(AllScopes), MaxRecipients: p(50), SendsPerHour: p(50), Recipients: p([]string{})}
	base := Resolve(g, Settings{}, Settings{})
	for _, e := range []Effective{Resolve(g, loose, Settings{}), Resolve(g, Settings{}, loose), Resolve(g, loose, loose)} {
		if Looser(base, e) {
			t.Errorf("a lock was loosened: %+v", e)
		}
	}
	tight := Resolve(g, Settings{Mode: p(DraftsOnly), Recipients: p([]string{"b.com", "c.com"})}, Settings{})
	if tight.Mode != DraftsOnly || !slices.Equal(tight.Recipients, []string{"b.com"}) {
		t.Errorf("tightening: %+v", tight)
	}
	// No common domain must mean nobody, not everybody.
	if none := Resolve(g, Settings{Recipients: p([]string{"z.com"})}, loose); none.Recipients == nil || len(none.Recipients) != 0 {
		t.Errorf("no common domain: %#v", none.Recipients)
	}
}

func TestLooser(t *testing.T) {
	a := Defaults()
	a.Recipients = []string{"a.com"}
	for name, f := range map[string]func(*Effective){
		"mode": func(e *Effective) { e.Mode = Approval }, "limit": func(e *Effective) { e.SendsPerHour++ }, "people": func(e *Effective) { e.MaxRecipients++ },
		"all domains": func(e *Effective) { e.Recipients = nil }, "more domains": func(e *Effective) { e.Recipients = []string{"a.com", "b.com"} },
	} {
		b := a
		f(&b)
		if !Looser(a, b) || Looser(b, a) {
			t.Errorf("%s", name)
		}
	}
}

func TestCheck(t *testing.T) {
	for _, s := range []Settings{{Mode: p(Mode("yolo"))}, {Scopes: p([]string{"mail.delete"})}, {MaxRecipients: p(0)}, {SendsPerHour: p(-1)}, {Recipients: p([]string{"*"})}, {Recipients: p([]string{"no dots"})}} {
		if s.Check() == nil {
			t.Errorf("%+v accepted", s)
		}
	}
	s := Settings{Recipients: p([]string{" B.com", "@a.com", "b.com"})}
	if err := s.Check(); err != nil || !slices.Equal(*s.Recipients, []string{"a.com", "b.com"}) {
		t.Error(err, s.Recipients)
	}
}

func TestPoliciesCheck(t *testing.T) {
	good := func() Policies {
		return Policies{Global: Global{Locked: []string{Fields[0]}}, Domains: map[string]Settings{"example.com": {}}, Mailboxes: map[string]Settings{"a@example.com": {}}}
	}
	ok := good()
	if err := ok.Check(); err != nil {
		t.Fatal(err)
	}
	bad := Settings{Mode: p(Mode("anything"))}
	for name, change := range map[string]func(*Policies){
		"global mode":     func(x *Policies) { x.Global.Settings = bad },
		"unknown lock":    func(x *Policies) { x.Global.Locked = []string{"nothing"} },
		"domain mode":     func(x *Policies) { x.Domains["example.com"] = bad },
		"domain in caps":  func(x *Policies) { x.Domains["Example.org"] = Settings{} },
		"mailbox mode":    func(x *Policies) { x.Mailboxes["a@example.com"] = bad },
		"mailbox in caps": func(x *Policies) { x.Mailboxes["B@example.com"] = Settings{} },
		"not a mailbox":   func(x *Policies) { x.Mailboxes["example.com"] = Settings{} },
	} {
		x := good()
		change(&x)
		if x.Check() == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
