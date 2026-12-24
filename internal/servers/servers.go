// Package servers knows every mail server the gateway may use. Mail code gets
// servers only from here, never from the config file or the database.
package servers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/juliowriter/mailserver-mcp/internal/config"
	"github.com/juliowriter/mailserver-mcp/internal/providers"
	"github.com/juliowriter/mailserver-mcp/internal/store"
	"github.com/juliowriter/mailserver-mcp/internal/vault"
)

// Sources of a server.
const (
	Config    = "config"
	Dashboard = "dashboard"
)

// Entry is a server with what the dashboard shows about it.
type Entry struct {
	*config.Server
	Source   string
	TestedAt time.Time
	TestOK   bool // the last test passed, with the current hosts, ports and TLS
}

// Registry finds the mail server for an address. A server it returned never
// changes: an edit puts a new one in its place.
type Registry struct {
	// Changed runs after every change, before the call that made it returns.
	Changed func(ctx context.Context) error

	now    atomic.Pointer[snapshot]
	config []Entry
	store  *store.Store
	mu     sync.Mutex // one change at a time
}

type snapshot struct {
	all     []Entry
	domains map[string]*config.Server // "*" holds the rest
}

// New returns a registry of the servers in a config file.
func New(list []config.Server) *Registry {
	r := &Registry{config: fromConfig(list)}
	n, _ := build(r.config)
	r.now.Store(n)
	return r
}

// Open returns a registry of the servers in a config file and those added in
// the dashboard. It fails when both claim a domain.
func Open(ctx context.Context, list []config.Server, st *store.Store) (*Registry, error) {
	r := New(list)
	r.store = st
	return r, r.load(ctx)
}

func (r *Registry) load(ctx context.Context) error {
	rows, err := r.store.MailServers(ctx)
	if err != nil {
		return err
	}
	all := slices.Clone(r.config)
	for _, m := range rows {
		s := &config.Server{}
		if err := json.Unmarshal([]byte(m.Settings), s); err != nil {
			return fmt.Errorf("mail server %s: %w", m.ID, err)
		}
		if err := s.Validate(); err != nil {
			return fmt.Errorf("mail server %s: %w", m.ID, err)
		}
		s.ID, s.Disabled = m.ID, !m.Enabled
		all = append(all, Entry{Server: s, Source: Dashboard, TestedAt: m.TestedAt, TestOK: m.TestOK})
	}
	n, err := build(all)
	if err == nil {
		r.now.Store(n)
	}
	return err
}

// fromConfig copies servers, so that later changes to list have no effect.
func fromConfig(list []config.Server) []Entry {
	var out []Entry
	for _, s := range list {
		s.Domains, s.Addresses = slices.Clone(s.Domains), slices.Clone(s.Addresses)
		if len(s.Domains) > 0 {
			s.ID = "config:" + s.Domains[0]
		}
		out = append(out, Entry{Server: &s, Source: Config})
	}
	return out
}

func build(all []Entry) (*snapshot, error) {
	n := &snapshot{all: all, domains: map[string]*config.Server{}}
	for _, s := range all {
		for _, d := range s.Domains {
			if other := n.domains[d]; other != nil {
				return n, fmt.Errorf("two mail servers hold the domain %s: %q (%s) and %q (%s). Remove it from one of them; one from the config file can be removed there", d, other.Title(), other.ID, s.Title(), s.ID)
			}
			n.domains[d] = s.Server
		}
	}
	return n, nil
}

// Holder returns the server that holds a domain. An exact domain wins over
// "*".
func (r *Registry) Holder(domain string) (*config.Server, bool) {
	n := r.now.Load()
	s, ok := n.domains[strings.ToLower(domain)]
	if !ok {
		s, ok = n.domains["*"]
	}
	return s, ok
}

// For returns the server an address may use. The server can be disabled.
func (r *Registry) For(address string) (*config.Server, bool) {
	at := strings.LastIndexByte(address, '@')
	if at < 1 || at == len(address)-1 {
		return nil, false
	}
	s, ok := r.Holder(address[at+1:])
	if !ok || !s.Admits(address) {
		return nil, false
	}
	return s, true
}

// All lists the servers. Don't change them.
func (r *Registry) All() []Entry { return r.now.Load().all }

// Get returns a server by ID.
func (r *Registry) Get(id string) (Entry, bool) {
	all := r.All()
	i := slices.IndexFunc(all, func(e Entry) bool { return e.ID == id })
	if i < 0 {
		return Entry{}, false
	}
	return all[i], true
}

// Problem is a refusal with text for the admin.
type Problem string

func (p Problem) Error() string { return string(p) }

// Check validates settings for a dashboard server without saving them. id is
// empty for a new one.
func (r *Registry) Check(id string, s *config.Server) error {
	if len(s.Domains) == 0 {
		return Problem("Enter at least one domain.")
	}
	if slices.Contains(s.Domains, "*") {
		return Problem("List the domains by name. Only the config file can use *.")
	}
	s.CAFile = ""
	if err := s.Validate(); err != nil {
		return Problem("Check the form: " + err.Error() + ".")
	}
	seen := map[string]bool{}
	n := r.now.Load()
	for _, d := range s.Domains {
		if seen[d] {
			return Problem(d + " is listed twice.")
		}
		seen[d] = true
		if other := n.domains[d]; other != nil && other.ID != id {
			return Problem(d + " already belongs to " + other.Title() + ".")
		}
		if providers.Public(d) && s.AccessMode != config.AccessListed {
			return Problem("Anyone can open a mailbox at " + d + ", so list the addresses that may sign in.")
		}
	}
	return nil
}

var errMissing = Problem("This mail server can't be changed here, or it no longer exists.")

func (r *Registry) change(ctx context.Context, fn func() error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.store == nil {
		return errMissing
	}
	if err := fn(); err != nil {
		return err
	}
	if err := r.load(ctx); err != nil {
		return err
	}
	if r.Changed != nil {
		return r.Changed(ctx)
	}
	return nil
}

func (r *Registry) put(ctx context.Context, e Entry) error {
	b, err := json.Marshal(e.Server)
	if err != nil {
		return err
	}
	err = r.store.SaveMailServer(ctx, store.MailServer{ID: e.ID, Settings: string(b), Enabled: !e.Disabled, TestedAt: e.TestedAt, TestOK: e.TestOK}, e.Domains)
	if errors.Is(err, store.ErrTaken) {
		return Problem("Another mail server already holds one of these domains.")
	}
	return err
}

// mine returns a copy of a dashboard server that may be changed.
func (r *Registry) mine(id string) (Entry, error) {
	e, ok := r.Get(id)
	if !ok || e.Source != Dashboard {
		return Entry{}, errMissing
	}
	c := *e.Server
	e.Server = &c
	return e, nil
}

// Save adds a server, or replaces one when id is set, and returns its ID. New
// servers start switched off, and new hosts, ports or TLS modes switch a
// server off, until a test passes.
func (r *Registry) Save(ctx context.Context, id string, s config.Server) (string, error) {
	err := r.change(ctx, func() error {
		if err := r.Check(id, &s); err != nil {
			return err
		}
		e := Entry{Server: &s, Source: Dashboard}
		s.ID, s.Disabled = id, true
		if id == "" {
			s.ID = vault.NewToken("s_")[:14]
		} else {
			old, err := r.mine(id)
			if err != nil {
				return err
			}
			if old.Fingerprint() == s.Fingerprint() {
				s.Disabled, e.TestedAt, e.TestOK = old.Disabled, old.TestedAt, old.TestOK
			}
		}
		return r.put(ctx, e)
	})
	return s.ID, err
}

// Tested records a test. It counts only if the server still has the hosts,
// ports and TLS modes that were tested.
func (r *Registry) Tested(ctx context.Context, id, fingerprint string, ok bool) error {
	return r.change(ctx, func() error {
		e, err := r.mine(id)
		if err != nil {
			return err
		}
		if e.Fingerprint() != fingerprint {
			return Problem("The server was changed during the test. Test it again.")
		}
		e.TestedAt, e.TestOK = r.store.Now(), ok
		return r.put(ctx, e)
	})
}

// Enable switches a server on or off. On needs a passed test.
func (r *Registry) Enable(ctx context.Context, id string, on bool) error {
	return r.change(ctx, func() error {
		e, err := r.mine(id)
		if err != nil {
			return err
		}
		if on && !e.TestOK {
			return Problem("Test the connection first. A server can be switched on once a test passes.")
		}
		e.Disabled = !on
		return r.put(ctx, e)
	})
}

// Delete removes a server.
func (r *Registry) Delete(ctx context.Context, id string) error {
	return r.change(ctx, func() error {
		if _, err := r.mine(id); err != nil {
			return err
		}
		return r.store.DeleteMailServer(ctx, id)
	})
}
