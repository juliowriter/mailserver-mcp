// Package servers knows every mail server the gateway may use. Mail code gets
// servers only from here, never from the config file or the database.
package servers

import (
	"slices"
	"strings"
	"sync/atomic"

	"github.com/juliowriter/mailserver-mcp/internal/config"
)

// Registry finds the mail server for an address. A server it returned never
// changes: an edit puts a new one in its place.
type Registry struct {
	now atomic.Pointer[snapshot]
}

type snapshot struct {
	all     []*config.Server
	domains map[string]*config.Server // "*" holds the rest
}

// New returns a registry of the servers in a config file.
func New(list []config.Server) *Registry {
	r := &Registry{}
	r.now.Store(build(fromConfig(list)))
	return r
}

// fromConfig copies servers, so that later changes to list have no effect.
func fromConfig(list []config.Server) []*config.Server {
	var out []*config.Server
	for _, s := range list {
		s.Domains, s.Addresses = slices.Clone(s.Domains), slices.Clone(s.Addresses)
		if len(s.Domains) > 0 {
			s.ID = "config:" + s.Domains[0]
		}
		out = append(out, &s)
	}
	return out
}

func build(all []*config.Server) *snapshot {
	n := &snapshot{all: all, domains: map[string]*config.Server{}}
	for _, s := range all {
		for _, d := range s.Domains {
			n.domains[d] = s
		}
	}
	return n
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
func (r *Registry) All() []*config.Server { return r.now.Load().all }
