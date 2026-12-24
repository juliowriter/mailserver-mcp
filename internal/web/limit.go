package web

import (
	"net/netip"
	"sync"
	"time"
)

// Limiter counts events for each key in a sliding window.
type Limiter struct {
	Max    int
	Window time.Duration

	mu   sync.Mutex
	hits map[string][]time.Time
	last time.Time
}

// Take counts one event, or returns false when the limit is reached.
func (l *Limiter) Take(key string) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.hits == nil {
		l.hits = map[string][]time.Time{}
	}
	if now.Sub(l.last) > l.Window {
		for k, h := range l.hits {
			if now.Sub(h[len(h)-1]) > l.Window {
				delete(l.hits, k)
			}
		}
		l.last = now
	}
	h := l.hits[key]
	for len(h) > 0 && now.Sub(h[0]) > l.Window {
		h = h[1:]
	}
	if len(h) >= l.Max {
		l.hits[key] = h
		return false
	}
	l.hits[key] = append(h, now)
	return true
}

// Undo removes the latest event of a key.
func (l *Limiter) Undo(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if h := l.hits[key]; len(h) > 1 {
		l.hits[key] = h[:len(h)-1]
	} else {
		delete(l.hits, key)
	}
}

// Reset forgets a key.
func (l *Limiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.hits, key)
}

// IPKey groups an address the way networks hand them out: one IPv6 customer
// usually has a whole /64.
func IPKey(a netip.Addr) string {
	if a.Is6() && !a.Is4In6() {
		if p, err := a.Prefix(64); err == nil {
			return p.String()
		}
	}
	return a.String()
}
