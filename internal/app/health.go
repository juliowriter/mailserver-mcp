package app

import (
	"context"
	"sync"
	"time"

	"github.com/juliowriter/mailserver-mcp/internal/admin"
	"github.com/juliowriter/mailserver-mcp/internal/check"
)

// Health tests every mail server, or returns the last result.
func (a *App) Health(ctx context.Context, again bool) admin.Health {
	a.healthMu.Lock()
	defer a.healthMu.Unlock()
	if again || a.health.At.IsZero() {
		ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
		out := make([]admin.ServerHealth, len(a.cfg.Servers))
		var wg sync.WaitGroup
		for i := range a.cfg.Servers {
			wg.Go(func() {
				s := &a.cfg.Servers[i]
				out[i] = admin.ServerHealth{Name: s.IMAPHost, Domains: s.Domains}
				for _, r := range check.Server(ctx, s, nil) {
					out[i].Results = append(out[i].Results, admin.HealthResult{Name: r.Name, Level: string(r.Level), Detail: r.Detail, Fix: r.Fix, Latency: r.Latency, Expires: r.Expires})
				}
			})
		}
		wg.Wait()
		a.health = admin.Health{At: time.Now(), Servers: out}
	}
	h := a.health
	h.Connections = a.pool.Open()
	return h
}
