package app

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/juliowriter/mailserver-mcp/internal/admin"
	"github.com/juliowriter/mailserver-mcp/internal/check"
	"github.com/juliowriter/mailserver-mcp/internal/servers"
)

// Health tests every mail server, or returns the last result.
func (a *App) Health(ctx context.Context, again bool) admin.Health {
	a.healthMu.Lock()
	defer a.healthMu.Unlock()
	if again || time.Since(a.health.At) > 5*time.Minute {
		ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
		all := slices.DeleteFunc(slices.Clone(a.servers.All()), func(s servers.Entry) bool { return s.Disabled })
		out := make([]admin.ServerHealth, len(all))
		var wg sync.WaitGroup
		for i, s := range all {
			wg.Go(func() {
				out[i] = admin.ServerHealth{Name: s.Title(), Domains: s.Domains}
				for _, r := range check.Server(ctx, s.Server, nil) {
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
