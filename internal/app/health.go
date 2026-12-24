package app

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/juliowriter/mailserver-mcp/internal/admin"
	"github.com/juliowriter/mailserver-mcp/internal/check"
	"github.com/juliowriter/mailserver-mcp/internal/config"
	"github.com/juliowriter/mailserver-mcp/internal/mail"
	"github.com/juliowriter/mailserver-mcp/internal/servers"
)

// Health tests every mail server, or returns the last result.
func (a *App) Health(ctx context.Context, again bool) admin.Health {
	a.healthMu.Lock()
	defer a.healthMu.Unlock()
	if a.healthOld.Swap(false) || again || time.Since(a.health.At) > 5*time.Minute {
		ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
		all := slices.DeleteFunc(slices.Clone(a.servers.All()), func(s servers.Entry) bool { return s.Disabled })
		out := make([]admin.ServerHealth, len(all))
		var wg sync.WaitGroup
		for i, s := range all {
			wg.Go(func() {
				out[i] = admin.ServerHealth{Name: s.Title(), Domains: s.Domains}
				out[i].Results = results(check.Server(ctx, s.Server, nil))
			})
		}
		wg.Wait()
		a.health = admin.Health{At: time.Now(), Servers: out}
	}
	h := a.health
	h.Connections = a.pool.Open()
	return h
}

func results(in []check.Result) []admin.HealthResult {
	var out []admin.HealthResult
	for _, r := range in {
		out = append(out, admin.HealthResult{Name: r.Name, Level: string(r.Level), Detail: r.Detail, Fix: r.Fix, Latency: r.Latency, Expires: r.Expires})
	}
	return out
}

// testServer tries a server for the dashboard, and a login if address isn't
// empty.
func testServer(ctx context.Context, s *config.Server, address, password string) []admin.HealthResult {
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	var acct *mail.Account
	if address != "" {
		acct = &mail.Account{Address: address, Password: password, Server: s}
	}
	out := results(check.Server(ctx, s, acct))
	for _, h := range slices.Compact([]string{s.IMAPHost, s.SMTPHost}) {
		ips, _ := net.DefaultResolver.LookupNetIP(ctx, "ip", h)
		if slices.ContainsFunc(ips, func(a netip.Addr) bool { a = a.Unmap(); return !a.IsGlobalUnicast() || a.IsPrivate() }) {
			out = append(out, admin.HealthResult{Name: "Address of " + h, Level: string(check.Warn), Detail: "this is a private address",
				Fix: "That is right for a mail server on this machine or in your own network. For a mail provider it is wrong: check the host name."})
		}
	}
	return out
}
