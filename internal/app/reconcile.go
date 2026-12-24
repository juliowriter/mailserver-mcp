package app

import (
	"context"
	"errors"

	"github.com/juliowriter/mailserver-mcp/internal/portal"
)

// reconcile ends every grant and portal session whose mailbox may no longer
// sign in, or whose password was given for another mail server. It runs at
// start and after each change to the servers, so it covers new hosts, moved
// domains, narrower access and removed servers alike.
func (a *App) reconcile(ctx context.Context) error {
	saved, err := a.Store.StoredPasswords(ctx)
	if err != nil {
		return err
	}
	ended := 0
	for _, s := range saved {
		if srv, ok := a.servers.For(s.Mailbox); ok && srv.Fingerprint() == s.Server {
			if srv.Disabled { // keep the grant, close what is open
				a.pool.CloseKey(key(s.Grant, s.Session))
			}
			continue
		}
		ended++
		if s.Grant != "" {
			err = errors.Join(err, a.OAuth.End(ctx, s.Grant, "mail server changed"))
			continue
		}
		err = errors.Join(err, a.Store.EndPortalSession(ctx, s.Session))
		a.pool.CloseKey(portal.SessionKey(s.Session))
	}
	if ended > 0 {
		a.log.InfoContext(ctx, "ended access after a mail server change", "count", ended)
	}
	return err
}

func key(grant string, session []byte) string {
	if grant != "" {
		return grant
	}
	return portal.SessionKey(session)
}
