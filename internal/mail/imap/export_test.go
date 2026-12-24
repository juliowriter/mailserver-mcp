package imap

import (
	"context"

	goimap "github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"

	"github.com/juliowriter/mailserver-mcp/internal/mail"
)

func (b *Box) flagDeleted(r mail.Ref) error {
	return b.do(context.Background(), false, func(c *imapclient.Client) error {
		if err := openRef(c, r.Folder, r.UIDValidity, true); err != nil {
			return err
		}
		return c.Store(goimap.UIDSetNum(goimap.UID(r.UID)), &goimap.StoreFlags{Op: goimap.StoreFlagsAdd, Silent: true, Flags: []goimap.Flag{goimap.FlagDeleted}}, nil).Close()
	})
}
