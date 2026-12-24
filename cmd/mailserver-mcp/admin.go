package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/juliowriter/mailserver-mcp/internal/admin"
	"github.com/juliowriter/mailserver-mcp/internal/config"
	"github.com/juliowriter/mailserver-mcp/internal/store"
)

func runAdmin(ctx context.Context, args []string) error {
	usage := errors.New("usage: mailserver-mcp admin create [-config file] [-role owner|domain|viewer] [-domains example.com,example.org] <name>")
	if len(args) == 0 || args[0] != "create" {
		return usage
	}
	f := flag.NewFlagSet("admin create", flag.ExitOnError)
	path := configFlag(f)
	role, domains := f.String("role", store.RoleOwner, "owner, domain or viewer"), f.String("domains", "", "for a domain admin, separated by commas")
	_ = f.Parse(args[1:])
	if f.NArg() == 0 {
		return usage
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	st, err := openStore(ctx, *path)
	if err != nil {
		return err
	}
	defer st.Close()
	list := strings.FieldsFunc(*domains, func(r rune) bool { return r == ',' || r == ' ' })
	a, token, link, err := admin.NewInvite(cfg.AdminURL, strings.Join(f.Args(), " "), *role, list)
	if err != nil {
		return err
	}
	action := "created admin"
	old, err := st.Admin(ctx, a.Name)
	if err == nil {
		action, a = "recovered admin", *old
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if err := st.InviteAdmin(ctx, a, token, time.Now().Add(admin.InviteLife)); err != nil {
		return err
	}
	if err := st.LogChange(ctx, store.Change{Admin: "command line", Action: action, Target: a.Name, Detail: a.Role}); err != nil {
		return err
	}
	fmt.Printf("Open this link within 15 minutes to create a passkey for %s (%s):\n\n  %s\n\nIt works once. An existing passkey of this account stops working when the new one is created.\n", a.Name, a.Role, link)
	return nil
}
