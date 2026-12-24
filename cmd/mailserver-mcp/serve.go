package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/juliowriter/mailserver-mcp/internal/app"
	"github.com/juliowriter/mailserver-mcp/internal/config"
	"github.com/juliowriter/mailserver-mcp/internal/store"
)

const defaultConfig = "/etc/mailserver-mcp/config.toml"

func configFlag(f *flag.FlagSet) *string { return f.String("config", defaultConfig, "config file") }

func runServe(ctx context.Context, args []string) error {
	f := flag.NewFlagSet("serve", flag.ExitOnError)
	path := configFlag(f)
	_ = f.Parse(args)
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	a, err := app.New(ctx, cfg, slog.New(slog.NewJSONHandler(os.Stdout, nil)), version)
	if err != nil {
		return err
	}
	return errors.Join(a.Run(ctx), a.Close())
}

// openStore opens the database of an installed gateway. It refuses to create
// one, which would hide a wrong path.
func openStore(ctx context.Context, path string) (*store.Store, error) {
	cfg, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(cfg.DataDir + "/mailserver-mcp.db"); err != nil { //nolint:gosec // the admin names the config file
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("no database in %s; start the service once first", cfg.DataDir)
		}
		return nil, fmt.Errorf("%w (run this command as the service's user)", err)
	}
	return store.Open(ctx, cfg.DataDir)
}

func runGrants(ctx context.Context, args []string) error {
	usage := errors.New("usage: mailserver-mcp grants list [-config file] [-mailbox address] | grants revoke [-config file] <id>")
	if len(args) == 0 {
		return usage
	}
	f := flag.NewFlagSet("grants "+args[0], flag.ExitOnError)
	path, mailbox := configFlag(f), f.String("mailbox", "", "only this mailbox")
	_ = f.Parse(args[1:])
	st, err := openStore(ctx, *path)
	if err != nil {
		return err
	}
	defer st.Close()
	switch {
	case args[0] == "list":
		gs, err := st.Grants(ctx, store.GrantFilter{Mailbox: strings.ToLower(*mailbox), Active: true})
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tMAILBOX\tAGENT\tPERMISSIONS\tLAST USED")
		for _, g := range gs {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", g.ID, g.Mailbox, g.ClientName, strings.Join(g.Scopes, " "), g.UsedAt.Format(time.DateTime))
		}
		return w.Flush()
	case args[0] == "revoke" && f.NArg() == 1:
		ok, err := st.RevokeGrant(ctx, f.Arg(0), "revoked by an admin")
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("no active grant with that ID; see: mailserver-mcp grants list")
		}
		fmt.Println("Access ended.")
		return nil
	}
	return usage
}

func runBackup(ctx context.Context, args []string) error {
	f := flag.NewFlagSet("backup", flag.ExitOnError)
	path := configFlag(f)
	_ = f.Parse(args)
	if f.NArg() != 1 {
		return errors.New("usage: mailserver-mcp backup [-config file] <new file>")
	}
	st, err := openStore(ctx, *path)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := st.Backup(ctx, f.Arg(0)); err != nil {
		return err
	}
	if err := os.Chmod(f.Arg(0), 0o600); err != nil {
		return err
	}
	fmt.Println("Database copied. Back up server.key too, but store it somewhere else.")
	return nil
}
