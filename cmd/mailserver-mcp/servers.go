package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/juliowriter/mailserver-mcp/internal/config"
	"github.com/juliowriter/mailserver-mcp/internal/mail"
	"github.com/juliowriter/mailserver-mcp/internal/providers"
	"github.com/juliowriter/mailserver-mcp/internal/servers"
)

func runProviders(context.Context, []string) error {
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tPROVIDER\tSETTINGS CHECKED\tSOURCE")
	for _, p := range providers.All() {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", p.ID, p.Name, p.VerifiedOn, p.DocsURL)
	}
	return w.Flush()
}

func runServers(ctx context.Context, args []string) error {
	usage := errors.New("usage: mailserver-mcp servers list [-config file] | servers test [-config file] <id>")
	if len(args) == 0 {
		return usage
	}
	f := flag.NewFlagSet("servers "+args[0], flag.ExitOnError)
	path := configFlag(f)
	_ = f.Parse(args[1:])
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	st, err := openStore(ctx, *path)
	if err != nil {
		return err
	}
	defer st.Close()
	reg, err := servers.Open(ctx, cfg.Servers, st)
	if err != nil {
		return err
	}
	switch {
	case args[0] == "list":
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tNAME\tDOMAINS\tSOURCE\tSTATE\tLAST TEST")
		for _, e := range reg.All() {
			state, test := "on", "-"
			if e.Disabled {
				state = "off"
			}
			if !e.TestedAt.IsZero() {
				test = "failed"
				if e.TestOK {
					test = "passed"
				}
				test += " " + e.TestedAt.Format(time.DateTime)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", e.ID, e.Title(), strings.Join(e.Domains, " "), e.Source, state, test)
		}
		return w.Flush()
	case args[0] == "test" && f.NArg() == 1:
		e, ok := reg.Get(f.Arg(0))
		if !ok {
			return errors.New("no mail server with that ID; see: mailserver-mcp servers list")
		}
		var login *mail.Account
		if a, p := strings.TrimSpace(env("EMAIL")), env("PASSWORD"); a != "" && p != "" {
			login = &mail.Account{Address: a, Password: p, Server: e.Server}
		}
		if report(ctx, e.Server, login) {
			return errReported
		}
		return nil
	}
	return usage
}
