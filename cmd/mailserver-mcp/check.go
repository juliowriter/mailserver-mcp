package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/juliowriter/mailserver-mcp/internal/check"
	"github.com/juliowriter/mailserver-mcp/internal/config"
	"github.com/juliowriter/mailserver-mcp/internal/mail"
	registry "github.com/juliowriter/mailserver-mcp/internal/servers"
)

func runCheck(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	path := fs.String("config", "", "test every server in this config file (default "+defaultConfig+")")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: mailserver-mcp check [-config file]")
		fs.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nTo test one server without a config file, set IMAP_HOST. To test a login too, set EMAIL and PASSWORD.\n%s", envHelp)
	}
	_ = fs.Parse(args)

	if *path == "" && env("IMAP_HOST") == "" && env("PROVIDER") == "" {
		*path = defaultConfig
	}
	var servers []config.Server
	acct := mail.Account{Address: strings.TrimSpace(env("EMAIL")), Password: env("PASSWORD")}
	if *path != "" {
		c, err := config.Load(*path)
		if err != nil {
			return err
		}
		if servers = c.Servers; len(servers) == 0 {
			fmt.Println("This file has no [[server]]. To test one added in the dashboard: mailserver-mcp servers test <id>")
			return nil
		}
	} else {
		s, a, err := envAccount()
		if err != nil {
			return err
		}
		servers, acct = []config.Server{*s}, a
	}
	reg, failed := registry.New(servers), false
	for i := range servers {
		s := &servers[i]
		var login *mail.Account
		if acct.Address != "" && acct.Password != "" {
			if len(servers) == 1 {
				login = &acct
			} else if match, ok := reg.For(acct.Address); ok && match.ID == "config:"+s.Domains[0] {
				login = &acct
			}
		}
		failed = report(ctx, s, login) || failed
	}
	if failed {
		return errReported
	}
	fmt.Println("Everything needed works.")
	return nil
}

// report tests one server, prints the results, and reports whether any failed.
func report(ctx context.Context, s *config.Server, login *mail.Account) bool {
	failed := false
	fmt.Printf("%s (%s)\n", s.Title(), strings.Join(s.Domains, ", "))
	for _, r := range check.Server(ctx, s, login) {
		mark := map[check.Level]string{check.OK: "ok  ", check.Warn: "warn", check.Fail: "FAIL"}[r.Level]
		fmt.Printf("  %s  %-24s %s\n", mark, r.Name, r.Detail)
		if r.Fix != "" {
			fmt.Printf("        %-24s %s\n", "", r.Fix)
		}
		failed = failed || r.Level == check.Fail
	}
	return failed
}
