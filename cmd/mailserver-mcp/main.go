// Command mailserver-mcp connects AI agents to mailboxes on a mail server.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

// version is set at build time.
var version = "dev"

const usage = `mailserver-mcp connects AI agents to mailboxes on your mail server.

Usage: mailserver-mcp <command> [options]

  serve     run the service for a whole mail server
  stdio     serve one mailbox to a local agent; credentials come from the environment
  check     test DNS, TLS, IMAP and SMTP, and explain what is wrong
  servers   list mail servers, or test one
  providers list the mail providers with known settings
  admin     create or recover a dashboard admin
  grants    list or revoke connected agents
  policy    export or import policies as a file
  backup    copy the database while the service runs
  version   show the version

Run "mailserver-mcp <command> -h" for a command's options.
`

type command func(ctx context.Context, args []string) error

var commands = map[string]command{
	"serve": runServe, "stdio": runStdio, "check": runCheck, "servers": runServers, "providers": runProviders, "admin": runAdmin, "grants": runGrants, "policy": runPolicy, "backup": runBackup, "version": runVersion,
}

// errReported means the command already told the user what went wrong.
var errReported = errors.New("failed")

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	run, ok := commands[os.Args[1]]
	if !ok {
		if a := os.Args[1]; a == "-h" || a == "--help" || a == "help" {
			fmt.Print(usage)
			return
		}
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err := run(ctx, os.Args[2:]); err != nil {
		if !errors.Is(err, errReported) {
			fmt.Fprintln(os.Stderr, "error:", err)
		}
		stop()
		os.Exit(1)
	}
}

func runVersion(context.Context, []string) error {
	fmt.Printf("mailserver-mcp %s\nby Julio Rocha, https://github.com/juliowriter/mailserver-mcp\n", version)
	return nil
}
