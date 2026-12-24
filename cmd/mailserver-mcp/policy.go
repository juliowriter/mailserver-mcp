package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/juliowriter/mailserver-mcp/internal/rules"
)

func runPolicy(ctx context.Context, args []string) error {
	usage := errors.New("usage: mailserver-mcp policy export [-config file] > policies.json | policy import [-config file] < policies.json")
	if len(args) == 0 || (args[0] != "export" && args[0] != "import") {
		return usage
	}
	f := flag.NewFlagSet("policy "+args[0], flag.ExitOnError)
	path := configFlag(f)
	_ = f.Parse(args[1:])
	if f.NArg() != 0 {
		return usage
	}
	st, err := openStore(ctx, *path)
	if err != nil {
		return err
	}
	defer st.Close()
	if args[0] == "export" {
		p, err := st.Policies(ctx)
		if err != nil {
			return err
		}
		e := json.NewEncoder(os.Stdout)
		e.SetIndent("", "  ")
		return e.Encode(p)
	}
	b, err := io.ReadAll(io.LimitReader(os.Stdin, 16<<20))
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return rules.ErrEmpty
	}
	var p rules.Policies
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return fmt.Errorf("read policies: %w", err)
	}
	if err := p.Check(); err != nil {
		return err
	}
	if err := st.ReplacePolicies(ctx, &p); err != nil {
		return err
	}
	fmt.Printf("Imported the global policy, %d domains and %d mailboxes. Earlier policies were replaced.\n", len(p.Domains), len(p.Mailboxes))
	return nil
}
