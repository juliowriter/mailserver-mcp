// Command mailserver-mcp connects AI agents to mailboxes on a mail server.
package main

import (
	"fmt"
	"os"
)

var version = "dev"

func main() {
	if len(os.Args) == 2 && os.Args[1] == "version" {
		fmt.Printf("mailserver-mcp %s\nby Julio Rocha, https://github.com/juliowriter/mailserver-mcp\n", version)
		return
	}
	fmt.Fprintln(os.Stderr, "usage: mailserver-mcp version")
	os.Exit(2)
}
