package admin

import (
	"os/exec"
	"strings"
	"testing"
)

// The dashboard must have no path to a mailbox, not even an indirect one.
func TestNoImportOfMail(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Skip("go command not available")
	}
	for _, p := range strings.Fields(string(out)) {
		if strings.Contains(p, "mailserver-mcp/internal/mail") || strings.Contains(p, "emersion/") {
			t.Errorf("the dashboard imports %s", p)
		}
	}
}

func TestCell(t *testing.T) {
	for in, want := range map[string]string{"=1+1": "'=1+1", "@x": "'@x", "a@b.c": "a@b.c", "": ""} {
		if got := cell(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}
