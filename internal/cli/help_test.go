package cli

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// Every top-level command is in a help group with a one-line summary, and
// every indexed command exists, so a new command cannot land unlisted.
func TestHelpIndexCoversEveryCommand(t *testing.T) {
	root := New(io.Discard, io.Discard)
	indexed := map[string]bool{}
	for _, e := range helpIndex {
		indexed[e.name] = true
		if n := len(e.short); n > 60 {
			t.Errorf("%s: summary of %d characters; keep it to one short line", e.name, n)
		}
	}
	seen := map[string]bool{}
	for _, c := range root.Commands() {
		seen[c.Name()] = true
		if c.Hidden {
			continue
		}
		if !indexed[c.Name()] {
			t.Errorf("command %q is not in helpIndex", c.Name())
		}
		if c.GroupID == "" {
			t.Errorf("command %q has no help group", c.Name())
		}
	}
	for name := range indexed {
		if !seen[name] {
			t.Errorf("helpIndex lists %q, which is not a command", name)
		}
	}
}

// The root help says what K8G is, where to start, lists the groups, and
// fits the width it was given; without color it carries no escapes.
func TestRootHelp(t *testing.T) {
	root := New(io.Discard, io.Discard)
	text := renderHelp(root, tui.Caps{Unicode: true}, 100)
	for _, want := range []string{rootSummary, "Start here", "k8g doctor", "Diagnose", "Setup", "Flags: Cluster access", "k8g <command> --help"} {
		if !strings.Contains(text, want) {
			t.Fatalf("root help lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "\x1b") {
		t.Fatal("help without color carries escapes")
	}
	for _, l := range strings.Split(text, "\n") {
		if n := ansi.StringWidth(l); n > 100 {
			t.Errorf("root help line of %d columns: %q", n, l)
		}
	}
	colored := renderHelp(root, tui.Caps{Color: true, Unicode: true}, 100)
	if !strings.Contains(colored, "\x1b[") {
		t.Fatal("help with color has no color")
	}
}

// A subcommand's help keeps its full description, names the global flags
// in one line instead of repeating them, and is what --help prints.
func TestSubcommandHelp(t *testing.T) {
	var out bytes.Buffer
	if code := Execute(t.Context(), []string{"scan", "--help"}, &out, io.Discard); code != 0 {
		t.Fatalf("exit %d", code)
	}
	text := out.String()
	for _, want := range []string{"k8g scan", "Usage", "Flags", "Global flags", "--context", "'k8g --help' explains them all"} {
		if !strings.Contains(text, want) {
			t.Fatalf("scan help lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "--include-trivy-reports") {
		t.Fatal("a subcommand's help repeats the global flags")
	}
}

// Flags a parent shares with its subcommands appear on the subcommand's
// help and on the parent's own.
func TestHelpShowsFlagsSharedByAParent(t *testing.T) {
	root := New(io.Discard, io.Discard)
	for _, path := range [][]string{{"ranking", "status"}, {"ranking"}} {
		c, _, err := root.Find(path)
		if err != nil {
			t.Fatal(err)
		}
		if text := renderHelp(c, tui.Caps{}, 100); !strings.Contains(text, "--db") {
			t.Fatalf("%v help lacks the shared --db flag:\n%s", path, text)
		}
	}
}
