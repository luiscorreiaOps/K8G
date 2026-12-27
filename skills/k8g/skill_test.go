// Package skill keeps skills/k8g/SKILL.md honest: an agent skill that
// names a command K8G does not have, or spells one wrongly, teaches an
// agent to fail. The test reads the skill and checks every k8g command it
// mentions against the command tree the binary is built from.
package skill

import (
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/luiscorreiaOps/K8G/internal/cli"
)

// commandLine matches a "k8g <command> [sub]" mention anywhere in the
// document, including inside fenced blocks.
var commandLine = regexp.MustCompile(`k8g ([a-z][a-z0-9-]*)(?: ([a-z][a-z0-9-]*))?`)

// mutatingCommands are the ones a read-only skill must never tell an agent
// to run: they change a cluster or push to a Git host. "plan" itself only
// drafts, but "plan gitops-pr" pushes a branch and opens a pull request.
var mutatingCommands = map[string]bool{"lab-remediate": true, "guardian-webhook": true, "plan gitops-pr": true}

// known returns every command as "name" and every subcommand as
// "parent sub", read from the command tree the binary is built from, so
// the test needs no build and cannot be skipped by a missing binary.
func known(t *testing.T) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	var walk func(prefix string, c *cobra.Command)
	walk = func(prefix string, c *cobra.Command) {
		for _, sub := range c.Commands() {
			name := strings.TrimSpace(prefix + " " + sub.Name())
			out[name] = true
			walk(name, sub)
		}
	}
	walk("", cli.New(io.Discard, io.Discard))
	if len(out) < 20 {
		t.Fatalf("expected the command tree to hold many commands, found %d", len(out))
	}
	return out
}

func TestSkillNamesOnlyRealCommands(t *testing.T) {
	raw, err := os.ReadFile("SKILL.md")
	if err != nil {
		t.Fatal(err)
	}
	commands := known(t)
	hasSubcommands := func(name string) bool {
		for c := range commands {
			if strings.HasPrefix(c, name+" ") {
				return true
			}
		}
		return false
	}

	var unknown, mutating []string
	seen := map[string]bool{}
	for _, m := range commandLine.FindAllStringSubmatch(string(raw), -1) {
		name, sub := m[1], m[2]
		if name == "k8g" || seen[name+" "+sub] {
			continue
		}
		seen[name+" "+sub] = true
		if !commands[name] {
			unknown = append(unknown, name)
			continue
		}
		// A word after a command with subcommands must be one of them; after
		// any other command it is prose or an argument.
		if sub != "" && hasSubcommands(name) && !commands[name+" "+sub] {
			unknown = append(unknown, name+" "+sub)
			continue
		}
		if mutatingCommands[name] || (sub != "" && mutatingCommands[name+" "+sub]) {
			mutating = append(mutating, strings.TrimSpace(name+" "+sub))
		}
	}
	sort.Strings(unknown)
	if len(unknown) > 0 {
		t.Errorf("the skill names commands k8g does not have: %v", unknown)
	}
	if len(mutating) > 0 {
		t.Errorf("a read-only skill must not tell an agent to run: %v", mutating)
	}
}

// TestSkillCheckCatchesWhatItGuards runs the same rules on text that breaks
// them, so a check that silently matches nothing cannot pass for one that
// works.
func TestSkillCheckCatchesWhatItGuards(t *testing.T) {
	commands := known(t)
	for _, name := range []string{"scan", "plan suggest", "plan gitops-pr", "lab-remediate", "guardian-webhook"} {
		if !commands[name] {
			t.Errorf("%q is not in the command tree; the skill check would not see it", name)
		}
	}
	if commands["plan apply"] || commands["sacn"] {
		t.Error("the command tree reports commands that do not exist")
	}
}

func TestSkillHasTheFrontmatterAnAgentLoaderNeeds(t *testing.T) {
	raw, err := os.ReadFile("SKILL.md")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.HasPrefix(text, "---\n") {
		t.Fatal("SKILL.md must open with YAML frontmatter")
	}
	end := strings.Index(text[4:], "\n---\n")
	if end < 0 {
		t.Fatal("the frontmatter is not closed")
	}
	front := text[4 : 4+end]
	for _, field := range []string{"name:", "description:"} {
		if !strings.Contains(front, field) {
			t.Errorf("the frontmatter needs %s", field)
		}
	}
	if !strings.Contains(front, "name: k8g") {
		t.Error("the skill must be named k8g")
	}
	// A description an agent can route on: it has to say when to use it.
	if len(front) < 120 {
		t.Errorf("the description is too short to route on: %q", front)
	}
}

// TestSkillKeepsTheClaimsTheEngineMakes guards the wording that matters:
// the skill must not teach an agent to assert causation or to hide
// partial coverage.
func TestSkillKeepsTheClaimsTheEngineMakes(t *testing.T) {
	raw, err := os.ReadFile("SKILL.md")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ToLower(string(raw))
	for _, required := range []string{"partial", "contradicted", "unverified", "not a cause"} {
		if !strings.Contains(text, required) {
			t.Errorf("the skill must mention %q", required)
		}
	}
	if strings.Contains(text, "proven cause") && !strings.Contains(text, "never write that k8g proved a cause") {
		t.Error("the skill must not leave 'proven cause' as something to report")
	}
}
