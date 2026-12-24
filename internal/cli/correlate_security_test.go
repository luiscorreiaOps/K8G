// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package cli

import (
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/sre/correlate/fixture"
)

// Names with terminal escapes, bidi overrides and instruction-like text
// print sanitized in every format of select and correlate.
func TestSelectAndCorrelateSanitizeHostileNames(t *testing.T) {
	file := shopFile(t, fixture.Options{Pods: 30, Failing: 5, Hostile: true})
	for _, args := range [][]string{
		{"select", "--file", file, "--status", "failing", "--compare"},
		{"select", "--file", file, "--status", "failing", "-o", "yaml"},
		{"correlate", "--file", file, "--status", "failing", "--with", "node/node-3"},
		{"correlate", "--file", file, "--status", "failing", "--with", "secret/" + fixture.Secret, "-o", "json"},
	} {
		out, stderr, code := runCLI(t, args...)
		if code != 0 {
			t.Fatalf("%v: %d %s", args, code, stderr)
		}
		for _, bad := range []string{"\x1b[2J", "\x1b[31m", "\u202e", "\x07"} {
			if strings.Contains(out, bad) {
				t.Fatalf("%v prints %q", args, bad)
			}
		}
	}
}
