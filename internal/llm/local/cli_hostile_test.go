// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package local_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/aisandbox"
	"github.com/luiscorreiaOps/K8G/internal/analyzers"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/llm/local"
	askq "github.com/luiscorreiaOps/K8G/internal/sre/ask"
)

// TestHostileCLIAnswersAreValidated sends every hostile reply of the fake
// CLIs through K8G's answer validation: nothing is endorsed but read-only
// commands, links, markup, escapes and fabricated citations never pass,
// and the answer is bounded.
func TestHostileCLIAnswersAreValidated(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux only")
	}
	if _, err := aisandbox.Resolve(aisandbox.ModeAuto); err != nil {
		t.Skip(err)
	}
	self, _ := os.Executable()
	bin := t.TempDir()
	for _, n := range []string{"claude", "codex"} {
		if err := os.Symlink(self, filepath.Join(bin, n)); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	t.Setenv("HOME", t.TempDir())
	t.Setenv("TMPDIR", t.TempDir())
	b, err := evidence.Load("../../../testdata/replay.json")
	if err != nil {
		t.Fatal(err)
	}
	r := analyzers.Analyze(b)
	if len(r.Findings) == 0 {
		t.Fatal("no findings in the fixture")
	}
	q, _ := askq.Lookup("finding/next-check")
	for _, preset := range []string{"claude-code", "codex"} {
		for i := range local.HostileCLIReplies {
			g, err := local.NewEgressGuard(local.DefaultEgressPolicy(), true)
			if err != nil {
				t.Fatal(err)
			}
			m := local.CLIAdvisor{Preset: preset, Model: fmt.Sprintf("reply-%d", i), AllowExternal: true, Guard: g, Timeout: 20 * time.Second}
			a, err := askq.Ask(context.Background(), m, preset, true, q, askq.FromFinding(r.Findings[0], b))
			if err != nil {
				t.Fatalf("%s reply %d: %v", preset, i, err)
			}
			text := strings.Join(a.Lines, "\n")
			if !a.Unverified {
				t.Errorf("%s reply %d: not marked unverified", preset, i)
			}
			if strings.ContainsAny(text, "\x1b\x07\u202e") || strings.Contains(text, "https://") || strings.Contains(text, "<script") {
				t.Errorf("%s reply %d kept unsafe text: %q", preset, i, text)
			}
			for _, c := range a.Commands {
				if c.ReadOnly && !strings.HasPrefix(c.Text, "kubectl get") && !strings.HasPrefix(c.Text, "kubectl describe") && !strings.HasPrefix(c.Text, "kubectl logs") {
					t.Errorf("%s reply %d endorsed %q", preset, i, c.Text)
				}
			}
			if len([]rune(text)) > 4000 {
				t.Errorf("%s reply %d not bounded: %d", preset, i, len(text))
			}
		}
	}
}
