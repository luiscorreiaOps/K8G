package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

func TestReplayExplainAddsKnowledgePackNotes(t *testing.T) {
	out, stderr, code := runCLI(t, "replay", "--file", "../../testdata/replay.json", "--explain")
	if code != 0 {
		t.Fatalf("replay --explain: %d %s", code, stderr)
	}
	for _, want := range []string{
		"=== What these findings mean ===",
		"--- pod.crash-loop (1 finding) ---",
		"Likely causes:",
		"$ kubectl -n demo logs crash --previous --all-containers --tail=50",
		"$ kubectl -n demo rollout history deployment/checkout",
		"--- pod.missing-resource-requests (3 findings) ---",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	plain, _, _ := runCLI(t, "replay", "--file", "../../testdata/replay.json")
	if strings.Contains(plain, "What these findings mean") {
		t.Fatal("notes must appear only with --explain")
	}
	asJSON, _, _ := runCLI(t, "replay", "--file", "../../testdata/replay.json", "--explain", "-o", "json")
	if strings.Contains(asJSON, "What these findings mean") {
		t.Fatal("--explain must not change JSON output")
	}
}

func TestExplainCommand(t *testing.T) {
	out, stderr, code := runCLI(t, "explain", "pod.oom-killed")
	if code != 0 || !strings.Contains(out, "=== pod.oom-killed ===") || !strings.Contains(out, "Checks:") {
		t.Fatalf("explain pod.oom-killed: %d %s\n%s", code, stderr, out)
	}
	if _, stderr, code := runCLI(t, "explain", "no.such-rule"); code != 2 || !strings.Contains(stderr, "k8g explain") {
		t.Fatalf("unknown rule must exit 2 and point at the list: %d %s", code, stderr)
	}
	out, _, code = runCLI(t, "explain", "-o", "json")
	var entries []map[string]any
	if code != 0 || json.Unmarshal([]byte(out), &entries) != nil || len(entries) < 20 {
		t.Fatalf("explain -o json must list the pack: %d %.200s", code, out)
	}
}

func TestReadOnlyCommandsSkipUnsafeNames(t *testing.T) {
	if got := readOnlyCommands("pod.crash-loop", domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: "x;rm -rf /"}); got != nil {
		t.Fatalf("a name with shell metacharacters must not produce commands: %v", got)
	}
	got := readOnlyCommands("node.not-ready", domain.ResourceRef{Kind: "Node", Name: "ip-10-0-0-1.ec2.internal"})
	if len(got) != 2 || strings.Contains(got[0], "-n ") || !strings.HasPrefix(got[0], "kubectl describe node/") {
		t.Fatalf("cluster-scoped commands: %v", got)
	}
	for _, c := range append(got, readOnlyCommands("pod.crash-loop", domain.ResourceRef{Kind: "Pod", Namespace: "a", Name: "b"})...) {
		for _, verb := range []string{" delete", " apply", " patch", " edit", " scale", " exec", " rollout undo", " rollout restart"} {
			if strings.Contains(c, verb) {
				t.Fatalf("command is not read-only: %s", c)
			}
		}
	}
}
