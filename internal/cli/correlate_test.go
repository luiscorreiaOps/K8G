package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/sre/correlate/fixture"
)

// shopFile saves the 500-Pod snapshot (50 failing on node-3) for the CLI.
func shopFile(t *testing.T, o fixture.Options) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "shop.json")
	if err := evidence.Save(path, fixture.Shop(o)); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSelectCommand(t *testing.T) {
	file := shopFile(t, fixture.Options{})
	out, stderr, code := runCLI(t, "select", "--file", file, "-l", "app=checkout", "--status", "failing", "--compare", "--rows", "10")
	if code != 0 || stderr != "" {
		t.Fatalf("code %d: %s", code, stderr)
	}
	for _, want := range []string{"select", "50 members", "Members (50)", "rows 1-10 of 50; next: --page 2", "node-3 50", "pod.crash-loop", "Compared with the rest (50 selected, 450 rest)", "notable"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
	// Every member row of every page lines up under its header.
	out, _, _ = runCLI(t, "select", "--file", file, "--rows", "0")
	var header int
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "KIND") && strings.Contains(l, "RESTARTS") {
			header = strings.Index(l, "NODE")
			continue
		}
		if header > 0 && strings.HasPrefix(strings.TrimSpace(l), "Pod ") && strings.Index(l, "node-") != header {
			t.Fatalf("misaligned row %q (NODE at %d)", l, header)
		}
	}
	out, _, code = runCLI(t, "select", "--file", file, "-l", "app=checkout", "--status", "failing", "--compare", "-o", "json")
	var doc map[string]any
	if code != 0 || json.Unmarshal([]byte(out), &doc) != nil {
		t.Fatalf("json %d %s", code, out)
	}
	for _, k := range []string{"schemaVersion", "kind", "cluster", "namespace", "selection", "rows", "summary", "comparison"} {
		if _, ok := doc[k]; !ok {
			t.Fatalf("json lacks %s", k)
		}
	}
	if rows := doc["rows"].([]any); len(rows) != 50 {
		t.Fatalf("json rows %d", len(rows))
	}
}

func TestSelectCompareOnALimitedSelection(t *testing.T) {
	file := shopFile(t, fixture.Options{Pods: 200, Failing: 100})
	args := []string{"select", "--file", file, "-l", "app=checkout", "--status", "failing", "--limit", "10", "--compare"}
	out, stderr, code := runCLI(t, args...)
	if code != 0 {
		t.Fatalf("code %d: %s", code, stderr)
	}
	for _, want := range []string{"Compared with the rest (10 selected, 100 rest, 90 matching left out by --limit)", "the other 90 matching members are on neither side"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
	out, _, code = runCLI(t, append(args, "-o", "json")...)
	var doc struct {
		Selection struct {
			Total     int
			Truncated bool
		}
		Comparison struct {
			Selected, Rest, Excluded int
			Notes                    []string
		}
	}
	if code != 0 || json.Unmarshal([]byte(out), &doc) != nil {
		t.Fatalf("json %d %s", code, out)
	}
	if !doc.Selection.Truncated || doc.Selection.Total != 100 || doc.Comparison.Selected != 10 || doc.Comparison.Rest != 100 || doc.Comparison.Excluded != 90 || len(doc.Comparison.Notes) != 1 {
		t.Fatalf("json comparison %+v", doc)
	}
}

func TestSelectExitCodes(t *testing.T) {
	file := shopFile(t, fixture.Options{Pods: 20, Failing: 2})
	for _, tc := range []struct {
		args []string
		code int
	}{
		{[]string{"--name", "nothing-like-this"}, 3},
		{[]string{"-l", "replicas>2"}, 2},
		{[]string{"-l", "app in ("}, 2},
		{[]string{"--status", "sad"}, 2},
		{[]string{"--limit", "-3"}, 2},
		{[]string{"--ref", "pod/bad name"}, 2},
		{[]string{"--rows", "-1"}, 2},
		{[]string{"--owner", "deployment/checkout", "--limit", "5"}, 0},
	} {
		_, stderr, code := runCLI(t, append([]string{"select", "--file", file}, tc.args...)...)
		if code != tc.code {
			t.Errorf("%v: code %d, want %d (%s)", tc.args, code, tc.code, stderr)
		}
	}
	if _, _, code := runCLI(t, "select", "--file", filepath.Join(t.TempDir(), "missing.json")); code != 2 {
		t.Fatalf("missing file: %d", code)
	}
}

func TestSelectRefsFile(t *testing.T) {
	file := shopFile(t, fixture.Options{Pods: 20, Failing: 2})
	dir := t.TempDir()
	refs := filepath.Join(dir, "refs.txt")
	if err := os.WriteFile(refs, []byte("# picked\npod/checkout-7d9-00001\nshop/Pod/checkout-7d9-00002\nnode/node-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, stderr, code := runCLI(t, "select", "--file", file, "--refs-file", refs, "-o", "json")
	if code != 0 {
		t.Fatalf("%d %s", code, stderr)
	}
	var doc struct {
		Selection struct{ Total int } `json:"selection"`
	}
	if json.Unmarshal([]byte(out), &doc) != nil || doc.Selection.Total != 3 {
		t.Fatalf("refs-file total: %s", out)
	}
	link := filepath.Join(dir, "link.txt")
	if err := os.Symlink(refs, link); err != nil {
		t.Skip(err)
	}
	if _, stderr, code := runCLI(t, "select", "--file", file, "--refs-file", link); code != 2 || !strings.Contains(stderr, "not a regular file") {
		t.Fatalf("symlink: %d %s", code, stderr)
	}
	bad := filepath.Join(dir, "bad.txt")
	_ = os.WriteFile(bad, []byte("pod/ok\n$(touch /tmp/x)\n"), 0o600)
	if _, stderr, code := runCLI(t, "select", "--file", file, "--refs-file", bad); code != 2 || !strings.Contains(stderr, "line 2") {
		t.Fatalf("bad line: %d %s", code, stderr)
	}
}

func TestCorrelateCommand(t *testing.T) {
	file := shopFile(t, fixture.Options{})
	out, stderr, code := runCLI(t, "correlate", "--file", file, "-l", "app=checkout", "--status", "failing", "--with", "configmap/"+fixture.ConfigMap)
	if code != 0 {
		t.Fatalf("%d %s", code, stderr)
	}
	for _, want := range []string{"mounts-configmap", "50 of 50 members", "change-before-failure", "4 minutes before", "not causes", "Checked"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
	out, _, code = runCLI(t, "correlate", "--file", file, "-l", "app=checkout", "--status", "failing", "--with", "shop/deployment/db", "-o", "json")
	var doc struct {
		Kind        string
		Correlation struct {
			Relations []struct{ Kind, Verdict string }
		}
	}
	if code != 0 || json.Unmarshal([]byte(out), &doc) != nil || doc.Kind != "Correlation" {
		t.Fatalf("json %d %s", code, out)
	}
	denied := false
	for _, r := range doc.Correlation.Relations {
		denied = denied || (r.Kind == "network-reach-to" && r.Verdict == "denied")
	}
	if !denied {
		t.Fatalf("relations %+v", doc.Correlation.Relations)
	}
	for _, tc := range []struct {
		args []string
		code int
	}{
		{[]string{"-l", "app=checkout"}, 2},
		{[]string{"--with", "node/node-3", "--name", "zzz"}, 3},
		{[]string{"--with", "node/node-3", "--window", "10s"}, 2},
		{[]string{"--with", "a/b/c/d"}, 2},
		{[]string{"--with", "secret/" + fixture.Secret, "--status", "failing"}, 0},
	} {
		if _, stderr, code := runCLI(t, append([]string{"correlate", "--file", file}, tc.args...)...); code != tc.code {
			t.Errorf("%v: %d want %d (%s)", tc.args, code, tc.code, stderr)
		}
	}
}
