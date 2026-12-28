package consolecfg

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func act(i int) Action {
	return Action{Time: time.Date(2026, 12, 28, 10, 0, i%60, 0, time.UTC), Kind: "scan", What: fmt.Sprintf("scope-%d", i), Status: "ok", TookMS: int64(i)}
}

// TestTheActionLogKeepsTheNewest pins the bound: past its size the log is
// rewritten with the newest HistoryMax actions, so it never grows without
// end and always holds the latest.
func TestTheActionLogKeepsTheNewest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "console-history.jsonl")
	n := HistoryMax * 4
	for i := range n {
		if err := RecordAction(path, act(i)); err != nil {
			t.Fatal(err)
		}
	}
	acts, skipped, err := ReadActions(path)
	if err != nil || skipped != 0 {
		t.Fatalf("read: %v, %d skipped", err, skipped)
	}
	if len(acts) != HistoryMax || acts[len(acts)-1].What != fmt.Sprintf("scope-%d", n-1) || acts[0].What != fmt.Sprintf("scope-%d", n-HistoryMax) {
		t.Fatalf("kept %d, first %q, last %q", len(acts), acts[0].What, acts[len(acts)-1].What)
	}
	st, _ := os.Stat(path)
	if st.Size() > historyCompactAt+4096 {
		t.Fatalf("the log grew to %d bytes", st.Size())
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
}

// TestADamagedLineCostsOnlyThatLine pins resilience: garbage, unknown
// fields, unknown kinds and an endless line are skipped, the rest read.
func TestADamagedLineCostsOnlyThatLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "console-history.jsonl")
	good, _ := json.Marshal(act(1))
	lines := []string{string(good), "{not json", `{"time":"2026-12-28T10:00:00Z","kind":"rm -rf","what":"x","status":"ok","tookMs":1}`,
		`{"time":"2026-12-28T10:00:00Z","kind":"scan","what":"x","status":"ok","tookMs":1,"extra":true}`, strings.Repeat("x", 100<<10), string(good)}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	acts, skipped, err := ReadActions(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(acts) < 1 || skipped < 3 {
		t.Fatalf("read %d actions, skipped %d", len(acts), skipped)
	}
	if err := RecordAction(path, act(2)); err != nil {
		t.Fatalf("a damaged log refused an append: %v", err)
	}
}

// TestTheActionLogHoldsNoSecretAndOneLine pins what is kept: a token in a
// command or an error is redacted, and only an error's first line stays.
func TestTheActionLogHoldsNoSecretAndOneLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "console-history.jsonl")
	tok := "ghp_" + strings.Repeat("a", 36)
	a := Action{Kind: "run", What: "k8g doctor --token " + tok, Status: "failed", Detail: "token " + tok + " refused\nsecond line"}
	if err := RecordAction(path, a); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), tok) || strings.Contains(string(raw), "second line") {
		t.Fatalf("the log kept a secret or a second line: %s", raw)
	}
	if err := RecordAction(path, Action{Kind: "delete", Status: "ok"}); err == nil {
		t.Fatal("an unknown kind was recorded")
	}
}

// TestTheActionLogRefusesALinkAndAShared pins the file checks.
func TestTheActionLogRefusesALinkAndAShared(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "console-history.jsonl")
	if err := os.Symlink(target, link); err != nil {
		t.Skip(err)
	}
	if err := RecordAction(link, act(1)); err == nil {
		t.Fatal("a link was followed")
	}
	if _, _, err := ReadActions(link); err == nil {
		t.Fatal("a link was read")
	}
	if err := ClearActions(link); err == nil {
		t.Fatal("a link was cleared")
	}
	shared := filepath.Join(dir, "shared.jsonl")
	if err := os.WriteFile(shared, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := RecordAction(shared, act(1)); err == nil {
		t.Fatal("a log others can write was appended to")
	}
}

// TestClearingEmptiesTheLog pins clearing: nothing stays, the file keeps
// its private mode, and a missing log clears without error.
func TestClearingEmptiesTheLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "console-history.jsonl")
	if err := ClearActions(path); err != nil {
		t.Fatalf("clearing a missing log: %v", err)
	}
	for i := range 5 {
		_ = RecordAction(path, act(i))
	}
	if err := ClearActions(path); err != nil {
		t.Fatal(err)
	}
	acts, _, err := ReadActions(path)
	st, _ := os.Stat(path)
	if err != nil || len(acts) != 0 || st.Mode().Perm() != 0o600 {
		t.Fatalf("after clearing: %d actions, %v, mode %v", len(acts), err, st.Mode().Perm())
	}
}

// TestAnOversizeLogIsReadFromItsEnd pins the read bound.
func TestAnOversizeLogIsReadFromItsEnd(t *testing.T) {
	path := filepath.Join(t.TempDir(), "console-history.jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 40000; i++ {
		raw, _ := json.Marshal(act(i))
		f.Write(append(raw, '\n'))
	}
	f.Close()
	acts, _, err := ReadActions(path)
	if err != nil || len(acts) != HistoryMax || acts[len(acts)-1].What != "scope-39999" {
		t.Fatalf("read %d, %v", len(acts), err)
	}
}
