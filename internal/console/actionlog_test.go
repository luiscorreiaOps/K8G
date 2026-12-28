package console

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/consolecfg"
)

// historyAI is the AI fixture with a real action log in a temporary
// directory.
type historyAI struct {
	*fakeAI
	path    string
	cleared int
}

func (h *historyAI) HistoryPath() string { return h.path }
func (h *historyAI) RecordAction(a consolecfg.Action) error {
	return consolecfg.RecordAction(h.path, a)
}
func (h *historyAI) Actions() ([]consolecfg.Action, int, error) {
	return consolecfg.ReadActions(h.path)
}
func (h *historyAI) ClearActions() error { h.cleared++; return consolecfg.ClearActions(h.path) }

func historyFixture(t *testing.T) *historyAI {
	return &historyAI{fakeAI: aiFixture(t), path: filepath.Join(t.TempDir(), "console-history.jsonl")}
}

func logged(t *testing.T, h *historyAI) []consolecfg.Action {
	t.Helper()
	acts, skipped, err := consolecfg.ReadActions(h.path)
	if err != nil || skipped != 0 {
		t.Fatalf("read the log: %v, %d skipped", err, skipped)
	}
	return acts
}

// TestTheConsoleLogsWhatItDoes pins the record: the first collection and
// a refused command are logged with their outcome, never output.
func TestTheConsoleLogsWhatItDoes(t *testing.T) {
	h := historyFixture(t)
	m := start(t, h, caps[0], 130, 40)
	acts := logged(t, h)
	if len(acts) != 1 || acts[0].Kind != "scan" || acts[0].Status != "ok" || !strings.Contains(acts[0].Detail, "findings") || !strings.Contains(acts[0].What, "demo") {
		t.Fatalf("the collection was not logged: %+v", acts)
	}
	m.s.cliJob([]string{"delete", "pod", "x"})
	acts = logged(t, h)
	if last := acts[len(acts)-1]; last.Kind != "run" || last.Status != "refused" || !strings.Contains(last.What, "delete pod x") {
		t.Fatalf("the refused command was not logged: %+v", last)
	}
	_ = m
}

// TestTheActionLogOpensFromPreferencesAndClearsOnSecondC pins the page:
// Preferences lists it, it shows the actions newest first as a log, one c
// only asks, a second c clears.
func TestTheActionLogOpensFromPreferencesAndClearsOnSecondC(t *testing.T) {
	h := historyFixture(t)
	m := start(t, h, caps[0], 130, 90)
	m.s.cliJob([]string{"delete", "pod", "x"})
	drive(t, m, key(","))
	if v := stripStyle(view(m)); !strings.Contains(v, "Action log") {
		t.Fatalf("Preferences has no Action log:\n%s", v)
	}
	m.s.push(m.s.actionLog())
	v := stripStyle(view(m))
	for _, want := range []string{"ACTION LOG", "2 actions kept, newest first", "at most 500", "WARN   action=run", "status=refused", "INFO   action=scan", "findings"} {
		if !strings.Contains(v, want) {
			t.Fatalf("the log lacks %q:\n%s", want, v)
		}
	}
	if strings.Index(v, "refused") > strings.Index(v, "findings,") {
		t.Fatalf("the log is not newest first:\n%s", v)
	}
	drive(t, m, key("c"))
	if h.cleared != 0 || len(logged(t, h)) != 2 {
		t.Fatal("one c cleared the log")
	}
	drive(t, m, key("c"))
	if h.cleared != 1 || len(logged(t, h)) != 0 {
		t.Fatalf("a second c did not clear: %d clears", h.cleared)
	}
	if v := stripStyle(view(m)); !strings.Contains(v, "nothing logged yet") {
		t.Fatalf("the cleared log still shows actions:\n%s", v)
	}
}

// TestAConsoleWithoutALogStillRuns pins resilience: an unwritable log
// never stops the console; the failure shows on the log's page.
func TestAConsoleWithoutALogStillRuns(t *testing.T) {
	h := historyFixture(t)
	h.path = "/proc/k8g-no-such/console-history.jsonl"
	m := start(t, h, caps[0], 130, 40)
	if m.s.snap == nil {
		t.Fatal("the console did not collect")
	}
	if m.s.historyErr == "" {
		t.Fatal("the log failure was not kept")
	}
	m.s.push(m.s.actionLog())
	if v := stripStyle(view(m)); !strings.Contains(v, "not logged") {
		t.Fatalf("the page does not say the log failed:\n%s", v)
	}
}
