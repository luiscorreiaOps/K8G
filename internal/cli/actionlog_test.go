package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/consolecfg"
)

// TestConsoleHistoryShowsAndClearsTheConsolesLog pins the CLI side of the
// action log: the same log the console writes, newest first, as text and
// JSON, and --clear empties it and audits the clearing.
func TestConsoleHistoryShowsAndClearsTheConsolesLog(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "console.json")
	hp := consolecfg.HistoryPath(path)
	for _, a := range []consolecfg.Action{
		{Kind: "scan", What: "dev · observability", Status: "ok", TookMS: 13000, Detail: "8 findings, 5 incidents"},
		{Kind: "run", What: "k8g doctor", Status: "failed", TookMS: 100, Detail: "exit 3"},
	} {
		if err := consolecfg.RecordAction(hp, a); err != nil {
			t.Fatal(err)
		}
	}
	code, out, errOut := runK8G(t, "console", "history", "--console-settings", path)
	if code != 0 || !strings.Contains(out, "console action log") || !strings.Contains(out, "ERROR  action=run") || !strings.Contains(out, `result="exit 3"`) || strings.Index(out, "k8g doctor") > strings.Index(out, "dev · observability") {
		t.Fatalf("code %d, out:\n%s\nerr: %s", code, out, errOut)
	}
	code, out, _ = runK8G(t, "console", "history", "-o", "json", "--console-settings", path)
	var v struct {
		Actions []consolecfg.Action `json:"actions"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &v) != nil || len(v.Actions) != 2 {
		t.Fatalf("json: code %d, %s", code, out)
	}
	code, out, errOut = runK8G(t, "console", "history", "--clear", "--console-settings", path)
	if code != 0 || !strings.Contains(out, "cleared") {
		t.Fatalf("clear: code %d, %s %s", code, out, errOut)
	}
	if acts, _, _ := consolecfg.ReadActions(hp); len(acts) != 0 {
		t.Fatalf("%d actions left", len(acts))
	}
	audit, err := os.ReadFile(consolecfg.AuditPath(path))
	if err != nil || !strings.Contains(string(audit), `"event":"clear-history"`) || !strings.Contains(string(audit), `"via":"cli"`) {
		t.Fatalf("the clearing was not audited: %v %s", err, audit)
	}
}
