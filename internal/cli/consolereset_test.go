package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/consolecfg"
)

// TestConsoleSettingsResetNeedsYesAndIsAudited pins the CLI reset: it is
// refused without --yes, clears every setting with it and audits which.
func TestConsoleSettingsResetNeedsYesAndIsAudited(t *testing.T) {
	path := filepath.Join(t.TempDir(), "console.json")
	for _, kv := range [][2]string{{"display.timezone", "America/Sao_Paulo"}, {"display.color", "never"}} {
		if code, out, errOut := runK8G(t, "console", "settings", "set", kv[0], kv[1], "--console-settings", path); code != 0 {
			t.Fatalf("set %s: %d %s %s", kv[0], code, out, errOut)
		}
	}
	if code, _, _ := runK8G(t, "console", "settings", "reset", "--console-settings", path); code == 0 {
		t.Fatal("reset without --yes ran")
	}
	if s, _, _ := consolecfg.Load(path); s.Display.Timezone != "America/Sao_Paulo" {
		t.Fatal("reset without --yes changed the file")
	}
	code, out, errOut := runK8G(t, "console", "settings", "reset", "--yes", "--console-settings", path)
	if code != 0 || !strings.Contains(out, "reset 2 settings") {
		t.Fatalf("reset: %d %s %s", code, out, errOut)
	}
	if s, _, _ := consolecfg.Load(path); s.Display.Timezone != "" || s.Display.Color != "" {
		t.Fatalf("not reset: %+v", s.Display)
	}
	audit, err := os.ReadFile(consolecfg.AuditPath(path))
	if err != nil || !strings.Contains(string(audit), `"event":"reset"`) || !strings.Contains(string(audit), "display.timezone") {
		t.Fatalf("the reset was not audited: %v %s", err, audit)
	}
}
