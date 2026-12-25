package cli

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestConsoleSettingsShowAsJSONAndYAML(t *testing.T) {
	path := filepath.Join(t.TempDir(), "console.json")
	if code, _, errOut := runK8G(t, "console", "settings", "set", "ai.model", "qwen2.5:7b", "--console-settings", path); code != 0 {
		t.Fatalf("set: %d %s", code, errOut)
	}
	code, out, errOut := runK8G(t, "console", "settings", "show", "-o", "json", "--console-settings", path)
	var v struct {
		File     string
		Settings []struct{ Name, Value, Source, Default, Flag string }
	}
	if code != 0 || json.Unmarshal([]byte(out), &v) != nil || v.File != path || len(v.Settings) < 5 {
		t.Fatalf("json: %d %s %s", code, out, errOut)
	}
	byName := map[string]int{}
	for i, s := range v.Settings {
		byName[s.Name] = i
	}
	if m := v.Settings[byName["ai.model"]]; m.Value != "qwen2.5:7b" || m.Source != "settings" || m.Flag != "--model" {
		t.Fatalf("ai.model %+v", m)
	}
	if e := v.Settings[byName["ai.allow-external"]]; e.Value != "" || e.Source != "default" || e.Default != "off" {
		t.Fatalf("ai.allow-external %+v", e)
	}
	code, out, _ = runK8G(t, "console", "settings", "show", "-o", "yaml", "--console-settings", path)
	if code != 0 || !strings.Contains(out, "name: ai.model") || !strings.Contains(out, "value: qwen2.5:7b") {
		t.Fatalf("yaml: %d %s", code, out)
	}
	if code, _, _ := runK8G(t, "console", "settings", "show", "-o", "xml", "--console-settings", path); code != 2 {
		t.Fatalf("an unknown format: %d", code)
	}
}
