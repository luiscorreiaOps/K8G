// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package consolecfg

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "k8g", "console.json")
	if _, exists, err := Load(path); err != nil || exists {
		t.Fatalf("a missing file is the defaults: %v %v", exists, err)
	}
	key := filepath.Join(dir, "model.key")
	if err := os.WriteFile(key, []byte("not-a-real-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := Default()
	for name, value := range map[string]string{"ai.provider": "OpenAI", "ai.model": "gpt-test", "ai.key-file": key, "ai.allow-external": "on", "ai.answers": "auto", "display.color": "never", "display.glyphs": "ascii", "display.message-seconds": "7"} {
		if _, err := s.Set(name, value); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if err := Save(path, s); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode: %v %v", st.Mode(), err)
	}
	if d, _ := os.Stat(filepath.Dir(path)); d.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode: %v", d.Mode())
	}
	got, exists, err := Load(path)
	if err != nil || !exists || got != s || got.AI.Provider != "openai" || got.Display.MessageSeconds != 7 {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "not-a-real-key") {
		t.Fatal("the key's content reached the settings")
	}
	if old, err := got.Unset("ai.model"); err != nil || old != "gpt-test" || got.AI.Model != "" {
		t.Fatalf("unset: %q %v", old, err)
	}
	entries, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".console.json.tmp-*"))
	if len(entries) != 0 {
		t.Fatalf("temporary files left: %v", entries)
	}
}

func TestLoadRefusesUntrustedFiles(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.json")
	if err := Save(good, Default()); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(link); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("symlink: %v", err)
	}
	open := filepath.Join(dir, "open.json")
	raw, _ := Encode(Default())
	if err := os.WriteFile(open, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(open); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
		t.Fatalf("mode: %v", err)
	}
	testOtherOwner = true
	_, _, err := Load(good)
	testOtherOwner = false
	if err == nil || !strings.Contains(err.Error(), "another account") {
		t.Fatalf("owner: %v", err)
	}
	if err := WriteAtomic(link, raw); err == nil {
		t.Fatal("a symlink was replaced")
	}
}

func TestDecodeNamesUnknownAndInvalidFields(t *testing.T) {
	for raw, want := range map[string]string{
		`{"apiVersion":"k8g.console/v1","ai":{"apiKey":"sk-123"}}`:                 `unknown field "apiKey"`,
		`{"apiVersion":"k8g.console/v1","theme":"dark"}`:                           `unknown field "theme"`,
		`{"apiVersion":"k8g.console/v1","ai":{"answers":"always"}}`:                "ai.answers",
		`{"apiVersion":"k8g.console/v1","ai":{"apiKeyEnv":"sk-live-123"}}`:         "ai.key-env",
		`{"apiVersion":"k8g.console/v1","ai":{"apiKeyEnv":"A","apiKeyFile":"/k"}}`: "only one",
		`{"apiVersion":"k8g.console/v1","ai":{"endpoint":"http://u:p@h"}}`:         "ai.endpoint",
		`{"apiVersion":"k8g.console/v1","display":{"messageSeconds":99}}`:          "display.message-seconds",
		`{"apiVersion":"k8g.console/v1","display":{"color":"pink"}}`:               "display.color",
		`{"apiVersion":"v0"}`:                                                             "apiVersion",
		`{"apiVersion":"k8g.console/v1"} {}`:                                              "more than one",
		`{"apiVersion":"k8g.console/v1","ai":{"apiKeyFile":"relative/key"}}`:              "absolute",
		`{"apiVersion":"k8g.console/v1","ai":{"model":"m; rm -rf /"}}`:                    "ai.model",
		`{"apiVersion":"k8g.console/v1","ai":{"endpoint":"file:///etc/passwd"}}`:          "ai.endpoint",
		`{"apiVersion":"k8g.console/v1","ai":{"provider":"evil"}}`:                        "ai.provider",
		`{"apiVersion":"k8g.console/v1","display":{"glyphs":"emoji"}}`:                    "display.glyphs",
		`{"apiVersion":"k8g.console/v1","ai":{"allowExternal":"yes"}}`:                    "ai.allow-external",
		`{"apiVersion":"k8g.console/v1","ai":{"endpoint":"https://h/v1?key=sk-1234567"}}`: "ai.endpoint",
		`{"apiVersion":"k8g.console/v1","ai":{"answers":"off"},"ai":{"answers":"auto"}}`:  "",
	} {
		_, err := Decode([]byte(raw))
		if want == "" {
			continue
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", raw, err, want)
		}
	}
}

func TestKeyFileChecks(t *testing.T) {
	dir := t.TempDir()
	f, _ := Lookup("ai.key-file")
	open := filepath.Join(dir, "open.key")
	if err := os.WriteFile(open, []byte("k"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Normalize(open); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("readable key file: %v", err)
	}
	link := filepath.Join(dir, "link.key")
	_ = os.Symlink(open, link)
	if _, err := f.Normalize(link); err == nil {
		t.Fatal("a linked key file was accepted")
	}
	if _, err := f.Normalize(filepath.Join(dir, "missing.key")); err == nil {
		t.Fatal("a missing key file was accepted")
	}
	home, _ := os.UserHomeDir()
	if p, _ := ExpandHome("~/x"); p != filepath.Join(home, "x") {
		t.Fatalf("~: %s", p)
	}
	if p, _ := ExpandHome("$HOME/x"); !strings.HasSuffix(p, "/$HOME/x") {
		t.Fatal("variables must not be expanded")
	}
}

func TestAuditIsAppendOnlyAndHoldsNoSecret(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "console-audit.log")
	for _, e := range []Entry{{Actor: "a", Event: "set", Setting: "ai.key-env", Old: "", New: "MY_KEY"}, {Actor: "a", Event: "set", Setting: "ai.model", Old: "x\x1b[31m", New: "y"}} {
		if err := Append(path, e); err != nil {
			t.Fatal(err)
		}
	}
	raw, _ := os.ReadFile(path)
	if strings.Count(string(raw), "\n") != 2 || strings.Contains(string(raw), "\x1b") {
		t.Fatalf("audit: %q", raw)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	link := filepath.Join(dir, "link.log")
	_ = os.Symlink(path, link)
	if err := Append(link, Entry{Event: "set"}); err == nil {
		t.Fatal("the audit log followed a link")
	}
}

// TestAuditRefusesALogOthersCanWrite: a log group or others can write
// could be rewritten behind the person's back, so it is refused like the
// settings file, before and after the open, and nothing is appended.
func TestAuditRefusesALogOthersCanWrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "console-audit.log")
	for _, mode := range []os.FileMode{0o620, 0o602, 0o666, 0o622} {
		if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		err := Append(path, Entry{Event: "set"})
		if err == nil || !strings.Contains(err.Error(), "chmod 600") {
			t.Fatalf("mode %v: %v", mode, err)
		}
		if raw, _ := os.ReadFile(path); string(raw) != "old\n" {
			t.Fatalf("mode %v: appended %q", mode, raw)
		}
	}
	// The mode changes between the check and the open: the second check
	// still refuses it.
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	testAfterCheck = func(p string) { _ = os.Chmod(p, 0o666) }
	t.Cleanup(func() { testAfterCheck = nil })
	if err := Append(path, Entry{Event: "set"}); err == nil {
		t.Fatal("a mode widened after the check was accepted")
	}
	testAfterCheck = nil
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := Append(path, Entry{Event: "set"}); err != nil {
		t.Fatalf("a log others may only read is accepted: %v", err)
	}
}

// TestAuditRefusesALinkSwappedInAfterTheCheck: a link put at the audit
// path between Append's check and its open is not followed.
func TestAuditRefusesALinkSwappedInAfterTheCheck(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "console-audit.log")
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	testAfterCheck = func(p string) {
		_ = os.Remove(p)
		if err := os.Symlink(victim, p); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { testAfterCheck = nil })
	if err := Append(path, Entry{Event: "set"}); err == nil {
		t.Fatal("Append followed a link swapped in after its check")
	}
	if raw, _ := os.ReadFile(victim); string(raw) != "keep\n" {
		t.Fatalf("the link target was written: %q", raw)
	}
}

// A key pasted where the variable's name goes is refused, so it is never
// written to the settings file; ordinary variable names pass.
func TestKeyEnvRefusesAKeyValue(t *testing.T) {
	for _, v := range []string{
		"ghp_" + "Zx9Yw8Vu7Ts6Rq5Po4Nm3Lk2Ji1Hg0FeDcBa",
		"AKIA" + "IOSFODNN7EXAMPLE",
		"AIzaSy" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r",
		"Ab12Cd34Ef56Gh78Ij90Kl",
	} {
		s := Default()
		if _, err := s.Set("ai.key-env", v); err == nil || strings.Contains(err.Error(), v) {
			t.Errorf("%s...: accepted or echoed (%v)", v[:6], err)
		}
		if s.AI.APIKeyEnv != "" {
			t.Errorf("%s...: stored", v[:6])
		}
	}
	for _, v := range []string{"GEMINI_API_KEY", "OPENAI_API_KEY", "AZURE_OPENAI_API_KEY_2024", "my_key"} {
		s := Default()
		if _, err := s.Set("ai.key-env", v); err != nil {
			t.Errorf("%s: %v", v, err)
		}
	}
}

// A file with a repeated key or text after its JSON value is ambiguous
// and refused, not read as its last value.
func TestDecodeRefusesDuplicateKeysAndTrailingText(t *testing.T) {
	good := `{"apiVersion":"k8g.console/v1","ai":{},"display":{}}`
	if _, err := Decode([]byte(good + "\n")); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		`{"apiVersion":"k8g.console/v1","ai":{"model":"a","model":"b"},"display":{}}`,
		`{"apiVersion":"k8g.console/v1","apiVersion":"k8g.console/v1","ai":{},"display":{}}`,
		good + "}",
		good + "]",
		good + good,
		good + " x",
	} {
		if _, err := Decode([]byte(raw)); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
}

func TestLanguageKeepsItsSpelling(t *testing.T) {
	f, err := Lookup("ai.language")
	if err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]string{"pt-br": "pt-BR", "PT-BR": "pt-BR", "EN": "en", " en ": "en"} {
		if got, err := f.Normalize(in); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"pt", "es", "pt_BR", ""} {
		if _, err := f.Normalize(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// display.intro was removed: a file that has it still loads (any value),
// set refuses it saying so, and the next save drops it.
func TestRemovedIntroLoadsAndIsDropped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "console.json")
	if err := os.WriteFile(path, []byte(`{"apiVersion":"k8g.console/v1","display":{"intro":"off","glyphs":"ascii"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, _, err := Load(path)
	if err != nil || s.Display.Intro != "off" || s.Display.Glyphs != "ascii" {
		t.Fatalf("a file with the removed key must load: %+v %v", s.Display, err)
	}
	if _, err := Lookup("display.intro"); err == nil || !strings.Contains(err.Error(), "display.intro was removed") {
		t.Fatalf("lookup: %v", err)
	}
	if _, err := s.Set("display.intro", "on"); err == nil || !strings.Contains(err.Error(), "was removed") {
		t.Fatalf("set: %v", err)
	}
	for _, f := range Fields {
		if f.Name == "display.intro" {
			t.Fatal("the removed setting is still a field")
		}
	}
	if err := Save(path, s); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "intro") || !strings.Contains(string(raw), "ascii") {
		t.Fatalf("the next save drops only the removed key: %s", raw)
	}
}

// An option is read as spelled in Fields whatever case the file has, so
// a file written as pt-br and a flag given as pt-BR agree.
func TestDecodeKeepsOptionsAsSpelledInFields(t *testing.T) {
	s, err := Decode([]byte(`{"apiVersion":"` + APIVersion + `","ai":{"language":"PT-br","tools":"OFF"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if s.AI.Language != "pt-BR" || s.AI.Tools != "off" {
		t.Fatalf("decoded %q %q", s.AI.Language, s.AI.Tools)
	}
}

// TestEveryFieldIsInExactlyOneGroup: the Preferences screen and 'console
// settings show' list settings by group, so a field left out of every
// group would silently disappear from both.
func TestEveryFieldIsInExactlyOneGroup(t *testing.T) {
	seen := map[string]int{}
	for _, g := range Groups {
		for _, n := range g.Names {
			seen[n]++
		}
	}
	for _, f := range Fields {
		if seen[f.Name] != 1 {
			t.Errorf("%s is in %d groups, want exactly 1", f.Name, seen[f.Name])
		}
		delete(seen, f.Name)
	}
	for n := range seen {
		t.Errorf("group names %s, which is not a setting", n)
	}
}

// TestNotUsedFollowsTheValidationRules: every row NotUsed marks with a
// terminal AI CLI is one Validate refuses to combine with it, so the
// screen never calls a setting ignored that would in fact be applied.
func TestNotUsedFollowsTheValidationRules(t *testing.T) {
	sample := map[string]string{"ai.provider": "openai", "ai.endpoint": "https://api.example.com", "ai.key-env": "OPENAI_API_KEY", "ai.key-file": "/tmp/key", "ai.structured-output": "on", "ai.deep-review": "on"}
	for _, f := range Fields {
		reason := NotUsed(f.Name, map[string]string{"ai.cli": "claude-code"})
		value, marked := sample[f.Name]
		if (reason != "") != marked {
			t.Errorf("%s: NotUsed=%q, but the validation rules say marked=%v", f.Name, reason, marked)
			continue
		}
		if !marked {
			continue
		}
		s := Default()
		s.AI.CLI, s.AI.AllowExternal = "claude-code", "on"
		f.set(&s, value)
		if err := s.Validate(); err == nil {
			t.Errorf("%s=%s with ai.cli is accepted, so it is not ignored", f.Name, value)
		}
	}
	if NotUsed("ai.provider", map[string]string{}) != "" {
		t.Error("without a terminal AI CLI the provider is used")
	}
}
