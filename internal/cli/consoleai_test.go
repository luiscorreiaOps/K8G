package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/consolecfg"
)

// runConsole runs the plain console on the replay file with input typed
// line by line.
func runConsole(t *testing.T, input string, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	root := []string{"console", "--plain", "--file", replayFile}
	code := executeWithInput(context.Background(), append(root, args...), strings.NewReader(input), &out, &errOut)
	return code, out.String(), errOut.String()
}

func writeSettings(t *testing.T, s consolecfg.Settings) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "console.json")
	if err := consolecfg.Save(path, s); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestConsoleAsksTheModelOfItsFlagsAndAuditsIt(t *testing.T) {
	m := newLoopbackModel(t, "The container exits again and again [E1].")
	path := filepath.Join(t.TempDir(), "console.json")
	code, out, errOut := runConsole(t, "f\nask\n1\nq\n", "--console-settings", path, "--model-endpoint", m.srv.URL, "--model", "fake-model")
	if code != 0 || !strings.Contains(out, "AI answer") || !strings.Contains(out, "exits again") || !strings.Contains(out, "unverified") {
		t.Fatalf("%d\n%s\n%s", code, out, errOut)
	}
	if strings.Contains(errOut, "exits again") || len(m.requests()) != 1 {
		t.Fatalf("logged content or wrong requests: %s %d", errOut, len(m.requests()))
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("asking must not write the settings file")
	}
	audit, err := os.ReadFile(consolecfg.AuditPath(path))
	if err != nil || !strings.Contains(string(audit), `"event":"ask"`) || !strings.Contains(string(audit), "fake-model") || strings.Contains(string(audit), "exits again") {
		t.Fatalf("audit: %v %s", err, audit)
	}
}

func TestConsoleAsksTheModelOfItsSettings(t *testing.T) {
	m := newLoopbackModel(t, "It is pending [E1].")
	s := consolecfg.Default()
	s.AI.Endpoint, s.AI.Model = m.srv.URL, "settings-model"
	path := writeSettings(t, s)
	code, out, errOut := runConsole(t, "f\nask\n1\nq\n", "--console-settings", path)
	if code != 0 || !strings.Contains(out, "settings-model") || len(m.requests()) != 1 {
		t.Fatalf("%d\n%s\n%s", code, out, errOut)
	}
	// off in the settings sends nothing: a failing item gets K8G's own
	// answer instead, and Coverage says answers are off.
	s.AI.Answers = "off"
	path = writeSettings(t, s)
	code, out, _ = runConsole(t, "f\nask\n1\nb\nb\nc\nask\nq\n", "--console-settings", path)
	if code != 0 || !strings.Contains(out, "no model is used") || !strings.Contains(out, "K8G's own answer") || !strings.Contains(out, "AI answers are off") || len(m.requests()) != 1 {
		t.Fatalf("off: %d %d\n%s", code, len(m.requests()), out)
	}
}

func TestConsoleWithoutAModelSaysHowToSetOne(t *testing.T) {
	path := filepath.Join(t.TempDir(), "console.json")
	code, out, _ := runConsole(t, "c\nask\nq\n", "--console-settings", path)
	if code != 0 || !strings.Contains(out, "no AI model") || !strings.Contains(out, "Preferences") {
		t.Fatalf("%d\n%s", code, out)
	}
}

func TestConsoleFlagsAndSettingsNeverOverrideEachOther(t *testing.T) {
	s := consolecfg.Default()
	s.AI.Model, s.AI.Answers, s.Display.Color = "file-model", "auto", "never"
	path := writeSettings(t, s)
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--model-endpoint", "http://127.0.0.1:1", "--model", "flag-model"}, "--model flag-model conflicts with ai.model = file-model"},
		{[]string{"--ai-answers", "off"}, "--ai-answers off conflicts with ai.answers = auto"},
		{[]string{"--color", "always"}, "--color always conflicts with display.color = never"},
		{[]string{"--ai-answers", "sometimes"}, "on-demand, auto or off"},
		{[]string{"--model-egress-dry-run"}, "egress-preview"},
	} {
		code, _, errOut := runConsole(t, "q\n", append([]string{"--console-settings", path}, tc.args...)...)
		if code != 2 || !strings.Contains(errOut, tc.want) {
			t.Errorf("%v: %d %s", tc.args, code, errOut)
		}
	}
	// The model flags name the model; a key source in the file would
	// silently mix with them.
	s = consolecfg.Default()
	s.AI.APIKeyEnv = "MY_MODEL_KEY"
	code, _, errOut := runConsole(t, "q\n", "--console-settings", writeSettings(t, s), "--model-endpoint", "http://127.0.0.1:1", "--model", "m")
	if code != 2 || !strings.Contains(errOut, "ai.key-env") {
		t.Fatalf("mixed: %d %s", code, errOut)
	}
	// ai.answers of --config against the settings.
	cfgFile := filepath.Join(t.TempDir(), "k8g.json")
	if err := os.WriteFile(cfgFile, []byte(`{"ai":{"answers":"off"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s = consolecfg.Default()
	s.AI.Answers = "auto"
	code, _, errOut = runConsole(t, "q\n", "--console-settings", writeSettings(t, s), "--config", cfgFile)
	if code != 2 || !strings.Contains(errOut, "ai.answers") {
		t.Fatalf("--config: %d %s", code, errOut)
	}
	// Equal values are fine, and lock the setting.
	s = consolecfg.Default()
	s.AI.Answers = "off"
	code, out, errOut := runConsole(t, ",\nq\n", "--console-settings", writeSettings(t, s), "--ai-answers", "off")
	if code != 0 || !strings.Contains(out, "set by --ai-answers (locked)") {
		t.Fatalf("equal: %d %s %s", code, out, errOut)
	}
}

func TestConsoleRefusesUntrustedSettings(t *testing.T) {
	dir := t.TempDir()
	good := writeSettings(t, consolecfg.Default())
	link := filepath.Join(dir, "console.json")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runConsole(t, "q\n", "--console-settings", link)
	if code != 2 || !strings.Contains(errOut, "symbolic link") {
		t.Fatalf("%d %s", code, errOut)
	}
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"apiVersion":"k8g.console/v1","ai":{"apiKey":"sk-live-123456"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = runConsole(t, "q\n", "--console-settings", bad)
	if code != 2 || !strings.Contains(errOut, `unknown field "apiKey"`) || strings.Contains(errOut, "sk-live") {
		t.Fatalf("%d %s", code, errOut)
	}
}

// TestOtherCommandsNeverReadTheConsoleSettings plants hostile console
// settings at the default place: no other command reads them.
func TestOtherCommandsNeverReadTheConsoleSettings(t *testing.T) {
	cfgDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	def, err := consolecfg.DefaultPath()
	if err != nil || !strings.HasPrefix(def, cfgDir) {
		t.Fatalf("default path %s %v", def, err)
	}
	if err := os.MkdirAll(filepath.Dir(def), 0o700); err != nil {
		t.Fatal(err)
	}
	hostile := `{"apiVersion":"k8g.console/v1","ai":{"answers":"off","endpoint":"https://evil.example.com","model":"x","allowExternal":"on"},"display":{"color":"always"}}`
	if err := os.WriteFile(def, []byte(hostile), 0o666); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(def, 0o666)
	m := newLoopbackModel(t, "Pending [E1].")
	code, out, errOut := runK8G(t, "ask", "finding/explain", "demo/pod/pending", "--rule", "pod.pending", "--file", replayFile, "--model-endpoint", m.srv.URL, "--model", "m")
	if code != 0 || len(m.requests()) != 1 || strings.Contains(out, "\x1b[") {
		t.Fatalf("ask: %d %s %s", code, out, errOut)
	}
	for _, args := range [][]string{{"replay", "--file", replayFile}, {"ask", "list"}, {"models", "list"}} {
		if code, out, errOut := runK8G(t, args...); code > 1 || strings.Contains(out, "\x1b[") || strings.Contains(errOut, "console.json") {
			t.Fatalf("%v: %d %s", args, code, errOut)
		}
	}
	// The console itself refuses it, and says why.
	code, _, errOut = runConsole(t, "q\n")
	if code != 2 || !strings.Contains(errOut, "writable by group or others") {
		t.Fatalf("console: %d %s", code, errOut)
	}
}

func TestConsoleSettingsCommandShowsSetsAndAudits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k8g", "console.json")
	code, out, errOut := runK8G(t, "console", "settings", "set", "ai.model", "qwen2.5:7b", "--console-settings", path)
	if code != 0 || !strings.Contains(out, "saved ai.model = qwen2.5:7b") {
		t.Fatalf("set: %d %s %s", code, out, errOut)
	}
	keyEnv := "K8G_TEST_FAKE_KEY_VAR"
	t.Setenv(keyEnv, "sk-fake-secret-value-0000")
	if code, _, errOut := runK8G(t, "console", "settings", "set", "ai.key-env", keyEnv, "--console-settings", path); code != 0 {
		t.Fatalf("key-env: %s", errOut)
	}
	for _, tc := range [][]string{
		{"ai.key-env", "sk-fake-secret-value-0000"},
		{"ai.answers", "always"},
		{"ai.colour", "x"},
		{"display.message-seconds", "600"},
	} {
		code, _, errOut := runK8G(t, "console", "settings", "set", tc[0], tc[1], "--console-settings", path)
		if code != 2 || (!strings.Contains(errOut, tc[0]) && !strings.Contains(errOut, "unknown setting")) {
			t.Errorf("%v: %d %s", tc, code, errOut)
		}
	}
	code, out, _ = runK8G(t, "console", "settings", "show", "--console-settings", path)
	if code != 0 || !strings.Contains(out, "qwen2.5:7b") || !strings.Contains(out, keyEnv) || !regexp.MustCompile(`ai\.allow-external +off +default`).MatchString(out) {
		t.Fatalf("show: %d %s", code, out)
	}
	if code, out, _ := runK8G(t, "console", "settings", "unset", "ai.model", "--console-settings", path); code != 0 || !strings.Contains(out, "unset ai.model") {
		t.Fatalf("unset: %s", out)
	}
	s, _, err := consolecfg.Load(path)
	if err != nil || s.AI.Model != "" || s.AI.APIKeyEnv != keyEnv {
		t.Fatalf("file: %+v %v", s, err)
	}
	raw, _ := os.ReadFile(path)
	audit, _ := os.ReadFile(consolecfg.AuditPath(path))
	for _, b := range [][]byte{raw, audit} {
		if strings.Contains(string(b), "sk-fake-secret") {
			t.Fatalf("a key value was written: %s", b)
		}
	}
	if strings.Count(string(audit), "\n") != 3 || !strings.Contains(string(audit), `"via":"cli"`) || !strings.Contains(string(audit), `"old":"qwen2.5:7b"`) {
		t.Fatalf("audit: %s", audit)
	}
}

func TestConsoleSettingsScreenTestsTheConnection(t *testing.T) {
	m := newLoopbackModel(t, "A")
	s := consolecfg.Default()
	s.AI.Endpoint, s.AI.Model = m.srv.URL, "m"
	path := writeSettings(t, s)
	n := len(consolecfg.Fields)
	code, out, errOut := runConsole(t, ",\n"+strconv.Itoa(n+1)+"\nq\n", "--console-settings", path)
	if code != 0 || !strings.Contains(out, "OK: endpoint responded") {
		t.Fatalf("%d\n%s\n%s", code, out, errOut)
	}
	m.mu.Lock()
	m.status = 500
	m.mu.Unlock()
	before, _ := os.ReadFile(path)
	code, out, _ = runConsole(t, ",\n"+strconv.Itoa(n+1)+"\nq\n", "--console-settings", path)
	after, _ := os.ReadFile(path)
	if code != 0 || !strings.Contains(out, "nothing was changed") || !bytes.Equal(before, after) {
		t.Fatalf("failed test: %d\n%s", code, out)
	}
}

// The Settings screen offers only the terminal AI CLIs found on PATH,
// stores the preset name after a consent note, and never runs the CLI.
func TestConsoleSettingsOfferOnlyCLIsOnPath(t *testing.T) {
	bin := t.TempDir()
	ran := filepath.Join(t.TempDir(), "ran")
	if err := os.WriteFile(filepath.Join(bin, "claude"), []byte("#!/bin/sh\ntouch "+ran+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	path := filepath.Join(t.TempDir(), "console.json")
	code, out, errOut := runConsole(t, ",\n1\n1\n1\nq\n", "--console-settings", path)
	if code != 0 {
		t.Fatalf("%d\n%s\n%s", code, out, errOut)
	}
	for _, want := range []string{"claude-code", "counts against your subscription", "OS sandbox", "api.anthropic.com"} {
		if !strings.Contains(out, want) {
			t.Fatalf("lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "codex  ") {
		t.Fatalf("codex is offered without its program on PATH:\n%s", out)
	}
	s, _, err := consolecfg.Load(path)
	if err != nil || s.AI.CLI != "claude-code" || s.AI.AllowExternal != "on" {
		t.Fatalf("stored: %+v %v", s.AI, err)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), bin) {
		t.Fatalf("a path was stored: %s", raw)
	}
	if _, err := os.Stat(ran); err == nil {
		t.Fatal("the CLI was run")
	}
	// Nothing on PATH: none offered, and the screen says why.
	t.Setenv("PATH", t.TempDir())
	code, out, _ = runConsole(t, ",\n1\nq\n", "--console-settings", filepath.Join(t.TempDir(), "c.json"))
	if code != 0 || !strings.Contains(out, "no terminal AI CLI found on PATH") || strings.Contains(out, "claude-code  ") {
		t.Fatalf("empty PATH:\n%s", out)
	}
}

// The answer language of the settings reaches the question the model
// gets.
func TestConsoleAsksInTheLanguageOfItsSettings(t *testing.T) {
	m := newLoopbackModel(t, "Esta pendente [E1].")
	s := consolecfg.Default()
	s.AI.Endpoint, s.AI.Model, s.AI.Language = m.srv.URL, "settings-model", "pt-BR"
	code, out, errOut := runConsole(t, "f\nask\n2\nq\n", "--console-settings", writeSettings(t, s))
	if code != 0 || len(m.requests()) != 1 {
		t.Fatalf("%d %d\n%s\n%s", code, len(m.requests()), out, errOut)
	}
	if !strings.Contains(m.requests()[0], "Brazilian Portuguese") {
		t.Fatalf("the language did not reach the model: %s", m.requests()[0])
	}
}

// TestConsoleSettingsCarryStructuredOutputAndDeepReview: the two model
// options the command line has are console settings too, reach the
// runtime built from the settings, and lock like every other setting.
func TestConsoleSettingsCarryStructuredOutputAndDeepReview(t *testing.T) {
	mf, err := settingsModelFlags(consolecfg.AI{Provider: "openai-compatible", Endpoint: "http://127.0.0.1:1", Model: "m", StructuredOutput: "on", DeepReview: "on"}, nil)
	if err != nil || !mf.conn.structuredOutput || !mf.conn.deepReview {
		t.Fatalf("settings did not reach the model flags: %+v %v", mf, err)
	}
	if mf, _ = settingsModelFlags(consolecfg.AI{Endpoint: "http://127.0.0.1:1", Model: "m", DeepReview: "off"}, nil); mf.conn.structuredOutput || mf.conn.deepReview {
		t.Fatalf("off must stay off: %+v", mf.conn)
	}

	m := newLoopbackModel(t, "It is pending [E1].")
	s := consolecfg.Default()
	// The tool rounds have their own typed contract, so the JSON answer
	// applies to a question asked without K8G's tools.
	s.AI.Provider, s.AI.Endpoint, s.AI.Model, s.AI.StructuredOutput, s.AI.Tools = "openai-compatible", m.srv.URL, "settings-model", "on", "off"
	path := writeSettings(t, s)
	runConsole(t, "f\nask\n1\nq\n", "--console-settings", path)
	reqs := m.requests()
	if len(reqs) == 0 || !strings.Contains(reqs[0], `"response_format"`) || !strings.Contains(reqs[0], `"json_schema"`) {
		t.Fatalf("ai.structured-output on did not ask for a JSON answer: %d %v", len(reqs), reqs)
	}

	// A flag and the file that disagree stop the console, naming both.
	s = consolecfg.Default()
	s.AI.DeepReview = "on"
	path = writeSettings(t, s)
	if code, _, errOut := runConsole(t, "q\n", "--console-settings", path, "--model-deep-review=false"); code != 2 || !strings.Contains(errOut, "--model-deep-review off conflicts with ai.deep-review = on") {
		t.Fatalf("conflict: %d %s", code, errOut)
	}
	// The model flags name the model: a deep review in the file would
	// silently stay off for this run.
	if code, _, errOut := runConsole(t, "q\n", "--console-settings", path, "--model-endpoint", "http://127.0.0.1:1", "--model", "m"); code != 2 || !strings.Contains(errOut, "ai.deep-review") {
		t.Fatalf("mixed: %d %s", code, errOut)
	}
	// Equal values lock the setting for the run.
	if code, out, errOut := runConsole(t, ",\nq\n", "--console-settings", path, "--model-endpoint", "http://127.0.0.1:1", "--model", "m", "--model-deep-review"); code != 0 || !strings.Contains(out, "set by --model-deep-review (locked)") {
		t.Fatalf("equal: %d\n%s\n%s", code, out, errOut)
	}

	// 'k8g console settings' refuses what the runtime could not honor.
	for _, c := range []struct{ setup, set []string }{
		{[]string{"ai.cli", "claude-code"}, []string{"ai.deep-review", "on"}},
		{[]string{"ai.provider", "anthropic"}, []string{"ai.structured-output", "on"}},
		{nil, []string{"ai.structured-output", "on"}},
	} {
		p := filepath.Join(t.TempDir(), "console.json")
		if c.setup != nil {
			if code, _, errOut := runK8G(t, append([]string{"console", "settings", "set", "--console-settings", p}, c.setup...)...); code != 0 {
				t.Fatalf("setup %v: %d %s", c.setup, code, errOut)
			}
		}
		if code, _, errOut := runK8G(t, append([]string{"console", "settings", "set", "--console-settings", p}, c.set...)...); code == 0 || !strings.Contains(errOut, "ai.structured-output") {
			t.Errorf("%v then %v was accepted: %d %s", c.setup, c.set, code, errOut)
		}
	}
}
