package cli

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/consolecfg"
)

// hostedSettings are console settings naming the hosted fake model m.
func hostedSettings(t *testing.T, m *fakeModelServer) string {
	t.Helper()
	_, port, _ := net.SplitHostPort(m.srv.Listener.Addr().String())
	s := consolecfg.Default()
	s.AI.Provider, s.AI.Endpoint, s.AI.Model, s.AI.APIKeyEnv, s.AI.AllowExternal = "openai-compatible", "https://localhost:"+port+"/v1", "hosted-model", "K8G_TEST_MODEL_KEY", "on"
	return writeSettings(t, s)
}

// TestConsoleSettingsModelKeepsTheEgressFlags: with the model from the
// settings, --model-egress-policy, --model-egress-audit,
// --model-send-identifiers and --model-timeout are checked and applied
// exactly as with model flags, never dropped.
func TestConsoleSettingsModelKeepsTheEgressFlags(t *testing.T) {
	isolatePolicy(t, "")
	t.Setenv("K8G_TEST_MODEL_KEY", cliTestKey)
	m, _ := newHostedModel(t, "answer")
	path := hostedSettings(t, m)
	requirePseudo := writeFile(t, "pseudo.json", `{"apiVersion":"k8g.models/v1","kind":"ModelEgressPolicy","allowExternal":true,"requirePseudonymize":true}`, 0o600)
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--model-egress-policy", filepath.Join(t.TempDir(), "missing.json")}, "missing.json"},
		{[]string{"--model-egress-policy", requirePseudo, "--model-send-identifiers"}, "pseudonym"},
		{[]string{"--model-timeout", "5m"}, "--model-timeout"},
		{[]string{"--model-egress-audit", filepath.Join(t.TempDir(), "no", "such", "dir", "audit.jsonl")}, "audit"},
	} {
		code, _, errOut := runConsole(t, "q\n", append([]string{"--console-settings", path}, tc.args...)...)
		if code != 2 || !strings.Contains(errOut, tc.want) {
			t.Errorf("%v: %d %s", tc.args, code, errOut)
		}
	}
	// A policy that denies the namespace refuses the question before any
	// request, as it would with model flags.
	deny := writeFile(t, "deny.json", `{"apiVersion":"k8g.models/v1","kind":"ModelEgressPolicy","allowExternal":true,"deniedNamespaces":["demo"]}`, 0o600)
	code, out, errOut := runConsole(t, "f\nask\n1\nq\n", "--console-settings", path, "--model-egress-policy", deny)
	if code != 0 || !strings.Contains(out, "egress policy denies") || len(m.requests()) != 0 {
		t.Fatalf("deny: %d %d\n%s\n%s", code, len(m.requests()), out, errOut)
	}
}

func TestSettingsModelFlagsCarryTheCommandLine(t *testing.T) {
	base := &modelFlags{setup: &modelSetup{policyFile: "p.json", auditFile: "a.jsonl", sendIdentifiers: true}, timeout: 42 * time.Second}
	mf, err := settingsModelFlags(consolecfg.AI{Model: "m", Endpoint: "http://127.0.0.1:1"}, base)
	if err != nil || mf.setup.policyFile != "p.json" || mf.setup.auditFile != "a.jsonl" || !mf.setup.sendIdentifiers || mf.timeout != 42*time.Second {
		t.Fatalf("%+v %+v %v", mf, mf.setup, err)
	}
	if mf.setup == base.setup {
		t.Fatal("the settings runtime must have its own setup")
	}
}

// TestConsoleChangeKeepsChangesMadeMeanwhile: a 'k8g console settings
// set' made while the console runs is kept when the console then changes
// another setting; a change that now contradicts a flag is refused.
func TestConsoleChangeKeepsChangesMadeMeanwhile(t *testing.T) {
	path := writeSettings(t, consolecfg.Default())
	loaded, _, err := consolecfg.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	c := &consoleAI{path: path, settings: loaded, flags: &modelFlags{setup: &modelSetup{}}, locked: map[string]string{}, lockedValue: map[string]string{}}
	if code, _, errOut := runK8G(t, "console", "settings", "set", "display.glyphs", "ascii", "--console-settings", path); code != 0 {
		t.Fatal(errOut)
	}
	if _, err := c.SetSetting("display.message-seconds", "7"); err != nil {
		t.Fatal(err)
	}
	s, _, err := consolecfg.Load(path)
	if err != nil || s.Display.Glyphs != "ascii" || s.Display.MessageSeconds != 7 {
		t.Fatalf("the console reverted a change made meanwhile: %+v %v", s.Display, err)
	}
	if got := c.Display(); got.Glyphs != "ascii" {
		t.Fatalf("the console did not pick up the file: %+v", got)
	}
	// --color locks display.color for this run.
	c.locked["display.color"], c.lockedValue["display.color"] = "--color", "never"
	if code, _, errOut := runK8G(t, "console", "settings", "set", "display.color", "always", "--console-settings", path); code != 0 {
		t.Fatal(errOut)
	}
	before, _ := os.ReadFile(path)
	if _, err := c.SetSetting("display.message-seconds", "9"); err == nil || !strings.Contains(err.Error(), "--color") {
		t.Fatalf("a contradiction with a flag was not refused: %v", err)
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Fatal("a refused change wrote the file")
	}
}

// A settings file with the removed display.intro opens the console, whose
// Preferences screen says it was removed; 'console settings set' refuses it
// by name and 'show' no longer lists it.
func TestConsoleRemovedIntroSetting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "console.json")
	if err := os.WriteFile(path, []byte(`{"apiVersion":"k8g.console/v1","display":{"intro":"off"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runConsole(t, "p\nq\n", "--console-settings", path)
	if code != 0 || !strings.Contains(out, "display.intro (Intro animation) was removed") || strings.Contains(out, "Intro animation  ") {
		t.Fatalf("%d %s\n%s", code, errOut, out)
	}
	code, _, errOut = runK8G(t, "console", "settings", "set", "display.intro", "on", "--console-settings", path)
	if code != 2 || !strings.Contains(errOut, "display.intro was removed") {
		t.Fatalf("set: %d %s", code, errOut)
	}
	code, out, errOut = runK8G(t, "console", "settings", "show", "-o", "json", "--console-settings", path)
	if code != 0 || strings.Contains(out, "intro") {
		t.Fatalf("show: %d %s %s", code, out, errOut)
	}
}
