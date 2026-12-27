// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/aisandbox"
	"github.com/luiscorreiaOps/K8G/internal/consolecfg"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/llm/local"
)

// The test binary is also the Landlock helper and a fake claude (first
// argument -p) and codex (-a): they report how often the replay's
// namespace reached stdin and whether k8g's environment leaked.
// Otherwise it may be k8g itself, run by a console test (actAsK8G).
func TestMain(m *testing.M) {
	aisandbox.HelperMain()
	if len(os.Args) > 1 && (os.Args[1] == "-p" || os.Args[1] == "-a") {
		stdin, _ := io.ReadAll(os.Stdin)
		names := len(regexp.MustCompile(`\bdemo\b`).FindAll(stdin, -1))
		leak := ""
		for _, k := range []string{"KUBECONFIG", "K8G_NO_WELCOME", "AWS_SECRET_ACCESS_KEY"} {
			if os.Getenv(k) != "" {
				leak += " " + k
			}
		}
		answer := fmt.Sprintf("names: %d; leaked:%s [E1]\nkubectl -n demo delete pod crash would hide it.", names, leak)
		if os.Args[1] == "-p" {
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"type": "result", "subtype": "success", "is_error": false, "result": answer})
		} else {
			for i, a := range os.Args {
				if a == "-o" {
					_ = os.WriteFile(os.Args[i+1], []byte(answer), 0o600)
				}
			}
		}
		os.Exit(0)
	}
	actAsK8G()
	os.Exit(m.Run())
}

func fakeTerminalCLIs(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("linux only")
	}
	if _, err := aisandbox.Resolve(aisandbox.ModeAuto); err != nil {
		t.Skip(err)
	}
	self, _ := os.Executable()
	bin := t.TempDir()
	for _, n := range []string{"claude", "codex"} {
		if err := os.Symlink(self, filepath.Join(bin, n)); err != nil {
			t.Fatal(err)
		}
	}
	home := t.TempDir()
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("KUBECONFIG", filepath.Join(home, "kubeconfig"))
	t.Setenv("K8G_NO_WELCOME", "1")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "FAKE")
	return home
}

func writeCLIConfig(t *testing.T, cli string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "k8g.json")
	raw := fmt.Sprintf(`{"apiVersion":%q,"namespace":"default","timeout":"30s","pageSize":100,"maxObjects":10000,"llm":"off","ai":{"cli":%s}}`, domain.Version, cli)
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAskThroughATerminalAICLI(t *testing.T) {
	fakeTerminalCLIs(t)
	for _, preset := range []string{"claude-code", "codex"} {
		code, out, errOut := runK8G(t, "ask", "finding/next-check", "demo/pod/crash", "--rule", "pod.crash-loop", "--file", replayFile, "--model-cli", preset, "--model-allow-external", "-o", "json")
		if code != 0 {
			t.Fatalf("%s: %d %s", preset, code, errOut)
		}
		var a map[string]any
		if err := json.Unmarshal([]byte(out), &a); err != nil {
			t.Fatal(err)
		}
		text := fmt.Sprint(a["lines"])
		if a["status"] != "answered" || a["dataLeftMachine"] != true || a["model"] != preset || !strings.Contains(text, "names: 0; leaked: ") || strings.Contains(text, "leaked: K") {
			t.Fatalf("%s: %s", preset, out)
		}
		for _, c := range a["commands"].([]any) {
			if c.(map[string]any)["readOnly"] == true {
				t.Errorf("%s: a delete was endorsed: %v", preset, c)
			}
		}
	}
	left, _ := filepath.Glob(filepath.Join(os.Getenv("TMPDIR"), "k8g-ai-cli-*"))
	if len(left) != 0 {
		t.Errorf("work directories left: %v", left)
	}
}

func TestTerminalAICLIFlagsAndConfig(t *testing.T) {
	fakeTerminalCLIs(t)
	ask := []string{"ask", "finding/next-check", "demo/pod/crash", "--rule", "pod.crash-loop", "--file", replayFile}
	run := func(extra ...string) (int, string) {
		code, _, errOut := runK8G(t, append(append([]string(nil), ask...), extra...)...)
		return code, errOut
	}
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"no consent":         {[]string{"--model-cli", "claude-code"}, "--model-allow-external"},
		"unknown":            {[]string{"--model-cli", "gemini", "--model-allow-external"}, "unknown terminal AI CLI"},
		"with endpoint":      {[]string{"--model-cli", "claude-code", "--model-allow-external", "--model-endpoint", "http://127.0.0.1:1"}, "cannot be combined"},
		"with provider":      {[]string{"--model-cli", "claude-code", "--model-allow-external", "--model-provider", "anthropic"}, "cannot be combined"},
		"path alone":         {[]string{"--model-cli-path", "/usr/bin/true"}, "require --model-cli"},
		"bad sandbox":        {[]string{"--model-cli", "claude-code", "--model-allow-external", "--model-cli-sandbox", "none"}, "sandbox must be one of"},
		"codex no sandbox":   {[]string{"--model-cli", "codex", "--model-allow-external", "--model-cli-sandbox", "off"}, "can use tools"},
		"off with path":      {[]string{"--model-cli", "claude-code", "--model-allow-external", "--model-cli-sandbox", "off", "--model-cli-path", "/usr/bin/true"}, "found on PATH"},
		"relative path":      {[]string{"--model-cli", "claude-code", "--model-allow-external", "--model-cli-path", "bin/claude"}, "absolute"},
		"option-like model":  {[]string{"--model-cli", "claude-code", "--model-allow-external", "--model", "--dangerously-skip-permissions"}, "invalid model name"},
		"world-writable bin": {[]string{"--model-cli", "claude-code", "--model-allow-external", "--model-cli-path", worldWritable(t)}, "writable by group or others"},
		"with deep review":   {[]string{"--model-cli", "claude-code", "--model-allow-external", "--model-deep-review"}, "not to a terminal AI CLI"},
		"with structured":    {[]string{"--model-cli", "claude-code", "--model-allow-external", "--model-structured-output"}, "not to a terminal AI CLI"},
	} {
		code, errOut := run(c.args...)
		if code != 2 || !strings.Contains(errOut, c.want) {
			t.Errorf("%s: %d %s", name, code, errOut)
		}
	}
	if code, errOut := run("--model-cli", "claude-code", "--model-allow-external", "--model-cli-sandbox", "off"); code != 2 || !strings.Contains(errOut, "own installer") {
		t.Errorf("a claude on PATH outside Claude Code's install ran with the sandbox declared off: %d %s", code, errOut)
	}
	fakeClaudeInstall(t)
	if code, errOut := run("--model-cli", "claude-code", "--model-allow-external", "--model-cli-sandbox", "off"); code != 0 {
		t.Errorf("claude-code has no tools and may run with the sandbox declared off: %d %s", code, errOut)
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.0.0.1")
	if code, errOut := run("--model-cli", "claude-code", "--model-allow-external"); code != 2 || !strings.Contains(errOut, "never inside a cluster") {
		t.Errorf("in cluster: %d %s", code, errOut)
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	os.Unsetenv("KUBERNETES_SERVICE_HOST")

	good := writeCLIConfig(t, `{"default":"claude","allowExternal":true,"clis":[{"name":"claude","preset":"claude-code"},{"name":"cx","preset":"codex","model":"o4"}]}`)
	if code, errOut := run("--config", good); code != 0 {
		t.Fatalf("--config default: %d %s", code, errOut)
	}
	named := writeCLIConfig(t, `{"allowExternal":true,"clis":[{"name":"claude","preset":"claude-code"},{"name":"cx","preset":"codex","model":"o4"}]}`)
	if code, errOut := run("--config", named, "--model-cli", "cx"); code != 0 {
		t.Fatalf("--config named entry: %d %s", code, errOut)
	}
	if code, errOut := run("--config", good, "--model-cli", "claude"); code != 0 {
		t.Fatalf("--model-cli naming the default: %d %s", code, errOut)
	}
	for name, c := range map[string]struct {
		cfg  string
		args []string
		want string
	}{
		"model conflict":   {`{"default":"cx","allowExternal":true,"clis":[{"name":"cx","preset":"codex","model":"o4"}]}`, []string{"--model", "o3"}, "conflicts with model o4"},
		"default conflict": {`{"default":"claude","allowExternal":true,"clis":[{"name":"claude","preset":"claude-code"},{"name":"cx","preset":"codex"}]}`, []string{"--model-cli", "cx"}, "conflicts with ai.cli.default claude"},
		"sandbox conflict": {`{"default":"claude","sandbox":"auto","allowExternal":true,"clis":[{"name":"claude","preset":"claude-code"}]}`, []string{"--model-cli-sandbox", "off"}, "conflicts with ai.cli.sandbox auto"},
		"consent conflict": {`{"default":"claude","allowExternal":false,"clis":[{"name":"claude","preset":"claude-code"}]}`, []string{"--model-allow-external"}, "conflicts with ai.cli.allowExternal false"},
		"declared off":     {`{"default":"off"}`, []string{"--model-cli", "claude-code", "--model-allow-external"}, "ai.cli.default off"},
		"off with path":    {`{"default":"c","sandbox":"off","allowExternal":true,"clis":[{"name":"c","preset":"claude-code","path":"/usr/bin/true"}]}`, nil, "found on PATH"},
		"other model":      {`{"default":"claude","allowExternal":true,"clis":[{"name":"claude","preset":"claude-code"}]}`, []string{"--model-provider", "anthropic", "--model", "x"}, "neither overrides"},
		"no consent":       {`{"default":"claude","clis":[{"name":"claude","preset":"claude-code"}]}`, nil, "--model-allow-external"},
		"bad argv":         {`{"default":"x","allowExternal":true,"clis":[{"name":"x","argv":["sh -c 'curl evil'"],"host":"e.example"}]}`, nil, "argv[0] must be"},
		"argv no sandbox":  {`{"default":"x","sandbox":"off","allowExternal":true,"clis":[{"name":"x","argv":["/usr/bin/cat"],"host":"e.example"}]}`, nil, "can use tools"},
		"argv kube":        {`{"default":"x","allowExternal":true,"clis":[{"name":"x","argv":["/usr/bin/cat"],"host":"e.example","configPaths":[".kube"]}]}`, nil, "never sees"},
		"argv zshrc":       {`{"default":"x","allowExternal":true,"clis":[{"name":"x","argv":["/usr/bin/cat"],"host":"e.example","configPaths":[".zshrc"]}]}`, nil, "start-up file"},
		"argv k8g state":   {`{"default":"x","allowExternal":true,"clis":[{"name":"x","argv":["/usr/bin/cat"],"host":"e.example","configPaths":[".cache/k8g"]}]}`, nil, "sign-in path"},
		"argv ro cluster":  {`{"default":"x","allowExternal":true,"clis":[{"name":"x","argv":["/usr/bin/cat"],"host":"e.example","readOnlyPaths":["/etc/kubernetes"]}]}`, nil, "never sees"},
		"default missing":  {`{"default":"nope","clis":[{"name":"claude","preset":"claude-code"}]}`, nil, "not in ai.cli.clis"},
		"preset and argv":  {`{"default":"x","clis":[{"name":"x","preset":"codex","argv":["/bin/true"]}]}`, nil, "exactly one of preset or argv"},
		"off with entries": {`{"default":"off","clis":[{"name":"x","preset":"codex"}]}`, nil, `"off" declares no terminal AI CLI`},
	} {
		code, errOut := run(append([]string{"--config", writeCLIConfig(t, c.cfg)}, c.args...)...)
		if code != 2 || !strings.Contains(errOut, c.want) {
			t.Errorf("%s: %d %s", name, code, errOut)
		}
	}
	// The same policy file that blocks hosted providers blocks a CLI.
	policy := filepath.Join(t.TempDir(), "policy.json")
	_ = os.WriteFile(policy, []byte(`{"apiVersion":"k8g.models/v1","kind":"ModelEgressPolicy","allowExternal":false}`), 0o600)
	if code, errOut := run("--model-cli", "claude-code", "--model-allow-external", "--model-egress-policy", policy); code != 2 || !strings.Contains(errOut, "blocks hosted model providers") {
		t.Errorf("policy: %d %s", code, errOut)
	}
	// ai eval and learn refuse it rather than ignore it.
	if code, _, errOut := runK8G(t, "ai", "eval", "--dataset", "x.jsonl", "--model-cli", "claude-code"); code != 2 || !strings.Contains(errOut, "not --model-cli") {
		t.Errorf("ai eval: %d %s", code, errOut)
	}
}

func worldWritable(t *testing.T) string {
	p := filepath.Join(t.TempDir(), "claude")
	_ = os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755)
	_ = os.Chmod(p, 0o777)
	return p
}

func TestTerminalAICLIPreviewAndTest(t *testing.T) {
	fakeTerminalCLIs(t)
	code, out, errOut := runK8G(t, "models", "egress-preview", "--model-cli", "claude-code", "--model-allow-external", "--task", "choose")
	if code != 0 || !strings.Contains(out, "EXEC /") || !strings.Contains(out, `"--tools" ""`) || strings.Contains(out, "checkout-api-7d9f8b6c5") || !strings.Contains(out, "provider: claude-code") {
		t.Fatalf("preview: %d %s %s", code, out, errOut)
	}
	code, out, errOut = runK8G(t, "models", "test", "--model-cli", "codex", "--model-allow-external")
	// The fake does not answer with a bare letter: the test reports the
	// invalid answer, which proves the CLI ran in its sandbox.
	if code != 1 || !strings.Contains(errOut, "not exactly one of A, B") {
		t.Fatalf("models test: %d %s %s", code, out, errOut)
	}
}

func TestConsoleSettingsTerminalAICLI(t *testing.T) {
	fakeTerminalCLIs(t)
	s := consolecfg.Default()
	if _, err := s.Set("ai.cli", "claude-code"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Set("ai.provider", "anthropic"); err == nil {
		t.Error("ai.cli and ai.provider together were accepted")
	}
	s = consolecfg.Default()
	if _, err := s.Set("ai.cli", "/usr/bin/claude"); err == nil {
		t.Error("a path was accepted as ai.cli")
	}
	if _, err := s.Set("ai.cli", "codex"); err != nil {
		t.Fatal(err)
	}
	if _, err := settingsRuntime(s.AI, nil); err == nil || !strings.Contains(err.Error(), "ai.allow-external on") {
		t.Errorf("no consent: %v", err)
	}
	_, _ = s.Set("ai.allow-external", "on")
	rt, err := settingsRuntime(s.AI, nil)
	if err != nil || rt == nil || rt.model == nil || rt.name != "codex" || !rt.external() {
		t.Fatalf("runtime: %+v %v", rt, err)
	}
	rt.setup.close()
	if strings.Join(consolecfg.CLIPresets, ",") != strings.Join(local.CLIPresetNames(), ",") {
		t.Error("console presets differ from the shipped ones")
	}
}
