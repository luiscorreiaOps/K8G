// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package cli

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/luiscorreiaOps/K8G/internal/consolecfg"
)

// asK8G makes this test binary act as k8g when the console runs itself
// (os.Executable is the test binary): a run never starts the tests again.
const asK8G = "K8G_CLI_TEST_AS_K8G"

// actAsK8G runs k8g and exits when this process is a console run of the
// test binary. TestMain (modelcli_test.go) calls it; a test whose
// console runs commands sets asK8G with t.Setenv, so other tests that
// re-execute the binary as a helper still run their test.
func actAsK8G() {
	if os.Getenv(asK8G) == "1" {
		os.Exit(Execute(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
	}
}

// consoleCmd is the console command of a fresh tree with args parsed.
func consoleCmd(t *testing.T, args ...string) *cobra.Command {
	t.Helper()
	root := New(&strings.Builder{}, &strings.Builder{})
	cmd, _, err := root.Find([]string{"console"})
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.ParseFlags(args); err != nil {
		t.Fatal(err)
	}
	return cmd
}

func TestConsolePassesOnlyTheFlagsACommandTakes(t *testing.T) {
	cmd := consoleCmd(t, "--kubeconfig", "/k/config", "--context", "lab", "--model-endpoint", "http://127.0.0.1:9", "--model", "m", "--model-allowed-host", "a:1", "--model-allowed-host", "b:2", "--namespace", "shop")
	r := newConsoleRun(cmd, "/data/k.db", "", "", "/s/console.json")
	got := func(path ...string) string { return strings.Join(r.pass(path), " ") }
	if g := got("doctor"); g != "--context=lab --kubeconfig=/k/config --model=m --model-allowed-host=a:1 --model-allowed-host=b:2 --model-endpoint=http://127.0.0.1:9" {
		t.Fatalf("doctor: %s", g)
	}
	for _, path := range [][]string{{"version"}, {"explain"}, {"ask", "list"}} {
		if g := got(path...); strings.Contains(g, "kubeconfig") || strings.Contains(g, "context") {
			t.Fatalf("%v got cluster flags: %s", path, g)
		}
	}
	if g := got("cases", "list"); !strings.Contains(g, "--db=/data/k.db") || strings.Contains(g, "kubeconfig") {
		t.Fatalf("cases list: %s", g)
	}
	if g := got("incidents", "list"); !strings.Contains(g, "db=/data/k.db") {
		t.Fatalf("incidents list: %s", g)
	}
	if g := got("console", "settings", "show"); g != "--console-settings=/s/console.json" {
		t.Fatalf("console settings show: %s", g)
	}
	if g := got("models", "list"); strings.Contains(g, "kubeconfig") {
		t.Fatalf("models list: %s", g)
	}
	if g := got("no-such-command"); g != "" {
		t.Fatalf("unknown: %s", g)
	}
	// The namespace scope is the console's to pass, never a raw flag.
	if strings.Contains(got("doctor"), "--namespace") {
		t.Fatal("--namespace is passed by the console as its scope, not copied")
	}
}

func TestConsoleRunIsLoggedWithoutItsOutputOrPassedValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "console.json")
	cmd := consoleCmd(t, "--kubeconfig", "/secret/place/config")
	r := newConsoleRun(cmd, "", "", "", path)
	if err := r.record([]string{"doctor", "--kubeconfig=/secret/place/config", "--no-progress", "--color=never"}, 1, "failed"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(consolecfg.AuditPath(path))
	if err != nil {
		t.Fatal(err)
	}
	log := string(b)
	for _, want := range []string{`"event":"run"`, `"command":"k8g doctor --kubeconfig --no-progress --color=never"`, `"exitCode":1`, `"status":"failed"`, `"via":"console"`, `"actor":`} {
		if !strings.Contains(log, want) {
			t.Fatalf("audit lacks %s:\n%s", want, log)
		}
	}
	if strings.Contains(log, "/secret/place") {
		t.Fatalf("a passed-on value was logged:\n%s", log)
	}
}

func TestConsoleRunsItselfEndToEnd(t *testing.T) {
	path := filepath.Join(t.TempDir(), "console.json")
	t.Setenv("HOME", t.TempDir())
	t.Setenv(asK8G, "1")
	input := ":version\n:explain pod.crash-loop\nb\n:explain\n:cases list\n:doctor;id\n:k8g scan\n:cases list --out x\nq\n"
	code, out, errOut := runConsole(t, input, "--console-settings", path)
	if code != 0 {
		t.Fatalf("%d\n%s\n%s", code, out, errOut)
	}
	for _, want := range []string{"[COMMAND]  k8g version", "exit 0", "[EXPLAIN]  pod.crash-loop", "[COMMAND]  k8g explain", "--db", "unknown command doctor;id", "runs only", "--out"} {
		if !strings.Contains(out, want) {
			t.Fatalf("plain console lacks %q:\n%s", want, out)
		}
	}
	b, err := os.ReadFile(consolecfg.AuditPath(path))
	if err != nil {
		t.Fatal(err)
	}
	log := string(b)
	if strings.Count(log, `"event":"run"`) != 2 || !strings.Contains(log, `"command":"k8g version --color=never"`) {
		t.Fatalf("audit:\n%s", log)
	}
	if strings.Contains(log, "CrashLoopBackOff") {
		t.Fatal("the audit holds a run's output")
	}
}

func TestConsoleLanguageFlag(t *testing.T) {
	code, _, errOut := runConsole(t, "q\n", "--language", "klingon", "--console-settings", filepath.Join(t.TempDir(), "c.json"))
	if code != 2 || !strings.Contains(errOut, "--language: language must be en or pt-BR") {
		t.Fatalf("bad language: %d %s", code, errOut)
	}
	s := consolecfg.Default()
	s.AI.Language = "en"
	code, _, errOut = runConsole(t, "q\n", "--console-settings", writeSettings(t, s), "--language", "pt-BR")
	if code != 2 || !strings.Contains(errOut, "conflicts with ai.language") {
		t.Fatalf("conflict: %d %s", code, errOut)
	}
	code, out, errOut := runConsole(t, ",\nq\n", "--language", "pt-BR", "--console-settings", filepath.Join(t.TempDir(), "c.json"))
	if code != 0 || !strings.Contains(out, "Answer language") || !regexp.MustCompile(`pt-BR +set by --language \(locked\)`).MatchString(out) {
		t.Fatalf("locked: %d\n%s\n%s", code, out, errOut)
	}
}

// ai.language of --config locks the setting like --language, and the
// two, or --config and the settings, never override each other.
func TestConsoleLanguageOfConfig(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "k8g.json")
	if err := os.WriteFile(cfg, []byte(`{"apiVersion":"k8g.io/v1alpha1","ai":{"language":"pt-BR"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runConsole(t, ",\nq\n", "--config", cfg, "--console-settings", filepath.Join(t.TempDir(), "c.json"))
	if code != 0 || !regexp.MustCompile(`pt-BR +set by ai.language of`).MatchString(out) {
		t.Fatalf("locked: %d\n%s\n%s", code, out, errOut)
	}
	code, _, errOut = runConsole(t, "q\n", "--config", cfg, "--language", "en", "--console-settings", filepath.Join(t.TempDir(), "c.json"))
	if code != 2 || !strings.Contains(errOut, "--language en conflicts with ai.language of") {
		t.Fatalf("flag and config: %d %s", code, errOut)
	}
	s := consolecfg.Default()
	s.AI.Language = "en"
	code, _, errOut = runConsole(t, "q\n", "--config", cfg, "--console-settings", writeSettings(t, s))
	if code != 2 || !strings.Contains(errOut, "ai.language of "+cfg+" pt-BR conflicts with ai.language = en") {
		t.Fatalf("config and settings: %d %s", code, errOut)
	}
}

// select and correlate read the console's --file (or, live, get its
// cluster flags); slo and sla get --sre-file and --db only when the
// console has them.
func TestConsolePassesTheSnapshotAndDeclarations(t *testing.T) {
	cmd := consoleCmd(t, "--kubeconfig", "/k/config", "--context", "lab")
	r := newConsoleRun(cmd, "/data/k.db", "/snap.json", "/decl/sre.yaml", "/s/console.json")
	got := func(path ...string) string { return strings.Join(r.pass(path), " ") }
	for _, c := range []string{"select", "correlate"} {
		if g := got(c); g != "--file=/snap.json" {
			t.Fatalf("%s from a file: %s", c, g)
		}
	}
	for _, p := range [][]string{{"slo", "list"}, {"slo", "status"}, {"sla", "report"}} {
		if g := got(p...); g != "--sre-file=/decl/sre.yaml --db=/data/k.db" {
			t.Fatalf("%v: %s", p, g)
		}
	}
	if g := got("doctor"); strings.Contains(g, "--file") || strings.Contains(g, "sre-file") {
		t.Fatalf("doctor: %s", g)
	}
	if g := got("rightsize"); g != "--file=/snap.json" {
		t.Fatalf("rightsize without --prometheus-endpoint: %s", g)
	}
	r = newConsoleRun(consoleCmd(t, "--kubeconfig", "/k/config", "--prometheus-endpoint", "http://127.0.0.1:9090"), "/data/k.db", "/snap.json", "/decl/sre.yaml", "/s/console.json")
	if g := got("rightsize"); g != "--file=/snap.json --prometheus-endpoint=http://127.0.0.1:9090" {
		t.Fatalf("rightsize: %s", g)
	}
	for _, p := range [][]string{{"doctor"}, {"select"}, {"slo", "status"}} {
		if g := got(p...); strings.Contains(g, "prometheus") {
			t.Fatalf("%v got the Prometheus endpoint: %s", p, g)
		}
	}
	live := newConsoleRun(cmd, "", "", "", "/s/console.json")
	if g := strings.Join(live.pass([]string{"select"}), " "); g != "--context=lab --kubeconfig=/k/config" {
		t.Fatalf("live select: %s", g)
	}
	if g := strings.Join(live.pass([]string{"slo", "list"}), " "); g != "" {
		t.Fatalf("slo without --sre-file: %s", g)
	}
	if g := strings.Join(live.pass([]string{"rightsize"}), " "); g != "--context=lab --kubeconfig=/k/config" {
		t.Fatalf("live rightsize: %s", g)
	}
	// The values are logged by name only.
	path := filepath.Join(t.TempDir(), "console.json")
	r = newConsoleRun(cmd, "", "/private/snap.json", "/private/sre.yaml", path)
	if err := r.record([]string{"select", "--status=failing", "--file=/private/snap.json"}, 0, "ok"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(consolecfg.AuditPath(path)); strings.Contains(string(b), "/private") || !strings.Contains(string(b), "k8g select --status=failing --file") {
		t.Fatalf("audit: %s", b)
	}
}

// The console's selection and Ask K8G run on the real engines, as this
// binary, end to end: :k8g select runs the CLI on the console's file.
func TestConsoleSelectsAndAsksEndToEnd(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv(asK8G, "1")
	path := filepath.Join(t.TempDir(), "console.json")
	var out, errOut strings.Builder
	input := ":select status:failing\n:selection summary\nb\n:k8g select --status failing --rows 3\nb\n:meu app checkout caiu\n1\nn\nn\nq\n"
	code := executeWithInput(context.Background(), []string{"console", "--plain", "--file", "../../testdata/bundle-correlate.json", "--console-settings", path}, strings.NewReader(input), &out, &errOut)
	o := out.String()
	if code != 0 {
		t.Fatalf("%d\n%s\n%s", code, o, errOut.String())
	}
	for _, want := range []string{"6 marked", "CLI  k8g select --file ../../testdata/bundle-correlate.json --status failing", "[COMMAND]  k8g select --status=failing --rows=3", "exit 0",
		"Target: shop/Deployment/checkout", "k8g ask --text 'meu app checkout caiu'", "K8G's own answer", "POINTS TO"} {
		if !strings.Contains(o, want) {
			t.Fatalf("lacks %q:\n%s", want, o)
		}
	}
	b, err := os.ReadFile(consolecfg.AuditPath(path))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "meu app") || strings.Contains(string(b), "testdata") {
		t.Fatalf("the audit holds the typed text or a passed path:\n%s", b)
	}
}

// Every command the console runs gets its --config, made absolute, so a
// run follows the same declarations; the audit log names the flag only.
func TestConsolePassesItsConfigToEveryRun(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	r := newConsoleRun(consoleCmd(t, "--config", "k8g.json"), "", "", "", filepath.Join(dir, "console.json"))
	want := "--config=" + filepath.Join(dir, "k8g.json")
	for _, p := range [][]string{{"doctor"}, {"select"}, {"slo", "status"}, {"sla", "report"}, {"cases", "list"}, {"version"}} {
		g := r.pass(p)
		if len(g) == 0 || g[0] != want || strings.Count(strings.Join(g, " "), "--config") != 1 {
			t.Fatalf("%v: %v", p, g)
		}
	}
	if err := r.record(append([]string{"slo", "status"}, r.pass([]string{"slo", "status"})...), 0, "ok"); err != nil {
		t.Fatal(err)
	}
	logged, err := os.ReadFile(r.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logged), "k8g slo status --config") || strings.Contains(string(logged), "k8g.json") {
		t.Fatalf("audit line: %s", logged)
	}
	if g := newConsoleRun(consoleCmd(t), "", "", "", filepath.Join(dir, "c.json")).pass([]string{"doctor"}); strings.Contains(strings.Join(g, " "), "--config") {
		t.Fatalf("no --config given: %v", g)
	}
}

// A settings file and --language naming the same language in another
// case agree: the console starts.
func TestConsoleLanguageCaseDoesNotConflict(t *testing.T) {
	settings := filepath.Join(t.TempDir(), "console.json")
	if err := os.WriteFile(settings, []byte(`{"apiVersion":"k8g.console/v1","ai":{"language":"pt-br"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"pt-BR", "pt-br", "PT-BR"} {
		if code, _, errOut := runConsole(t, "q\n", "--console-settings", settings, "--language", flag); code != 0 || strings.Contains(errOut, "conflicts") {
			t.Fatalf("--language %s: %d %s", flag, code, errOut)
		}
	}
}
