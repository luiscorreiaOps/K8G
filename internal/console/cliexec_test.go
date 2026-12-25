// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package console

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAllowlistIsClosed(t *testing.T) {
	ok := map[string][]string{
		"doctor":                              {"doctor"},
		"k8g version":                         {"version"},
		"explain":                             {"explain"},
		"explain pod.crash-loop":              {"explain", "pod.crash-loop"},
		"cases list --status open --limit 5":  {"cases", "list", "--status=open", "--limit=5"},
		"cases list --status=OPEN":            {"cases", "list", "--status=OPEN"},
		"cases show --id inc-1:a.b":           {"cases", "show", "--id=inc-1:a.b"},
		"cases metrics --since 30d":           {"cases", "metrics", "--since=30d"},
		"cases verify":                        {"cases", "verify"},
		"incidents list --lifecycle resolved": {"incidents", "list", "--lifecycle=resolved"},
		"incidents show --id abc":             {"incidents", "show", "--id=abc"},
		"incidents report --id abc":           {"incidents", "report", "--id=abc"},
		"ask list":                            {"ask", "list"},
		"ask tools":                           {"ask", "tools"},
		"models list":                         {"models", "list"},
		"console settings show":               {"console", "settings", "show"},
		"CASES LIST":                          {"cases", "list"},
	}
	for in, want := range ok {
		r, why := parseCLI(strings.Fields(in))
		if why != "" {
			t.Errorf("%q refused: %s", in, why)
			continue
		}
		got := append(append([]string(nil), r.spec.path...), r.args...)
		if strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("%q gave %v, want %v", in, got, want)
		}
	}
	refused := []string{
		"", "k8g", "scan", "watch", "serve", "remediate", "remediate apply", "investigate demo/pod/x", "incidents", "incidents --db x",
		"cases ack --id x", "cases resolve --id x", "cases assign --id x --owner y", "config export --out x", "config import --replace x",
		"console settings set ai.model x", "models test", "learn build", "mcp", "operator", "integrations test",
		"doctor;rm -rf /", "doctor ; rm -rf /", "doctor $(id)", "doctor `id`", "doctor | sh", "doctor && id", "doctor > /tmp/x",
		"explain ../../etc/passwd", "explain a/b", "explain pod.crash-loop extra", "explain $(id)", "explain 'x'",
		"cases list --out x", "cases list --replace", "cases list --db /tmp/other.db", "cases list -o json", "cases list --status",
		"cases list --status bogus", "cases list --status open --status resolved", "cases list --owner a;b", "cases list --owner $(id)",
		"cases list --namespace ../x", "cases show", "cases show --id", "cases show --id ../x", "cases show --id a/b",
		"cases list --limit " + strings.Repeat("9", 200), "explain " + strings.Repeat("a", 129), "doctor --fix", "doctor --kubeconfig /x",
		"doctor --context prod", "doctor --model-endpoint http://evil", "version --output json", "ask list --text x", "ask workload/why-down x",
		"models list --model-config /etc/x", "console settings show --console-settings /x",
		"cases list " + strings.Repeat("--limit 1 ", 20), "doctor\x00", "doctor\u202e", "cases list --owner a\u202eb",
	}
	for _, in := range refused {
		if r, why := parseCLI(strings.Fields(in)); why == "" {
			t.Errorf("%q was accepted as %v %v", in, r.spec.path, r.args)
		}
	}
}

func TestCLIArgumentsAreStrict(t *testing.T) {
	for _, a := range []string{"open", "inc-1", "2026-01-01T00:00:00Z", "a.b:c@d+e=f", "30d"} {
		if !cliArgOK(a) {
			t.Errorf("%q refused", a)
		}
	}
	for _, a := range []string{"", "a b", "a;b", "$x", "`x`", "a/b", "..", "a..b", "a|b", "a&b", "a>b", "a<b", "a'b", "a\"b", "a\\b", "a\nb", "a\tb", "a\x00", "é", "a\u202eb", strings.Repeat("a", 129)} {
		if cliArgOK(a) {
			t.Errorf("%q accepted", a)
		}
	}
	for _, p := range []string{"--kubeconfig=/k/.kube/config", "--context=a b", "--db=/tmp/x.db"} {
		if !passOK(p) {
			t.Errorf("pass-through %q refused", p)
		}
	}
	for _, p := range []string{"kubeconfig=x", "--x", "--a b", "--db=x\ny", "--db=\u202ex", "--db=" + strings.Repeat("x", maxPassLen)} {
		if passOK(p) {
			t.Errorf("pass-through %q accepted", p)
		}
	}
}

func runnerFixture(t *testing.T) (*runnerSource, *model) {
	src := &runnerSource{fixture(t), newFakeRunner()}
	return src, start(t, src, caps[0], 100, 30)
}

func TestConsoleRunsAllowlistedCommandsWithItsFlags(t *testing.T) {
	src, m := runnerFixture(t)
	src.fakeRunner.setup.Pass = func(path []string) []string {
		if path[0] == "doctor" {
			return []string{"--context=lab", "--kubeconfig=/k/config"}
		}
		return nil
	}
	command("doctor")(t, m)
	got := strings.Join(src.fakeRunner.lastRun(), " ")
	if got != "doctor --context=lab --kubeconfig=/k/config --namespace=demo --no-progress --color=never" {
		t.Fatalf("argv: %s", got)
	}
	v := stripStyle(view(m))
	for _, want := range []string{"COMMAND", "k8g doctor", "exit 0", "cluster-connection"} {
		if !strings.Contains(v, want) {
			t.Fatalf("output page lacks %q:\n%s", want, v)
		}
	}
	if len(src.fakeRunner.logged) != 1 || !strings.HasPrefix(src.fakeRunner.logged[0], "doctor ") || !strings.Contains(src.fakeRunner.logged[0], "exit=0 ok") {
		t.Fatalf("logged: %v", src.fakeRunner.logged)
	}
	// All namespaces pass -A; a replay passes no scope.
	src.fakeSource.scope = "*"
	command("doctor")(t, m)
	if !strings.Contains(strings.Join(src.fakeRunner.lastRun(), " "), "--all-namespaces") {
		t.Fatal("scope * passes --all-namespaces")
	}
	src.fakeRunner.setup.Live = false
	command("doctor")(t, m)
	if strings.Contains(strings.Join(src.fakeRunner.lastRun(), " "), "namespace") {
		t.Fatal("a replay passes no scope")
	}
	// A refused pass-through stops the run.
	src.fakeRunner.setup.Pass = func([]string) []string { return []string{"--db=x\ny"} }
	n := len(src.fakeRunner.ran)
	command("version")(t, m)
	if len(src.fakeRunner.ran) != n || !strings.Contains(flash(m), "refused") {
		t.Fatalf("a bad pass-through must stop the run: %q", flash(m))
	}
}

func TestDBCommandsNeedTheConsolesDB(t *testing.T) {
	src, m := runnerFixture(t)
	command("cases list")(t, m)
	if len(src.fakeRunner.ran) != 0 || !strings.Contains(flash(m), "--db") {
		t.Fatalf("without --db: %q", flash(m))
	}
	src.fakeRunner.setup.DB = filepath.Join(t.TempDir(), "missing.db")
	command("incidents list")(t, m)
	if len(src.fakeRunner.ran) != 0 || !strings.Contains(flash(m), "not a readable database") {
		t.Fatalf("a missing --db file is never created by a run: %q", flash(m))
	}
	if _, err := os.Stat(src.fakeRunner.setup.DB); err == nil {
		t.Fatal("the db file was created")
	}
	db := filepath.Join(t.TempDir(), "k.db")
	if err := os.WriteFile(db, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	src.fakeRunner.setup.DB = db
	src.fakeRunner.setup.Pass = func(path []string) []string { return []string{"--db=" + db} }
	command("incidents list --limit 3")(t, m)
	if got := strings.Join(src.fakeRunner.lastRun(), " "); got != "incidents list --limit=3 --db="+db+" --color=never" {
		t.Fatalf("argv: %s", got)
	}
	// :incidents alone is still the screen; a wrong subcommand says how.
	command("incidents")(t, m)
	if screenName(m) != "Incidents" {
		t.Fatalf(":incidents alone: %s", screenName(m))
	}
	command("cases nope")(t, m)
	if !strings.Contains(flash(m), "usage: :cases") {
		t.Fatalf("usage: %q", flash(m))
	}
	// slo and sla commands the console does not run say how, rather than
	// becoming a question to Ask K8G.
	for _, in := range []string{"slo check", "sla check", "slo validate", "slo", "sla"} {
		before := len(src.fakeRunner.ran)
		command(in)(t, m)
		word := strings.Fields(in)[0]
		if !strings.Contains(flash(m), "usage: :"+word) || len(src.fakeRunner.ran) != before || screenName(m) == "Ask K8G" {
			t.Fatalf("%q: %q on %s", in, flash(m), screenName(m))
		}
	}
}

func TestCommandOutputIsSanitizedAndCut(t *testing.T) {
	src, m := runnerFixture(t)
	hostile := "\x1b]0;owned\x07\x1b[2J\x1b[31mred\x1b[0m \u202eevil\u202c \x00nul\x07bell\x1b[?1049l\r\noverwritten\rshown\n\tTAB\n" + strings.Repeat("w", 9000) + "\n"
	src.fakeRunner.out["version"] = RunOutput{Output: []byte(hostile), Exit: 3, Cut: true}
	command("version")(t, m)
	checkFrame(t, m, 100, 30)
	v := stripStyle(view(m))
	for _, bad := range []string{"owned", "\u202e", "\x00", "\x07", "overwritten"} {
		if strings.Contains(v, bad) {
			t.Fatalf("output kept %q:\n%q", bad, v)
		}
	}
	for _, want := range []string{"red", "evil", "shown", "        TAB", "exit 3", "output cut at 2 MiB or 20000 lines"} {
		if !strings.Contains(v, want) {
			t.Fatalf("output lost %q:\n%s", want, v)
		}
	}
	if !strings.Contains(src.fakeRunner.logged[0], "exit=3 failed") {
		t.Fatalf("logged %v", src.fakeRunner.logged)
	}
	lines := sanitizeOutput([]byte(hostile))
	for _, l := range lines {
		if len([]rune(l)) > maxLineRunes {
			t.Fatalf("a line of %d runes", len([]rune(l)))
		}
	}
	// Long lines are cut at the edge, not wrapped; Shift+right reads on.
	before := view(m)
	drive(t, m, key("end"))
	drive(t, m, key("shift+right"))
	if view(m) == before || !strings.Contains(m.lay.position, "from column 9") {
		t.Fatalf("sideways scroll: %q", m.lay.position)
	}
	checkFrame(t, m, 100, 30)
	drive(t, m, key("shift+left"))
	drive(t, m, key("shift+left"))
	if m.s.stack[len(m.s.stack)-1].hoff != 0 {
		t.Fatal("scrolling back stops at the first column")
	}
}

func TestCommandRunIsCancellableAndOneAtATime(t *testing.T) {
	src, m := runnerFixture(t)
	src.fakeRunner.block = make(chan struct{})
	src.fakeRunner.started = make(chan struct{}, 1)
	cmds := m.update(keyMsg{key: ":", runes: []rune(":")})
	_ = cmds
	m.update(keyMsg{runes: []rune("doctor")})
	work := m.update(keyMsg{key: "enter"})
	if len(work) != 1 || len(m.s.running) != 1 || m.s.running[0].kind != "run" {
		t.Fatalf("the run must be one background job: %d %v", len(work), m.s.running)
	}
	if !strings.Contains(view(m), "running k8g doctor") {
		t.Fatal("the header shows the run")
	}
	done := make(chan any)
	go func() { done <- work[0]() }()
	<-src.fakeRunner.started
	// A second run is refused while one runs.
	m.update(keyMsg{key: ":", runes: []rune(":")})
	m.update(keyMsg{runes: []rune("version")})
	if extra := m.update(keyMsg{key: "enter"}); len(extra) != 0 || !strings.Contains(flash(m), "still running") {
		t.Fatalf("a second run must wait: %q", flash(m))
	}
	drive(t, m, key("x"))
	select {
	case msg := <-done:
		drive(t, m, msg)
	case <-time.After(5 * time.Second):
		t.Fatal("x did not cancel the run")
	}
	if len(m.s.running) != 0 || !strings.Contains(flash(m), "cancelled") || screenName(m) == "Command" {
		t.Fatalf("after cancel: %v %q %s", m.s.running, flash(m), screenName(m))
	}
	if !strings.Contains(strings.Join(src.fakeRunner.logged, ";"), "cancelled") {
		t.Fatalf("a cancelled run is logged: %v", src.fakeRunner.logged)
	}
}

func TestTimedOutRunSaysSo(t *testing.T) {
	src, m := runnerFixture(t)
	src.fakeRunner.out["doctor"] = RunOutput{Output: []byte("partial\n"), Exit: -1, TimedOut: true, Err: errors.New("stopped after 2m0s")}
	command("doctor")(t, m)
	if v := stripStyle(view(m)); !strings.Contains(v, "stopped after") || !strings.Contains(v, "partial") {
		t.Fatalf("timeout page:\n%s", v)
	}
	if !strings.Contains(src.fakeRunner.logged[0], "timeout") {
		t.Fatalf("logged %v", src.fakeRunner.logged)
	}
	src.fakeRunner.out["version"] = RunOutput{Exit: -1, Err: errors.New("exec: no such file")}
	command("version")(t, m)
	if !strings.Contains(flash(m), "did not run") {
		t.Fatalf("a run that could not start: %q", flash(m))
	}
}

func TestRunStoppedAtTheCapShowsWhatItPrinted(t *testing.T) {
	src, m := runnerFixture(t)
	src.fakeRunner.out["doctor"] = RunOutput{Output: []byte("first\n"), Exit: -1, Cut: true, Err: errors.New("stopped: the output passed the cap")}
	command("doctor")(t, m)
	if v := stripStyle(view(m)); screenName(m) != "Command" || !strings.Contains(v, "stopped at the output cap") || !strings.Contains(v, "first") {
		t.Fatalf("cut run:\n%s", v)
	}
	if !strings.Contains(src.fakeRunner.logged[0], "cut") {
		t.Fatalf("logged %v", src.fakeRunner.logged)
	}
}

func TestNoRunnerOrMissingBinary(t *testing.T) {
	m := start(t, fixture(t), caps[0], 80, 24)
	command("doctor")(t, m)
	if !strings.Contains(flash(m), "cannot run k8g commands") {
		t.Fatalf("no runner: %q", flash(m))
	}
	src, m := runnerFixture(t)
	src.fakeRunner.setup.Missing = "the k8g binary was not found"
	command("doctor")(t, m)
	if len(src.fakeRunner.ran) != 0 || !strings.Contains(flash(m), "not found") {
		t.Fatalf("missing binary: %q", flash(m))
	}
}

func TestCommandOutputRendersAtEverySize(t *testing.T) {
	for _, c := range caps {
		for _, sz := range [][2]int{{50, 12}, {80, 24}, {200, 60}} {
			src := &runnerSource{fixture(t), newFakeRunner()}
			var b strings.Builder
			for i := range 300 {
				b.WriteString("row " + strings.Repeat("x", i%150) + " ✓ ─ end\n")
			}
			src.fakeRunner.out["doctor"] = RunOutput{Output: []byte(b.String())}
			m := start(t, src, c, sz[0], sz[1])
			command("doctor")(t, m)
			for range 20 {
				checkFrame(t, m, sz[0], sz[1])
				drive(t, m, key("pgdown"))
			}
			if !c.Unicode && strings.ContainsAny(stripStyle(view(m)), "✓─") {
				t.Fatalf("ASCII output kept Unicode glyphs:\n%s", view(m))
			}
		}
	}
}

func TestPlainModeRunsCommandsToo(t *testing.T) {
	src := &runnerSource{fixture(t), newFakeRunner()}
	var out strings.Builder
	in := strings.NewReader(":version\n:doctor;id\nq\n")
	if err := RunPlain(context.Background(), src, caps[1], in, &out, 100); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "k8g 0.1.0-test") || !strings.Contains(out.String(), "unknown command doctor;id") {
		t.Fatalf("plain run:\n%s", out.String())
	}
}

func TestAllowlistSelectionAndSRECommands(t *testing.T) {
	ok := map[string][]string{
		"k8g select --status failing,pending --kind pod":       {"select", "--status=failing,pending", "--kind=pod"},
		"k8g select --selector app=web,tier=db --compare":      {"select", "--selector=app=web,tier=db", "--compare"},
		"k8g select --owner deployment/web --rows 0":           {"select", "--owner=deployment/web", "--rows=0"},
		"k8g correlate --status failing --with node/node-3":    {"correlate", "--status=failing", "--with=node/node-3"},
		"k8g correlate --with shop/Deployment/db --window 30m": {"correlate", "--with=shop/Deployment/db", "--window=30m"},
		"slo list":                              {"slo", "list"},
		"slo status --at 2026-12-01T00:00:00Z":  {"slo", "status", "--at=2026-12-01T00:00:00Z"},
		"sla report --period 2026-Q4":           {"sla", "report", "--period=2026-Q4"},
		"sla status --period previous":          {"sla", "status", "--period=previous"},
		"rightsize":                             {"rightsize"},
		"slo status checkout-availability":      {"slo", "status", "checkout-availability"},
		"sla report crm-gold --period previous": {"sla", "report", "crm-gold", "--period=previous"},
	}
	for in, want := range ok {
		r, why := parseCLI(strings.Fields(in))
		if why != "" {
			t.Errorf("%q refused: %s", in, why)
			continue
		}
		if got := append(append([]string(nil), r.spec.path...), r.args...); strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("%q gave %v, want %v", in, got, want)
		}
	}
	for _, in := range []string{
		"k8g select --refs-file /etc/passwd", "k8g select --file /x", "k8g select --status bogus", "k8g select --status failing,bogus",
		"k8g select --owner a/b/c/d", "k8g select --owner ../x", "k8g select --owner a;b/c", "k8g select --selector a=b;id", "k8g select -l app=web",
		"k8g select --ref shop/Pod/x", "k8g select -o json", "k8g correlate", "k8g correlate --with x", "k8g correlate --with a/b --with c/d",
		"slo validate", "slo check", "sla check", "sla validate", "slo status --sre-file /x", "slo status --prometheus-url http://x", "slo status --db x",
		"sla report --out x", "sla report --period a/b", "rightsize --apply", "rightsize --namespace x", "rightsize --prometheus-endpoint http://x",
		"rightsize --file /x", "rightsize --timezone America/Sao_Paulo", "rightsize a/b/c/d", "rightsize ../x", "rightsize x;y/z", "rightsize --rank cost",
		"rightsize deployment/a deployment/b", "rightsize --patch=true", "rightsize -o yaml",
		"slo list checkout", "sla list x", "slo status ../x", "slo status a;b", "slo status $(id)", "sla status a/b",
		"slo status a b c d e f g h i",
	} {
		if r, why := parseCLI(strings.Fields(in)); why == "" {
			t.Errorf("%q was accepted as %v %v", in, r.spec.path, r.args)
		}
	}
}

func TestSelectAndCorrelateRunOnlyAsK8G(t *testing.T) {
	src := &runnerSource{fixture(t), newFakeRunner()}
	m := start(t, src, caps[0], 120, 40)
	// :select is the console's own marking; :k8g select runs the CLI.
	command("select crash")(t, m)
	if len(src.ran) != 0 {
		t.Fatalf(":select ran a command: %v", src.ran)
	}
	command("k8g select --status failing")(t, m)
	if got := src.lastRun(); len(got) == 0 || got[0] != "select" {
		t.Fatalf(":k8g select: %v %q", got, flash(m))
	}
	// slo and sla need the console's --sre-file.
	n := len(src.ran)
	command("slo list")(t, m)
	if len(src.ran) != n || !strings.Contains(flash(m), "--sre-file") {
		t.Fatalf("slo without --sre-file: %v %q", src.ran, flash(m))
	}
	src.setup.SRE = true
	command("slo list")(t, m)
	if got := src.lastRun(); len(got) == 0 || got[0] != "slo" {
		t.Fatalf("slo list: %v %q", got, flash(m))
	}
	command("ask tools")(t, m)
	if got := src.lastRun(); len(got) < 2 || got[1] != "tools" {
		t.Fatalf("ask tools: %v %q", got, flash(m))
	}
	command("rightsize deployment/web --patch")(t, m)
	if got := src.lastRun(); len(got) == 0 || got[0] != "rightsize" || got[1] != "deployment/web" {
		t.Fatalf("rightsize: %v %q", got, flash(m))
	}
}

// With a file, :doctor still checks the kubeconfig, and its page says so.
func TestDoctorFromAFileSaysWhatItChecks(t *testing.T) {
	src := &runnerSource{fixture(t), newFakeRunner()}
	src.setup.Live = false
	m := start(t, src, caps[0], 120, 40)
	command("doctor")(t, m)
	if v := stripStyle(view(m)); !strings.Contains(v, "doctor checks the current kubeconfig and context, not the file") {
		t.Fatalf("doctor page:\n%s", v)
	}
	src.setup.Live = true
	command("doctor")(t, m)
	if v := stripStyle(view(m)); strings.Contains(v, "not the file") {
		t.Fatalf("live doctor page:\n%s", v)
	}
}

// rightsize, which reads up to five minutes of usage history, gets the
// long bound; every other run the short one.
func TestRunTimeoutPerCommand(t *testing.T) {
	if RunTimeoutFor([]string{"rightsize", "--rank=waste"}) != LongRunTimeout || LongRunTimeout <= 5*time.Minute {
		t.Fatal("rightsize gets more than its five-minute history read")
	}
	for _, a := range [][]string{{"slo", "status"}, {"doctor"}, nil} {
		if RunTimeoutFor(a) != RunTimeout {
			t.Fatalf("%v", a)
		}
	}
}
