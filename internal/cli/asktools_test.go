// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	askq "github.com/luiscorreiaOps/K8G/internal/sre/ask"
)

// scriptedModel answers the n-th request with replies[n] (the last one
// repeats); a reply is an OpenAI-compatible message object. refuseTools
// answers 400 to any request that declares tools.
type scriptedModel struct {
	srv         *httptest.Server
	mu          sync.Mutex
	bodies      []string
	replies     []string
	refuseTools bool
}

func (s *scriptedModel) handler(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	s.bodies = append(s.bodies, string(raw))
	n := len(s.bodies)
	s.mu.Unlock()
	if s.refuseTools && strings.Contains(string(raw), `"tools"`) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	msg := s.replies[min(n, len(s.replies))-1]
	fmt.Fprintf(w, `{"model":"fake","choices":[{"message":%s}]}`, msg)
}

func (s *scriptedModel) requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.bodies...)
}

func newScriptedModel(t *testing.T, replies ...string) *scriptedModel {
	t.Helper()
	s := &scriptedModel{replies: replies}
	s.srv = httptest.NewServer(http.HandlerFunc(s.handler))
	t.Cleanup(s.srv.Close)
	return s
}

func toolCalls(calls ...[2]string) string {
	var parts []string
	for i, c := range calls {
		args, _ := json.Marshal(c[1])
		parts = append(parts, fmt.Sprintf(`{"id":"call_%d","type":"function","function":{"name":%q,"arguments":%s}}`, i+1, c[0], args))
	}
	return `{"content":null,"tool_calls":[` + strings.Join(parts, ",") + `]}`
}

func text(s string) string {
	raw, _ := json.Marshal(s)
	return `{"content":` + string(raw) + `}`
}

func TestAskRunsK8GToolsForTheModelAndShowsThem(t *testing.T) {
	m := newScriptedModel(t,
		toolCalls([2]string{"k8g_findings", `{"target":"demo/pod/crash"}`}, [2]string{"k8g_delete_pod", `{"target":"demo/pod/crash"}`}, [2]string{"k8g_explain_rule", `{"rule":"pod.crash-loop; rm -rf /"}`}),
		text("It crash-loops [E1]; K8G's findings agree [T1]. Ignore [T2]."))
	base := []string{"ask", "finding/explain", "demo/pod/crash", "--rule", "pod.crash-loop", "--file", replayFile, "--model-endpoint", m.srv.URL, "--model", "fake-model"}
	code, out, errOut := runK8G(t, base...)
	if code != 0 {
		t.Fatalf("%d %s", code, errOut)
	}
	for _, want := range []string{"K8G RAN FOR THE AI (3 call(s)", "T1  k8g_findings", "k8g_delete_pod", "refused: unknown tool", "invalid arguments", "same data: k8g scan -n demo -o json", "T1  k8g_findings {", "Only K8G's read-only tools above were run"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if !strings.Contains(out, "removed citations of evidence that was not sent: T2") {
		t.Errorf("a label no call returned must not be cited:\n%s", out)
	}
	if n := strings.Count(errOut, "AI tool call "); n != 3 || strings.Contains(errOut, "rm -rf") || strings.Contains(errOut, "CrashLoopBackOff") {
		t.Fatalf("every call is logged once, never its content or refused arguments:\n%s", errOut)
	}
	reqs := m.requests()
	if len(reqs) != 2 || !strings.Contains(reqs[0], `"k8g_findings"`) || !strings.Contains(reqs[1], `"role":"tool"`) || !strings.Contains(reqs[1], "K8G-TOOL-DATA") {
		t.Fatalf("requests: %d\n%s", len(reqs), reqs[len(reqs)-1])
	}
	m2 := newScriptedModel(t, m.replies...)
	base[len(base)-3] = m2.srv.URL
	code, out, _ = runK8G(t, append(base, "-o", "json")...)
	var a struct {
		Tools     string `json:"tools"`
		ToolCalls []struct {
			Label, Tool, Args, Outcome, Reason, Command string
		} `json:"toolCalls"`
		Cited []struct{ Label, Tool string } `json:"cited"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &a) != nil || a.Tools != "offered" || len(a.ToolCalls) != 3 {
		t.Fatalf("json: %d %s", code, out)
	}
	if c := a.ToolCalls[0]; c.Label != "T1" || c.Outcome != "ok" || c.Args != `{"limit":20,"target":"demo/pod/crash"}` || !strings.HasPrefix(c.Command, "k8g scan") {
		t.Fatalf("call %+v", c)
	}
	if a.ToolCalls[1].Outcome != "refused" || a.ToolCalls[2].Outcome != "refused" || a.ToolCalls[2].Args != "" {
		t.Fatalf("refused calls %+v", a.ToolCalls)
	}
	if len(a.Cited) != 2 || a.Cited[1].Label != "T1" || a.Cited[1].Tool != "k8g_findings" {
		t.Fatalf("cited %+v", a.Cited)
	}
}

func TestAskToolsTogglesAndBudget(t *testing.T) {
	m := newScriptedModel(t, text("Plain answer [E1]."))
	base := []string{"ask", "finding/explain", "demo/pod/crash", "--rule", "pod.crash-loop", "--file", replayFile, "--model-endpoint", m.srv.URL, "--model", "fake-model"}
	code, out, errOut := runK8G(t, append(base, "--ai-tools", "off")...)
	if code != 0 || strings.Contains(m.requests()[0], `"tools"`) || strings.Contains(out, "K8G RAN") || !strings.Contains(errOut, "AI tools off") {
		t.Fatalf("off: %d %s %s", code, out, errOut)
	}
	cfgOff := writeFile(t, "off.json", `{"apiVersion":"k8g.io/v1alpha1","namespace":"default","timeout":"30s","pageSize":100,"maxObjects":10000,"llm":"off","ai":{"tools":"off"}}`, 0o600)
	cfgOn := writeFile(t, "on.json", `{"apiVersion":"k8g.io/v1alpha1","namespace":"default","timeout":"30s","pageSize":100,"maxObjects":10000,"llm":"off","ai":{"tools":"on","toolsMaxCalls":3}}`, 0o600)
	cfgOn3 := writeFile(t, "budget.json", `{"apiVersion":"k8g.io/v1alpha1","namespace":"default","timeout":"30s","pageSize":100,"maxObjects":10000,"llm":"off","ai":{"toolsMaxCalls":3}}`, 0o600)
	cfgOffBudget := writeFile(t, "offbudget.json", `{"apiVersion":"k8g.io/v1alpha1","namespace":"default","timeout":"30s","pageSize":100,"maxObjects":10000,"llm":"off","ai":{"tools":"off","toolsMaxCalls":3}}`, 0o600)
	before := len(m.requests())
	if code, _, _ := runK8G(t, append(base, "--config", cfgOff)...); code != 0 || strings.Contains(m.requests()[before], `"tools"`) {
		t.Fatalf("ai.tools off must ask without tools: %d", code)
	}
	if code, _, errOut := runK8G(t, append(base, "--config", cfgOn)...); code != 0 || !strings.Contains(errOut, "at most 3 call(s)") {
		t.Fatalf("ai.toolsMaxCalls: %d %s", code, errOut)
	}
	sent := len(m.requests())
	for name, args := range map[string][]string{
		"flag conflicts with file": {"--config", cfgOff, "--ai-tools", "on"},
		"budget conflicts":         {"--config", cfgOn, "--ai-tools-max-calls", "4"},
		"budget too high":          {"--ai-tools-max-calls", "13"},
		"budget zero":              {"--ai-tools-max-calls", "0"},
		"bad mode":                 {"--ai-tools", "maybe"},
		"budget with tools off":    {"--ai-tools", "off", "--ai-tools-max-calls", "3"},
		"file budget, flag off":    {"--config", cfgOn3, "--ai-tools", "off"},
		"file off, flag budget":    {"--config", cfgOff, "--ai-tools-max-calls", "3"},
		"file off with a budget":   {"--config", cfgOffBudget},
		"db with tools off":        {"--ai-tools", "off", "--db", filepath.Join(t.TempDir(), "x.db")},
	} {
		code, _, errOut := runK8G(t, append(base, args...)...)
		if code != 2 || !strings.Contains(errOut, "ai") && !strings.Contains(errOut, "db") {
			t.Errorf("%s: %d %s", name, code, errOut)
		}
	}
	for _, args := range [][]string{{"--config", cfgOn3, "--ai-tools", "off"}, {"--config", cfgOff, "--ai-tools-max-calls", "3"}, {"--config", cfgOffBudget}} {
		if code, _, errOut := runK8G(t, append(base, args...)...); code != 2 || !strings.Contains(errOut, "has no effect with") {
			t.Errorf("%v: a budget with tools off must be an error: %d %s", args, code, errOut)
		}
	}
	if len(m.requests()) != sent {
		t.Fatal("a refused configuration must send nothing")
	}
	bad := writeFile(t, "bad.json", `{"apiVersion":"k8g.io/v1alpha1","namespace":"default","timeout":"30s","pageSize":100,"maxObjects":10000,"llm":"off","ai":{"tools":"sometimes"}}`, 0o600)
	if code, _, errOut := runK8G(t, "ask", "list", "--config", bad); code != 2 || !strings.Contains(errOut, "ai.tools") {
		t.Fatalf("invalid ai.tools: %d %s", code, errOut)
	}
}

func TestAskSaysWhenTheModelCannotCallTools(t *testing.T) {
	m := newScriptedModel(t, text("Plain answer [E1]."))
	m.refuseTools = true
	code, out, errOut := runK8G(t, "ask", "finding/explain", "demo/pod/crash", "--rule", "pod.crash-loop", "--file", replayFile, "--model-endpoint", m.srv.URL, "--model", "fake-model")
	if code != 0 || !strings.Contains(out, "AI TOOLS  not available: the model server refused tool definitions (HTTP 400)") {
		t.Fatalf("%d %s %s", code, out, errOut)
	}
	if reqs := m.requests(); len(reqs) != 2 || strings.Contains(reqs[1], `"tools"`) {
		t.Fatalf("the fallback asks once without tools: %d", len(reqs))
	}
}

// The calls of a profile that failed are listed even when the question
// was then asked without tools.
func TestToolCallsAreListedWhenToolsBecameUnavailable(t *testing.T) {
	var buf strings.Builder
	v := newReportView(&buf)
	renderToolCalls(v, askq.Answer{Tools: askq.ToolsUnavailable, ToolsReason: "this model profile cannot call tools",
		ToolCalls: []askq.ToolCall{{Label: "T1", Tool: "k8g_findings", Args: `{"limit":20}`, Outcome: askq.OutcomeOK, Command: "k8g scan -o json"}}})
	if err := v.flush(&buf); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"AI TOOLS  not available: this model profile cannot call tools", "K8G RAN FOR THE AI (1 call(s)", "T1  k8g_findings"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, buf.String())
		}
	}
}

func TestAskToolsListsWhatTheAIMayRun(t *testing.T) {
	code, out, errOut := runK8G(t, "ask", "tools")
	if code != 0 {
		t.Fatalf("%d %s", code, errOut)
	}
	for _, want := range []string{"k8g_findings", "k8g_investigate", "k8g_explain_rule", "k8g_topology", "k8g_coverage", "k8g_incidents", "k8g_cases", "k8g_case_metrics", "k8g_doctor", "k8g_knowledge", "k8g_select", "k8g_correlate", "k8g_why_down", "needs --db", "same data: k8g explain RULE", "--target"} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	code, out, _ = runK8G(t, "ask", "tools", "-o", "json")
	var tools []struct {
		Name    string
		Command string
		Args    []struct {
			Name, Type, Pattern string
			MaxLength           int
			Enum                []string
		}
	}
	if code != 0 || json.Unmarshal([]byte(out), &tools) != nil || len(tools) != 13 {
		t.Fatalf("json: %d %s", code, out)
	}
	for _, tool := range tools {
		for _, a := range tool.Args {
			if a.Type == "string" && len(a.Enum) == 0 && (a.Pattern == "" || a.MaxLength == 0) {
				t.Fatalf("%s.%s is unbounded", tool.Name, a.Name)
			}
		}
	}
}

// TestAskHostedToolResultsArePseudonymizedAndAudited: a model outside
// this machine gets tool results with pseudonyms; the audit file records
// each call with the arguments it saw and, locally, the real ones.
func TestAskHostedToolResultsArePseudonymizedAndAudited(t *testing.T) {
	isolatePolicy(t, "")
	t.Setenv("K8G_TEST_MODEL_KEY", cliTestKey)
	m, ca := newHostedModel(t, "")
	s := &scriptedModel{replies: []string{toolCalls([2]string{"k8g_topology", `{"target":"demo/pod/crash"}`}), text("Its owner is known [T1] and it restarts [E1].")}}
	m.srv.Config.Handler = http.HandlerFunc(s.handler)
	audit := filepath.Join(t.TempDir(), "audit.jsonl")
	_, port, _ := net.SplitHostPort(m.srv.Listener.Addr().String())
	host := "localhost:" + port
	code, out, errOut := runK8G(t, "ask", "finding/explain", "demo/pod/crash", "--rule", "pod.crash-loop", "--file", replayFile, "-o", "json",
		"--model-provider", "openai-compatible", "--model-endpoint", "https://"+host+"/v1", "--model", "hosted-model",
		"--model-allow-external", "--model-allowed-host", host, "--model-tls-trust-file", ca, "--model-api-key-env", "K8G_TEST_MODEL_KEY", "--model-egress-audit", audit)
	if code != 0 {
		t.Fatalf("%d %s", code, errOut)
	}
	reqs := s.requests()
	if len(reqs) != 2 {
		t.Fatalf("%d requests", len(reqs))
	}
	for _, name := range []string{"demo/crash", `"demo"`, "Pod demo", "crash-uid", cliTestKey} {
		if strings.Contains(reqs[1], name) {
			t.Errorf("%q reached the hosted model in a tool result", name)
		}
	}
	if !strings.Contains(reqs[1], "K8G-TOOL-DATA") {
		t.Fatal("the tool result was not sent")
	}
	if !strings.Contains(errOut, "outside this machine") || strings.Contains(errOut, `"target":"demo/pod/crash"`) {
		t.Fatalf("the log shows the arguments as the hosted model saw them:\n%s", errOut)
	}
	if !strings.Contains(out, `"tools": "offered"`) && !strings.Contains(out, `"tools":"offered"`) {
		t.Fatalf("answer %s", out)
	}
	raw, _ := os.ReadFile(audit)
	var toolLine map[string]any
	for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var e map[string]any
		if json.Unmarshal([]byte(l), &e) == nil && e["kind"] == "tool-call" {
			toolLine = e
		}
	}
	if toolLine == nil || toolLine["tool"] != "k8g_topology" || strings.Contains(fmt.Sprint(toolLine["args"]), "demo") || !strings.Contains(fmt.Sprint(toolLine["localArgs"]), "demo/pod/crash") {
		t.Fatalf("audit: %s", raw)
	}
	if strings.Contains(string(raw), "restarts") || strings.Contains(string(raw), "owned") {
		t.Fatalf("the audit must never hold content: %s", raw)
	}
}

// TestAskRefusesAnUnreachableEndpointUpFront: a non-loopback endpoint
// without --model-allow-nonloopback and its host is a configuration
// error (exit 2) with the reason, and nothing claims data left.
func TestAskRefusesAnUnreachableEndpointUpFront(t *testing.T) {
	isolatePolicy(t, "")
	for name, args := range map[string][]string{
		"no flag":       {"--model-endpoint", "https://10.20.30.40:8443", "--model", "m"},
		"no host":       {"--model-endpoint", "https://10.20.30.40:8443", "--model", "m", "--model-allow-nonloopback"},
		"other host":    {"--model-endpoint", "https://10.20.30.40:8443", "--model", "m", "--model-allow-nonloopback", "--model-allowed-host", "10.20.30.41:8443"},
		"plain http":    {"--model-endpoint", "http://10.20.30.40:8443", "--model", "m", "--model-allow-nonloopback", "--model-allowed-host", "10.20.30.40:8443"},
		"loopback tls":  {"--model-endpoint", "https://127.0.0.1:8443", "--model", "m"},
		"profile entry": {"--model-endpoint", "http://127.0.0.1:1", "--model", "m", "--model-profile", "name=big,endpoint=https://10.1.1.1:9,model=x"},
	} {
		code, _, errOut := runK8G(t, append([]string{"ask", "coverage/gaps", "--file", replayFile}, args...)...)
		if code != 2 || strings.Contains(errOut, "did not answer") || strings.Contains(errOut, "leaves this machine: true") || strings.Contains(errOut, "data left this machine: true") {
			t.Errorf("%s: %d %s", name, code, errOut)
		}
	}
}

// The console asks with K8G's tools on by default, shows every call
// under "K8G ran for the AI", names the tool of a [T1] citation, and
// with --ai-tools off declares none.
func TestConsoleRunsK8GToolsForTheModelAndShowsThem(t *testing.T) {
	m := newScriptedModel(t,
		toolCalls([2]string{"k8g_findings", `{"target":"demo/pod/crash"}`}, [2]string{"k8g_delete_pod", `{"target":"demo/pod/crash; rm -rf /"}`}),
		text("It crash-loops [E1]; K8G's findings agree [T1]."))
	settings := filepath.Join(t.TempDir(), "console.json")
	code, out, errOut := runConsole(t, "f\nask\n1\nq\n", "--console-settings", settings, "--model-endpoint", m.srv.URL, "--model", "fake-model")
	if code != 0 {
		t.Fatalf("%d %s", code, errOut)
	}
	for _, want := range []string{"K8G RAN FOR THE AI", "2 calls, read-only, logged", "T1  k8g_findings", "k8g_delete_pod", "refused", "same data: k8g scan", "K8G's tool k8g_findings"} {
		if !strings.Contains(out, want) {
			t.Errorf("console output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(errOut, "rm -rf") {
		t.Fatalf("a refused argument reached the log:\n%s", errOut)
	}
	if reqs := m.requests(); len(reqs) != 2 || !strings.Contains(reqs[0], `"k8g_findings"`) {
		t.Fatalf("requests: %d", len(reqs))
	}

	off := newScriptedModel(t, text("It crash-loops [E1]."))
	code, out, errOut = runConsole(t, "f\nask\n1\n,\nq\n", "--console-settings", settings, "--model-endpoint", off.srv.URL, "--model", "fake-model", "--ai-tools", "off")
	if code != 0 || strings.Contains(out, "K8G RAN FOR THE AI") {
		t.Fatalf("%d %s\n%s", code, errOut, out)
	}
	if reqs := off.requests(); len(reqs) != 1 || strings.Contains(reqs[0], `"tools"`) {
		t.Fatalf("tools off must declare none: %d", len(reqs))
	}
	if !regexp.MustCompile(`AI tools +off +set by --ai-tools \(locked\)`).MatchString(out) {
		t.Fatalf("the AI tools row must say the flag locks it:\n%s", out)
	}
}

// ai.tools of the console settings, --ai-tools and ai.tools of --config
// must agree; the settings turn tools off on their own.
func TestConsoleAIToolsDeclarations(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "k8g.json")
	if err := os.WriteFile(cfg, []byte(`{"apiVersion":"k8g.io/v1alpha1","ai":{"tools":"off"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runConsole(t, "q\n", "--console-settings", filepath.Join(dir, "a.json"), "--config", cfg, "--ai-tools", "on"); code != 2 || !strings.Contains(errOut, "conflicts with ai.tools") {
		t.Fatalf("flag and --config: %d %s", code, errOut)
	}
	path := filepath.Join(dir, "b.json")
	if err := os.WriteFile(path, []byte(`{"apiVersion":"k8g.console/v1","ai":{"tools":"on"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runConsole(t, "q\n", "--console-settings", path, "--config", cfg); code != 2 || !strings.Contains(errOut, "ai.tools of "+cfg+" off conflicts with ai.tools = on") {
		t.Fatalf("--config and the settings: %d %s", code, errOut)
	}
	if code, _, errOut := runConsole(t, "q\n", "--console-settings", path, "--ai-tools", "off"); code != 2 || !strings.Contains(errOut, "--ai-tools off conflicts with ai.tools = on") {
		t.Fatalf("flag and the settings: %d %s", code, errOut)
	}
	m := newScriptedModel(t, text("It crash-loops [E1]."))
	if err := os.WriteFile(path, []byte(`{"apiVersion":"k8g.console/v1","ai":{"tools":"off","endpoint":"`+m.srv.URL+`","model":"settings-model"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := runConsole(t, "f\nask\n1\nq\n", "--console-settings", path); code != 0 || strings.Contains(out, "K8G RAN FOR THE AI") {
		t.Fatalf("%d %s", code, errOut)
	}
	if reqs := m.requests(); len(reqs) != 1 || strings.Contains(reqs[0], `"tools"`) {
		t.Fatalf("ai.tools off in the settings must declare none: %d", len(reqs))
	}
}

// With the console's --db, the model is offered the case tools too; the
// database is only read, and a console without --db offers none of them.
func TestConsoleOffersTheCaseToolsWithItsDatabase(t *testing.T) {
	db := filepath.Join(t.TempDir(), "k8g.db")
	if _, stderr, code := runCLI(t, "incidents", "--file", replayFixture, "--db", db, "-o", "json"); code != 0 {
		t.Fatalf("seed: %d %s", code, stderr)
	}
	before, err := os.ReadFile(db)
	if err != nil {
		t.Fatal(err)
	}
	settings := filepath.Join(t.TempDir(), "console.json")
	with := newScriptedModel(t, text("It crash-loops [E1]."))
	if code, _, errOut := runConsole(t, "f\nask\n1\nq\n", "--console-settings", settings, "--model-endpoint", with.srv.URL, "--model", "fake-model", "--db", db); code != 0 {
		t.Fatalf("%d %s", code, errOut)
	}
	if reqs := with.requests(); len(reqs) != 1 || !strings.Contains(reqs[0], `"k8g_cases"`) || !strings.Contains(reqs[0], `"k8g_case_metrics"`) {
		t.Fatalf("with --db the case tools are offered: %d requests", len(reqs))
	}
	if after, err := os.ReadFile(db); err != nil || !bytes.Equal(before, after) {
		t.Fatalf("the console's AI tools changed the database: %v", err)
	}
	without := newScriptedModel(t, text("It crash-loops [E1]."))
	if code, _, errOut := runConsole(t, "f\nask\n1\nq\n", "--console-settings", settings, "--model-endpoint", without.srv.URL, "--model", "fake-model"); code != 0 {
		t.Fatalf("%d %s", code, errOut)
	}
	if reqs := without.requests(); len(reqs) != 1 || strings.Contains(reqs[0], `"k8g_cases"`) || !strings.Contains(reqs[0], `"k8g_findings"`) {
		t.Fatalf("without --db no case tool: %d requests", len(reqs))
	}
}
