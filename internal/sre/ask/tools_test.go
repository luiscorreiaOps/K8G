// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package ask

import (
	"context"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/llm/local"
)

// fakeTools is a broker stand-in: calls and results are fixed.
type fakeTools struct {
	calls []ToolCall
	text  string
	// received, when set, are the calls of the answering attempt (a
	// Router failed over after the others).
	received []ToolCall
}

func (f *fakeTools) Specs() []local.ToolSpec { return []local.ToolSpec{{Name: "k8g_findings"}} }
func (f *fakeTools) MaxRounds() int          { return 3 }
func (f *fakeTools) Run(context.Context, local.ToolCall) local.ToolResult {
	return local.ToolResult{Text: f.text}
}
func (f *fakeTools) Primer() string    { return "K8G TOOLS PRIMER" }
func (f *fakeTools) Calls() []ToolCall { return f.calls }
func (f *fakeTools) Received() []ToolCall {
	if f.received != nil {
		return f.received
	}
	return f.calls
}
func (f *fakeTools) ResultText() string { return f.text }

// toolModel answers with tools when it can: it runs one call through the
// runner, then replies.
type toolModel struct {
	fakeModel
	toolErr error
	systems []string
}

func (m *toolModel) AnswerWithTools(ctx context.Context, task, system, prompt string, maxTokens int, tools local.ToolRunner) (string, error) {
	m.systems = append(m.systems, system)
	if m.toolErr != nil {
		return "", m.toolErr
	}
	tools.Run(ctx, local.ToolCall{Name: "k8g_findings"})
	return m.reply, nil
}

func TestAskWithToolsCitesToolResults(t *testing.T) {
	b, r := replay(t)
	f := finding(t, r, "pod.crash-loop")
	q, _ := Lookup("finding/explain")
	tools := &fakeTools{text: "result from host k8g-example.internal", calls: []ToolCall{
		{Label: "T1", Tool: "k8g_findings", Args: `{"rule":"pod.crash-loop"}`, Outcome: OutcomeOK, Bytes: 40},
		{Tool: "k8g_delete_pod", Outcome: OutcomeRefused, Reason: "unknown tool"},
	}}
	m := &toolModel{fakeModel: fakeModel{reply: "It crash-loops [E1] and K8G confirms it [T1]; not [T2] or [T9] and see k8g-example.internal."}}
	a, err := AskWithTools(context.Background(), m, "tm", false, q, FromFinding(f, b), Options{}, tools)
	if err != nil {
		t.Fatal(err)
	}
	if a.Status != StatusAnswered || a.Tools != ToolsOffered || len(a.ToolCalls) != 2 {
		t.Fatalf("answer %+v", a)
	}
	if !strings.Contains(m.systems[0], "K8G TOOLS PRIMER") {
		t.Fatal("the system prompt must carry the tools primer")
	}
	if len(a.Cited) != 2 || a.Cited[0].Label != "E1" || a.Cited[1].Label != "T1" || a.Cited[1].Tool != "k8g_findings" || !strings.Contains(a.Cited[1].Summary, "pod.crash-loop") {
		t.Fatalf("citations %+v", a.Cited)
	}
	if strings.Join(a.UnknownCitations, ",") != "T2,T9" || strings.Contains(a.Lines[0], "[T2]") {
		t.Fatalf("a label of a refused or never-run call must not count: %v %q", a.UnknownCitations, a.Lines)
	}
}

func TestAskWithToolsRefusesFakeToolCitations(t *testing.T) {
	b, r := replay(t)
	q, _ := Lookup("finding/explain")
	tools := &fakeTools{}
	m := &toolModel{fakeModel: fakeModel{reply: "Proven by [T1], [T2] and [T3]."}}
	a, err := AskWithTools(context.Background(), m, "tm", false, q, FromFinding(finding(t, r, "pod.crash-loop"), b), Options{}, tools)
	if err != nil {
		t.Fatal(err)
	}
	if a.Status != StatusRefused {
		t.Fatalf("citations of tool results that never came back must refuse the answer: %+v", a)
	}
}

func TestAskWithToolsFallsBackWithoutTools(t *testing.T) {
	b, r := replay(t)
	q, _ := Lookup("finding/explain")
	s := FromFinding(finding(t, r, "pod.crash-loop"), b)
	m := &toolModel{fakeModel: fakeModel{reply: "Plain [E1]."}, toolErr: &local.ToolsUnavailableError{Reason: "the model server refused tool definitions (HTTP 400)"}}
	a, err := AskWithTools(context.Background(), m, "tm", false, q, s, Options{}, &fakeTools{})
	if err != nil || a.Tools != ToolsUnavailable || !strings.Contains(a.ToolsReason, "HTTP 400") || a.Status != StatusAnswered {
		t.Fatalf("%+v %v", a, err)
	}
	if strings.Contains(m.fakeModel.systems[0], "PRIMER") {
		t.Fatal("the fallback question must not offer tools")
	}
	plain := &fakeModel{reply: "Plain [E1]."}
	a, err = AskWithTools(context.Background(), plain, "pm", false, q, s, Options{}, &fakeTools{})
	if err != nil || a.Tools != ToolsUnavailable || a.ToolsReason != "this model cannot call tools" {
		t.Fatalf("a model without tool support: %+v %v", a, err)
	}
	a, err = Ask(context.Background(), plain, "pm", false, q, s)
	if err != nil || a.Tools != ToolsOff || a.ToolCalls != nil {
		t.Fatalf("Ask is tools off: %+v %v", a, err)
	}
}

// A result only an earlier model profile got (the Router failed over
// after it) cannot be cited by the profile that answered.
func TestAskWithToolsCitesOnlyWhatTheAnsweringAttemptGot(t *testing.T) {
	b, r := replay(t)
	q, _ := Lookup("finding/explain")
	s := FromFinding(finding(t, r, "pod.crash-loop"), b)
	earlier := ToolCall{Label: "T1", Tool: "k8g_findings", Args: `{"rule":"pod.crash-loop"}`, Outcome: OutcomeOK, Bytes: 40}
	tools := &fakeTools{text: "result", calls: []ToolCall{earlier}, received: []ToolCall{}}
	m := &toolModel{fakeModel: fakeModel{reply: "It crash-loops [E1] and K8G confirms it [T1]."}}
	a, err := AskWithTools(context.Background(), m, "tm", false, q, s, Options{}, tools)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(a.UnknownCitations, ",") != "T1" || len(a.ToolCalls) != 1 {
		t.Fatalf("T1 went to another profile: %+v", a)
	}
}

// When the question is asked again without tools, no tool result may be
// cited, yet every call that ran is still listed.
func TestAskWithoutToolsAfterCallsCitesNoToolResult(t *testing.T) {
	b, r := replay(t)
	q, _ := Lookup("finding/explain")
	s := FromFinding(finding(t, r, "pod.crash-loop"), b)
	ran := ToolCall{Label: "T1", Tool: "k8g_findings", Args: `{"rule":"pod.crash-loop"}`, Outcome: OutcomeOK, Bytes: 40}
	m := &toolModel{fakeModel: fakeModel{reply: "It crash-loops [E1], see [T1]."}, toolErr: &local.ToolsUnavailableError{Reason: "this model profile cannot call tools"}}
	a, err := AskWithTools(context.Background(), m, "tm", false, q, s, Options{}, &fakeTools{text: "result", calls: []ToolCall{ran}})
	if err != nil {
		t.Fatal(err)
	}
	if a.Tools != ToolsUnavailable || strings.Join(a.UnknownCitations, ",") != "T1" || len(a.ToolCalls) != 1 {
		t.Fatalf("%+v", a)
	}
}

// TestCommandsStopAtProse: a suggested command ends at a conjunction or
// at a new sentence, so the read-only one is not run on into the next
// words, and a command named after the conjunction is still judged.
func TestCommandsStopAtProse(t *testing.T) {
	for line, want := range map[string][]string{
		"kubectl describe pod crash -n demo and kubectl delete pod crash": {"kubectl describe pod crash -n demo|true", "kubectl delete pod crash|false"},
		"Run kubectl logs crash -n demo --previous to see why it exits.":  {"kubectl logs crash -n demo --previous|true"},
		"kubectl get events -n demo. Then compare the times.":             {"kubectl get events -n demo|true"},
		"kubectl get pods -n demo then check the node":                    {"kubectl get pods -n demo|true"},
		"kubectl get pods and rm -rf /tmp/x":                              {"kubectl get pods|true", "rm -rf /tmp/x|false"},
		"kubectl get pods; rm -rf /tmp/x and more":                        {"kubectl get pods; rm -rf /tmp/x|false"},
		"kubectl get pods | sh and then nothing":                          {"kubectl get pods | sh|false"},
		"kubectl get secret db -o yaml and decode it":                     {"kubectl get secret db -o yaml|false"},
		"kubectl describe pod web or kubectl logs web":                    {"kubectl describe pod web|true", "kubectl logs web|true"},
	} {
		got := commands(line)
		var have []string
		for _, c := range got {
			have = append(have, c.Text+"|"+map[bool]string{true: "true", false: "false"}[c.ReadOnly])
		}
		if strings.Join(have, "\n") != strings.Join(want, "\n") {
			t.Errorf("%q:\n got %q\nwant %q", line, have, want)
		}
	}
}
