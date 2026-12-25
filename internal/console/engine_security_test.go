// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package console

import (
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/sre/ask"
)

// The k8g ask command shown for typed words quotes them for a shell, so
// copying it never runs what they say.
func TestEngineAskCLINamesTheLanguage(t *testing.T) {
	lang := "pt-BR"
	e := &Engine{Language: func() string { return lang }}
	tgt := domain.ResourceRef{Kind: "Deployment", Namespace: "shop", Name: "checkout"}
	if got := e.AskCLI(QuestionWhyDown, &tgt, ""); got != "k8g ask workload/why-down shop/Deployment/checkout --language pt-BR" {
		t.Fatal(got)
	}
	lang = "en"
	if got := e.AskCLI("", nil, "it's down; rm -rf"); got != `k8g ask --text 'it'\''s down; rm -rf'` {
		t.Fatal(got)
	}
}

// What K8G ran for the AI is shown as data: a tool name, arguments or a
// reason carrying escapes or markup never reach the terminal raw.
func TestToolCallsAreShownAsData(t *testing.T) {
	m := start(t, fixture(t), caps[0], 120, 40)
	s := st(m)
	plain := func(ls []line) string {
		var b strings.Builder
		for _, l := range ls {
			b.WriteString(l.plain() + "\n")
		}
		return b.String()
	}
	if got := linesOf(s.toolLines(ask.Answer{Tools: ask.ToolsOff})); got != nil {
		t.Fatalf("tools off shows nothing: %q", plain(got))
	}
	if got := plain(linesOf(s.toolLines(ask.Answer{Tools: ask.ToolsOffered}))); !strings.Contains(got, "the model ran none") {
		t.Fatalf("offered, none run: %q", got)
	}
	if got := plain(linesOf(s.toolLines(ask.Answer{Tools: ask.ToolsUnavailable, ToolsReason: "the server refused tools"}))); !strings.Contains(got, "the server refused tools; asked once, without tools") {
		t.Fatalf("unavailable: %q", got)
	}
	a := ask.Answer{Tools: ask.ToolsOffered, ToolCalls: []ask.ToolCall{
		{Label: "T1", Tool: "k8g_findings", Args: `{"target":"demo/pod/crash"}`, Command: "k8g scan -n demo -o json", Outcome: ask.OutcomeOK, Cached: true, DurationMS: 3, Bytes: 120},
		{Tool: "k8g_delete_pod\x1b[31m", Outcome: ask.OutcomeRefused, Reason: "unknown tool\x1b]0;owned\x07", DurationMS: 0},
	}}
	got := plain(linesOf(s.toolLines(a)))
	for _, want := range []string{"K8G RAN FOR THE AI", "2 calls, read-only, logged", `T1  k8g_findings {"target":"demo/pod/crash"}`, "ok (cached); 3ms, 120 bytes", "same data: k8g scan -n demo -o json", "--  k8g_delete_pod", "refused: unknown tool"} {
		if !strings.Contains(got, want) {
			t.Errorf("lacks %q:\n%s", want, got)
		}
	}
	if strings.ContainsAny(got, "\x1b\x07") {
		t.Fatalf("raw escapes reached the screen: %q", got)
	}
	if c := citedText(ask.Citation{Label: "T1", Tool: "k8g_findings", Summary: "3 findings"}); c != "from K8G's tool k8g_findings: 3 findings" {
		t.Fatalf("cited: %q", c)
	}
	if c := citedText(ask.Citation{Label: "T1", Tool: "k8g_findings", Summary: "k8g_findings {}"}); c != "K8G's tool k8g_findings {}" {
		t.Fatalf("cited: %q", c)
	}
}

// linesOf drops toolLines' copies.
func linesOf(l []line, _ map[int]string) []line { return l }
