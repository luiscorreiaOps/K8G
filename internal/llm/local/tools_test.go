// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package local

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeRunner records the calls a loop hands it and answers each with a
// result that names a registered resource, prepared through the call's
// egress like the broker does.
type fakeRunner struct {
	mu     sync.Mutex
	calls  []ToolCall
	rounds int
}

func (r *fakeRunner) Specs() []ToolSpec {
	return []ToolSpec{{Name: "k8g_findings", Description: "findings", Parameters: map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{"target": map[string]any{"type": "string"}}}}}
}

func (r *fakeRunner) MaxRounds() int {
	if r.rounds == 0 {
		return 4
	}
	return r.rounds
}

func (r *fakeRunner) Run(ctx context.Context, c ToolCall) ToolResult {
	r.mu.Lock()
	r.calls = append(r.calls, c)
	r.mu.Unlock()
	if c.Args == nil {
		return ToolResult{Text: "refused: invalid arguments", IsError: true}
	}
	text := "<<<K8G-TOOL-DATA T1\n" + `{"items":["Pod payments/checkout-api-7d9 restarts"]}` + "\nK8G-TOOL-DATA>>>"
	out, err := c.Egress.Prepare(text)
	if err != nil {
		return ToolResult{Text: "refused: " + err.Error(), IsError: true}
	}
	return ToolResult{Text: out}
}

func (r *fakeRunner) seen() []ToolCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]ToolCall(nil), r.calls...)
}

const toolData = `<<<K8G-DATA {"target":"Pod payments/checkout-api-7d9"} K8G-DATA>>>`

func registerNames(a Advisor) {
	a.Guard.RegisterNamespaces("payments")
	a.Guard.RegisterNames("checkout-api-7d9")
}

// wireCase is one provider's tool-calling exchange: a reply asking for
// one call and the final answer, and how to find the result in the
// second request.
type wireCase struct {
	provider Provider
	base     string
	call     func(args string) string
	answer   func(text string) string
	// result extracts the tool result text the second request carries.
	result func(t *testing.T, body map[string]any) string
	// choice extracts the tool choice of a request.
	choice func(body map[string]any) string
}

func toolWireCases() []wireCase {
	return []wireCase{
		{provider: ProviderOpenAICompatible, base: "/v1",
			call: func(args string) string {
				raw, _ := json.Marshal(args)
				return `{"choices":[{"message":{"content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"k8g_findings","arguments":` + string(raw) + `}}]}}]}`
			},
			answer: func(text string) string {
				raw, _ := json.Marshal(text)
				return `{"choices":[{"message":{"content":` + string(raw) + `}}],"usage":{"prompt_tokens":3,"completion_tokens":2}}`
			},
			result: func(t *testing.T, body map[string]any) string {
				msgs := body["messages"].([]any)
				m := msgs[len(msgs)-1].(map[string]any)
				if m["role"] != "tool" || m["tool_call_id"] != "call_1" {
					t.Fatalf("last message is not the tool result: %v", m)
				}
				a := msgs[len(msgs)-2].(map[string]any)
				if a["role"] != "assistant" || a["tool_calls"] == nil {
					t.Fatalf("the assistant's call is not repeated: %v", a)
				}
				return m["content"].(string)
			},
			choice: func(body map[string]any) string { s, _ := body["tool_choice"].(string); return s }},
		{provider: ProviderAnthropic, base: "",
			call: func(args string) string {
				return `{"type":"message","model":"m","content":[{"type":"text","text":"checking"},{"type":"tool_use","id":"toolu_1","name":"k8g_findings","input":` + args + `}],"stop_reason":"tool_use"}`
			},
			answer: func(text string) string {
				raw, _ := json.Marshal(text)
				return `{"type":"message","model":"m","content":[{"type":"text","text":` + string(raw) + `}],"usage":{"input_tokens":3,"output_tokens":2}}`
			},
			result: func(t *testing.T, body map[string]any) string {
				msgs := body["messages"].([]any)
				m := msgs[len(msgs)-1].(map[string]any)
				blocks := m["content"].([]any)
				b := blocks[0].(map[string]any)
				if m["role"] != "user" || b["type"] != "tool_result" || b["tool_use_id"] != "toolu_1" {
					t.Fatalf("last message is not the tool result: %v", m)
				}
				return b["content"].(string)
			},
			choice: func(body map[string]any) string {
				c, _ := body["tool_choice"].(map[string]any)
				s, _ := c["type"].(string)
				return s
			}},
		{provider: ProviderBedrock, base: "",
			call: func(args string) string {
				return `{"output":{"message":{"role":"assistant","content":[{"toolUse":{"toolUseId":"tu-1","name":"k8g_findings","input":` + args + `}}]}},"stopReason":"tool_use"}`
			},
			answer: func(text string) string {
				raw, _ := json.Marshal(text)
				return `{"output":{"message":{"role":"assistant","content":[{"text":` + string(raw) + `}]}},"usage":{"inputTokens":3,"outputTokens":2}}`
			},
			result: func(t *testing.T, body map[string]any) string {
				msgs := body["messages"].([]any)
				m := msgs[len(msgs)-1].(map[string]any)
				b := m["content"].([]any)[0].(map[string]any)["toolResult"].(map[string]any)
				if b["toolUseId"] != "tu-1" || b["status"] != "success" {
					t.Fatalf("last message is not the tool result: %v", m)
				}
				return b["content"].([]any)[0].(map[string]any)["text"].(string)
			},
			choice: func(body map[string]any) string {
				if body["toolConfig"] == nil {
					return ""
				}
				return "auto"
			}},
	}
}

// TestToolLoopPerProvider runs one call and one answer through each
// hosted wire format: the tools are declared, the call reaches the
// runner with the arguments as the model wrote them and the egress path,
// the result goes back pseudonymized, and the answer comes back with
// names restored.
func TestToolLoopPerProvider(t *testing.T) {
	for _, wc := range toolWireCases() {
		t.Run(string(wc.provider), func(t *testing.T) {
			var pseudo string
			f := newFakeProvider(t, func(n int, c captured) (int, http.Header, string) {
				if n == 1 {
					pseudo = pseudonymOf(t, c)
					return 200, nil, wc.call(`{"target":"` + pseudo + `"}`)
				}
				return 200, nil, wc.answer("pod " + pseudo + " restarts [T1]")
			})
			a := f.hosted(t, wc.provider, wc.base, nil)
			registerNames(a)
			r := &fakeRunner{}
			text, err := a.AnswerWithTools(context.Background(), "ask", "fixed system", toolData, 200, r)
			if err != nil {
				t.Fatal(err)
			}
			if text != "pod checkout-api-7d9 restarts [T1]" {
				t.Fatalf("answer %q", text)
			}
			calls := r.seen()
			if len(calls) != 1 || calls[0].Name != "k8g_findings" || calls[0].Egress == nil {
				t.Fatalf("calls %+v", calls)
			}
			if strings.Contains(string(calls[0].Args), "checkout-api-7d9") || calls[0].Egress.Restore(string(calls[0].Args)) != `{"target":"checkout-api-7d9"}` {
				t.Fatalf("args as written %s", calls[0].Args)
			}
			f.mu.Lock()
			reqs := append([]captured(nil), f.requests...)
			f.mu.Unlock()
			if len(reqs) != 2 {
				t.Fatalf("%d requests", len(reqs))
			}
			for _, q := range reqs {
				if strings.Contains(string(q.raw), "checkout-api-7d9") || strings.Contains(string(q.raw), "payments") {
					t.Fatalf("a real name reached the provider: %s", q.raw)
				}
				if !strings.Contains(string(q.raw), "k8g_findings") || wc.choice(q.body) == "" {
					t.Fatalf("tools not declared: %s", q.raw)
				}
			}
			if res := wc.result(t, reqs[1].body); !strings.Contains(res, "K8G-TOOL-DATA") || strings.Contains(res, "checkout-api-7d9") {
				t.Fatalf("result sent %q", res)
			}
		})
	}
}

// TestToolLoopLegacyLoopback: the original local client declares tools in
// the OpenAI shape, keeps chat_template_kwargs, sends no key and gives the
// runner no egress path (nothing leaves this machine).
func TestToolLoopLegacyLoopback(t *testing.T) {
	var bodies []map[string]any
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		mu.Lock()
		bodies = append(bodies, b)
		n := len(bodies)
		mu.Unlock()
		if r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "" {
			w.WriteHeader(400)
			return
		}
		if n == 1 {
			fmt.Fprint(w, `{"choices":[{"message":{"content":"","tool_calls":[{"id":"","function":{"name":"k8g_findings","arguments":{"target":"demo/pod/web"}}}]}}]}`)
			return
		}
		fmt.Fprint(w, `{"choices":[{"message":{"content":"done [T1]"}}]}`)
	}))
	defer srv.Close()
	a := Advisor{Endpoint: srv.URL, Model: "local", Timeout: 5 * time.Second}
	r := &fakeRunner{}
	text, err := a.AnswerWithTools(context.Background(), "ask", "sys", "data", 100, r)
	if err != nil || text != "done [T1]" {
		t.Fatalf("%q %v", text, err)
	}
	calls := r.seen()
	if len(calls) != 1 || calls[0].Egress != nil || string(calls[0].Args) != `{"target":"demo/pod/web"}` {
		t.Fatalf("calls %+v", calls)
	}
	if bodies[0]["chat_template_kwargs"] == nil || bodies[0]["tools"] == nil {
		t.Fatalf("first request %v", bodies[0])
	}
	msgs := bodies[1]["messages"].([]any)
	if id := msgs[2].(map[string]any)["tool_calls"].([]any)[0].(map[string]any)["id"]; id != "call_1" {
		t.Fatalf("a missing call ID gets a generated one: %v", id)
	}
}

// TestToolLoopBounds: a model that keeps calling gets exactly MaxRounds
// requests, the last one with tool_choice none and the final note, and
// no answer when it still gives none.
func TestToolLoopBounds(t *testing.T) {
	f := newFakeProvider(t, func(n int, c captured) (int, http.Header, string) {
		return 200, nil, `{"choices":[{"message":{"content":null,"tool_calls":[{"id":"c` + fmt.Sprint(n) + `","function":{"name":"k8g_findings","arguments":"{}"}}]}}]}`
	})
	a := f.hosted(t, ProviderOpenAICompatible, "/v1", nil)
	r := &fakeRunner{rounds: 3}
	_, err := a.AnswerWithTools(context.Background(), "ask", "s", "p", 100, r)
	var inv *InvalidOutputError
	if !errors.As(err, &inv) {
		t.Fatalf("a model that never answers fails: %v", err)
	}
	if n := f.calls.Load(); n != 3 {
		t.Fatalf("%d requests, want 3", n)
	}
	if got := len(r.seen()); got != 2 {
		t.Fatalf("calls of the last round must not run: %d", got)
	}
	last := f.last(t)
	if last.body["tool_choice"] != "none" || !strings.Contains(string(last.raw), "no more tool calls") {
		t.Fatalf("last request %s", last.raw)
	}
}

// TestToolLoopRejectsBadTurns: too many calls at once, a call ID with
// odd characters and an unparsable body are invalid envelopes; arguments
// that are not one object reach the runner as nil.
func TestToolLoopRejectsBadTurns(t *testing.T) {
	many := make([]string, 17)
	for i := range many {
		many[i] = fmt.Sprintf(`{"id":"c%d","function":{"name":"k8g_findings","arguments":"{}"}}`, i)
	}
	for name, body := range map[string]string{
		"too many calls": `{"choices":[{"message":{"tool_calls":[` + strings.Join(many, ",") + `]}}]}`,
		"bad id":         `{"choices":[{"message":{"tool_calls":[{"id":"c 1; rm -rf /","function":{"name":"k8g_findings","arguments":"{}"}}]}}]}`,
		"no name":        `{"choices":[{"message":{"tool_calls":[{"id":"c1","function":{"name":"","arguments":"{}"}}]}}]}`,
		"two choices":    `{"choices":[{"message":{"content":"a"}},{"message":{"content":"b"}}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeProvider(t, func(int, captured) (int, http.Header, string) { return 200, nil, body })
			a := f.hosted(t, ProviderOpenAICompatible, "/v1", nil)
			r := &fakeRunner{}
			if _, err := a.AnswerWithTools(context.Background(), "ask", "s", "p", 100, r); err == nil || len(r.seen()) != 0 {
				t.Fatalf("accepted: %v, %d calls", err, len(r.seen()))
			}
		})
	}
	for name, args := range map[string]string{"string": `"\"rm -rf /\""`, "array": `"[1,2]"`, "huge": `"{\"target\":\"` + strings.Repeat("a", 3000) + `\"}"`, "broken": `"{\"target\":"`} {
		t.Run("args "+name, func(t *testing.T) {
			f := newFakeProvider(t, func(n int, _ captured) (int, http.Header, string) {
				if n == 1 {
					return 200, nil, `{"choices":[{"message":{"tool_calls":[{"id":"c1","function":{"name":"k8g_findings","arguments":` + args + `}}]}}]}`
				}
				return 200, nil, `{"choices":[{"message":{"content":"ok"}}]}`
			})
			a := f.hosted(t, ProviderOpenAICompatible, "/v1", nil)
			r := &fakeRunner{}
			if _, err := a.AnswerWithTools(context.Background(), "ask", "s", "p", 100, r); err != nil {
				t.Fatal(err)
			}
			if c := r.seen(); len(c) != 1 || c[0].Args != nil {
				t.Fatalf("invalid arguments must reach the runner as nil: %+v", c)
			}
			if !strings.Contains(string(f.last(t).raw), `"arguments":"{}"`) {
				t.Fatalf("the repeated call must carry empty arguments: %s", f.last(t).raw)
			}
		})
	}
}

// TestToolsUnavailableFallsBack: a server that refuses tool definitions
// on the first request gives ToolsUnavailableError; a 401 does not.
func TestToolsUnavailableFallsBack(t *testing.T) {
	for code, want := range map[int]bool{400: true, 422: true, 501: true, 401: false, 500: false} {
		f := newFakeProvider(t, func(int, captured) (int, http.Header, string) { return code, nil, `{"error":"tools"}` })
		a := f.hosted(t, ProviderOpenAICompatible, "/v1", nil)
		_, err := a.AnswerWithTools(context.Background(), "ask", "s", "p", 100, &fakeRunner{})
		var tu *ToolsUnavailableError
		if errors.As(err, &tu) != want {
			t.Errorf("HTTP %d: %v", code, err)
		}
	}
}

// TestToolEgressDeniesAndAudits: a tool result naming a denied namespace
// is refused by Prepare, and Audit writes the sent and real arguments to
// the private audit file only.
func TestToolEgressDeniesAndAudits(t *testing.T) {
	policy := DefaultEgressPolicy()
	policy.DeniedNamespaces = []string{"secret-*"}
	g := testGuard(t, policy, nil)
	g.RegisterNamespaces("secret-ns", "shop")
	g.RegisterNames("web")
	e := g.ToolEgress("ask")
	if _, err := e.Prepare(`{"items":["Pod secret-ns/web"]}`); err == nil {
		t.Fatal("a denied namespace must refuse the result")
	}
	out, err := e.Prepare(`{"items":["Pod shop/web token=abcdef0123456789abcdef"]}`)
	if err != nil || strings.Contains(out, "shop") || strings.Contains(out, "abcdef0123456789") {
		t.Fatalf("prepared %q %v", out, err)
	}
	if !e.NamespaceDenied("secret-x") || e.NamespaceDenied("shop") {
		t.Fatal("deny check")
	}
	if e.Restore(e.Pseudonymize("shop/web")) != "shop/web" {
		t.Fatal("pseudonyms must restore")
	}
	file := filepath.Join(t.TempDir(), "audit.jsonl")
	a, err := OpenEgressAudit(file)
	if err != nil {
		t.Fatal(err)
	}
	g.Audit = a
	if ok, err := e.Audit(ToolAuditEntry{Tool: "k8g_findings", Args: e.Pseudonymize(`{"target":"shop/pod/web"}`), LocalArgs: `{"target":"shop/pod/web"}`, Outcome: "ok", Bytes: 10}); !ok || err != nil {
		t.Fatal(ok, err)
	}
	_ = a.Close()
	raw, _ := os.ReadFile(file)
	var line ToolAuditEntry
	if err := json.Unmarshal(raw, &line); err != nil || line.Kind != "tool-call" || line.Task != "ask" || strings.Contains(line.Args, "shop") || line.LocalArgs != `{"target":"shop/pod/web"}` {
		t.Fatalf("audit line %s", raw)
	}
	var nilEgress *ToolEgress
	if ok, err := nilEgress.Audit(ToolAuditEntry{}); ok || err != nil || nilEgress.NamespaceDenied("x") {
		t.Fatal("a nil egress (local model) audits nothing and denies nothing")
	}
}

// TestGuardedAndRouterToolAnswers: tool answers are never cached, a
// profile without tool support says so, and the router passes through.
func TestGuardedAndRouterToolAnswers(t *testing.T) {
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		fmt.Fprint(w, `{"choices":[{"message":{"content":"answer"}}]}`)
	}))
	defer srv.Close()
	a := Advisor{Endpoint: srv.URL, Model: "m", Timeout: 5 * time.Second}
	g := NewGuarded(a, "m", time.Hour, 0, 0, 0)
	for range 2 {
		if text, err := g.AnswerWithTools(context.Background(), "ask", "s", "p", 10, &fakeRunner{}); err != nil || text != "answer" {
			t.Fatal(text, err)
		}
	}
	if n != 2 {
		t.Fatalf("answers with tools must not be cached: %d requests", n)
	}
	plain := NewGuarded(&counting{value: "A"}, "x", 0, 0, 0, 0)
	var tu *ToolsUnavailableError
	if _, err := plain.AnswerWithTools(context.Background(), "ask", "s", "p", 10, &fakeRunner{}); !errors.As(err, &tu) {
		t.Fatalf("a profile without tools: %v", err)
	}
	r := NewRouter([]Profile{{Name: "plain", Chooser: &counting{value: "A"}}, {Name: "tools", Chooser: g}}, false)
	if text, err := r.AnswerWithTools(context.Background(), "ask", "s", "p", 10, &fakeRunner{}); err != nil || text != "answer" {
		t.Fatal(text, err)
	}
	if _, err := NewRouter([]Profile{{Name: "plain", Chooser: &counting{value: "A"}}}, false).AnswerWithTools(context.Background(), "ask", "s", "p", 10, &fakeRunner{}); !errors.As(err, &tu) {
		t.Fatalf("router of profiles without tools: %v", err)
	}
}

// attemptRunner is fakeRunner that records the attempt of each call.
type attemptRunner struct {
	fakeRunner
	attempt int
	of      []int
}

func (r *attemptRunner) StartAttempt() { r.attempt++ }

func (r *attemptRunner) Run(ctx context.Context, c ToolCall) ToolResult {
	r.of = append(r.of, r.attempt)
	return r.fakeRunner.Run(ctx, c)
}

// TestRouterFailoverStartsANewToolAttempt: each profile's conversation is
// its own attempt, so the profile that answers is not credited with the
// results a failed profile got.
func TestRouterFailoverStartsANewToolAttempt(t *testing.T) {
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), `"role":"tool"`) {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		fmt.Fprint(w, `{"choices":[{"message":{"tool_calls":[{"id":"c1","function":{"name":"k8g_findings","arguments":"{}"}}]}}]}`)
	}))
	defer failing.Close()
	answering := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"choices":[{"message":{"content":"answer"}}]}`)
	}))
	defer answering.Close()
	profile := func(url string) Profile {
		return Profile{Name: url, Chooser: NewGuarded(Advisor{Endpoint: url, Model: "m", Timeout: 5 * time.Second}, "m", 0, 0, 0, 0)}
	}
	r := NewRouter([]Profile{profile(failing.URL), profile(answering.URL)}, false)
	runner := &attemptRunner{}
	if text, err := r.AnswerWithTools(context.Background(), "ask", "s", "p", 10, runner); err != nil || text != "answer" {
		t.Fatal(text, err)
	}
	if runner.attempt != 2 || len(runner.of) != 1 || runner.of[0] != 1 {
		t.Fatalf("attempts %d, calls made in attempts %v", runner.attempt, runner.of)
	}
}

// TestParseToolTurnMalformedArguments: arguments that are not one JSON
// object, in any wire format, reach the runner as nil (it refuses them)
// and are echoed as {}; an ID with a line break is an invalid envelope.
func TestParseToolTurnMalformedArguments(t *testing.T) {
	cases := []struct {
		name     string
		p        Provider
		body     string
		args     []string
		envelope bool
	}{
		{"openai not json", ProviderOpenAICompatible, `{"choices":[{"message":{"tool_calls":[{"id":"a","function":{"name":"k8g_findings","arguments":"target=x"}}]}}]}`, []string{""}, false},
		{"openai array", ProviderOpenAICompatible, `{"choices":[{"message":{"tool_calls":[{"id":"a","function":{"name":"k8g_findings","arguments":"[1,2]"}}]}}]}`, []string{""}, false},
		{"openai two objects", ProviderOpenAICompatible, `{"choices":[{"message":{"tool_calls":[{"id":"a","function":{"name":"k8g_findings","arguments":"{\"a\":1}{\"b\":2}"}}]}}]}`, []string{""}, false},
		{"openai object and null", ProviderOpenAICompatible, `{"choices":[{"message":{"tool_calls":[{"id":"","function":{"name":"k8g\nfake","arguments":{"a":1}}},{"id":"","function":{"name":"x","arguments":null}}]}}]}`, []string{`{"a":1}`, "{}"}, false},
		{"anthropic id with a line break", ProviderAnthropic, `{"type":"message","content":[{"type":"tool_use","id":"tu\n1","name":"k8g_findings","input":{}}]}`, nil, true},
		{"anthropic string input", ProviderAnthropic, `{"type":"message","content":[{"type":"tool_use","id":"tu1","name":"k8g_findings","input":"{\"target\":\"x\"}"}]}`, []string{""}, false},
		{"bedrock string input", ProviderBedrock, `{"output":{"message":{"content":[{"toolUse":{"toolUseId":"b1","name":"k8g_findings","input":"str"}}]}}}`, []string{""}, false},
		{"bedrock array input", ProviderBedrock, `{"output":{"message":{"content":[{"toolUse":{"toolUseId":"b1","name":"k8g_findings","input":[1]}}]}}}`, []string{""}, false},
		{"bedrock no input", ProviderBedrock, `{"output":{"message":{"content":[{"toolUse":{"toolUseId":"b1","name":"k8g_findings"}}]}}}`, []string{"{}"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			turn, err := providerConfig{Provider: c.p}.parseToolTurn([]byte(c.body))
			if c.envelope {
				if err == nil {
					t.Fatalf("accepted: %+v", turn)
				}
				return
			}
			if err != nil || len(turn.calls) != len(c.args) {
				t.Fatalf("%v %+v", err, turn)
			}
			for i, call := range turn.calls {
				if string(call.args) != c.args[i] || !json.Valid(call.echo) || !strings.HasPrefix(string(call.echo), "{") || !toolIDPattern.MatchString(call.id) {
					t.Fatalf("call %d: id %q args %q echo %q", i, call.id, call.args, call.echo)
				}
			}
		})
	}
}

// deepReviewServer answers a tool call, then an answer, then whatever
// review is configured, recording every request body.
func deepReviewServer(t *testing.T, review string, reviewStatus int) (*httptest.Server, *[]map[string]any) {
	t.Helper()
	var mu sync.Mutex
	var bodies []map[string]any
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		mu.Lock()
		bodies = append(bodies, b)
		n := len(bodies)
		mu.Unlock()
		switch n {
		case 1:
			fmt.Fprint(w, `{"choices":[{"message":{"content":"","tool_calls":[{"id":"c1","function":{"name":"k8g_findings","arguments":{"target":"demo/pod/web"}}}]}}]}`)
		case 2:
			fmt.Fprint(w, `{"choices":[{"message":{"content":"the Pod restarted 12 times [T1]"}}]}`)
		default:
			if reviewStatus != 0 {
				w.WriteHeader(reviewStatus)
				return
			}
			fmt.Fprint(w, review)
		}
	}))
	t.Cleanup(s.Close)
	return s, &bodies
}

func TestDeepReviewSpendsOneRequestAndTakesTheCorrection(t *testing.T) {
	srv, bodies := deepReviewServer(t, `{"choices":[{"message":{"content":"the Pod restarted 3 times [T1]"}}]}`, 0)
	a := Advisor{Endpoint: srv.URL, Model: "local", Timeout: 5 * time.Second, DeepReview: true}
	text, err := a.AnswerWithTools(context.Background(), "ask", "sys", "data", 100, &fakeRunner{})
	if err != nil {
		t.Fatal(err)
	}
	if text != "the Pod restarted 3 times [T1]" {
		t.Fatalf("expected the corrected answer, got %q", text)
	}
	if len(*bodies) != 3 {
		t.Fatalf("expected exactly one extra request, got %d", len(*bodies))
	}
	last := (*bodies)[2]
	if last["tool_choice"] != "none" {
		t.Errorf("the review must forbid tool calls: it cannot start another round (tool_choice %v)", last["tool_choice"])
	}
	msgs, _ := last["messages"].([]any)
	final, _ := msgs[len(msgs)-1].(map[string]any)
	if content, _ := final["content"].(string); !strings.Contains(content, "review the answer you just gave") {
		t.Fatalf("the review turn is missing its instruction: %v", final)
	}
}

func TestDeepReviewKeepsTheAnswerWhenTheReviewIsUnusable(t *testing.T) {
	for name, c := range map[string]struct {
		review string
		status int
	}{
		"an empty review":           {review: `{"choices":[{"message":{"content":"  "}}]}`},
		"a review that fails":       {status: 500},
		"a review asking for tools": {review: `{"choices":[{"message":{"content":"","tool_calls":[{"id":"c2","function":{"name":"k8g_findings","arguments":{"target":"x"}}}]}}]}`},
		"an unparseable review":     {review: `not json`},
	} {
		t.Run(name, func(t *testing.T) {
			srv, _ := deepReviewServer(t, c.review, c.status)
			a := Advisor{Endpoint: srv.URL, Model: "local", Timeout: 5 * time.Second, DeepReview: true}
			text, err := a.AnswerWithTools(context.Background(), "ask", "sys", "data", 100, &fakeRunner{})
			if err != nil {
				t.Fatalf("a failed review must not lose the answer: %v", err)
			}
			if text != "the Pod restarted 12 times [T1]" {
				t.Fatalf("expected the original answer to stand, got %q", text)
			}
		})
	}
}

func TestDeepReviewDoesNothingWithoutToolResults(t *testing.T) {
	var count int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		count++
		mu.Unlock()
		fmt.Fprint(w, `{"choices":[{"message":{"content":"answered without tools"}}]}`)
	}))
	defer srv.Close()
	a := Advisor{Endpoint: srv.URL, Model: "local", Timeout: 5 * time.Second, DeepReview: true}
	text, err := a.AnswerWithTools(context.Background(), "ask", "sys", "data", 100, &fakeRunner{})
	if err != nil || text != "answered without tools" {
		t.Fatalf("%q %v", text, err)
	}
	if count != 1 {
		t.Fatalf("with no tool results there is nothing to review against; expected 1 request, got %d", count)
	}
}

// TestDeepReviewPerProvider sends the review in each hosted wire format.
// Every format that carries a tool call in its history must still declare
// the tools in the same request (Anthropic and Bedrock refuse the request
// otherwise, and OpenAI refuses a tool_choice without tools), so the review
// keeps the definitions and forbids a call where the format can: what it
// cannot do is run one, since a review that calls a tool is discarded.
func TestDeepReviewPerProvider(t *testing.T) {
	for _, wc := range toolWireCases() {
		t.Run(string(wc.provider), func(t *testing.T) {
			var pseudo string
			f := newFakeProvider(t, func(n int, c captured) (int, http.Header, string) {
				switch n {
				case 1:
					pseudo = pseudonymOf(t, c)
					return 200, nil, wc.call(`{"target":"` + pseudo + `"}`)
				case 2:
					return 200, nil, wc.answer("pod " + pseudo + " restarted 12 times [T1]")
				}
				return 200, nil, wc.answer("pod " + pseudo + " restarted 3 times [T1]")
			})
			a := f.hosted(t, wc.provider, wc.base, nil)
			a.DeepReview = true
			registerNames(a)
			text, err := a.AnswerWithTools(context.Background(), "ask", "fixed system", toolData, 200, &fakeRunner{})
			if err != nil {
				t.Fatal(err)
			}
			if text != "pod checkout-api-7d9 restarted 3 times [T1]" {
				t.Fatalf("expected the reviewed answer with names restored, got %q", text)
			}
			f.mu.Lock()
			reqs := append([]captured(nil), f.requests...)
			f.mu.Unlock()
			if len(reqs) != 3 {
				t.Fatalf("expected exactly one review request, got %d requests", len(reqs))
			}
			review := reqs[2]
			if strings.Contains(string(review.raw), "checkout-api-7d9") {
				t.Fatalf("a real name reached the provider in the review: %s", review.raw)
			}
			declared := review.body["tools"]
			if wc.provider == ProviderBedrock {
				config, _ := review.body["toolConfig"].(map[string]any)
				declared = config["tools"]
			}
			if list, _ := declared.([]any); len(list) == 0 {
				t.Fatalf("the review must keep the tool definitions its history refers to: %s", review.raw)
			}
			if !strings.Contains(string(review.raw), "review the answer you just gave") {
				t.Fatalf("the review turn is missing its instruction: %s", review.raw)
			}
			switch wc.provider {
			case ProviderOpenAICompatible, ProviderAnthropic:
				if got := wc.choice(review.body); got != "none" {
					t.Fatalf("the review must forbid tool calls, got tool_choice %q", got)
				}
			}
		})
	}
}
