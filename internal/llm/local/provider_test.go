package local

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/telemetry"
)

const testKey = "sk-test-0123456789abcdefSECRETKEY"

// captured is one request a fake provider received.
type captured struct {
	method, path, query string
	header              http.Header
	body                map[string]any
	raw                 []byte
}

// fakeProvider is a TLS server under the hostname "example.com" (which the
// httptest certificate covers), reached through testDial. handler returns
// the status, extra headers and body for the n-th request (1-based).
type fakeProvider struct {
	srv      *httptest.Server
	caFile   string
	host     string
	mu       sync.Mutex
	requests []captured
	calls    atomic.Int32
}

func newFakeProvider(t *testing.T, handler func(n int, c captured) (int, http.Header, string)) *fakeProvider {
	t.Helper()
	f := &fakeProvider{}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		c := captured{method: r.Method, path: r.URL.EscapedPath(), query: r.URL.RawQuery, header: r.Header.Clone(), raw: raw}
		_ = json.Unmarshal(raw, &c.body)
		f.mu.Lock()
		f.requests = append(f.requests, c)
		f.mu.Unlock()
		status, h, body := handler(int(f.calls.Add(1)), c)
		for k, vs := range h {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}))
	t.Cleanup(f.srv.Close)
	f.caFile = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(f.caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(f.srv.Listener.Addr().String())
	f.host = "example.com:" + port
	addr := f.srv.Listener.Addr().String()
	testDial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	t.Cleanup(func() { testDial = nil })
	return f
}

func (f *fakeProvider) last(t *testing.T) captured {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.requests) == 0 {
		t.Fatal("no request reached the provider")
	}
	return f.requests[len(f.requests)-1]
}

// testGuard returns a guard that logs into logs.
func testGuard(t *testing.T, policy EffectivePolicy, logs *bytes.Buffer) *EgressGuard {
	t.Helper()
	g, err := NewEgressGuard(policy, true)
	if err != nil {
		t.Fatal(err)
	}
	if logs != nil {
		g.Log = logx.New(logs, logx.Options{Level: logx.Debug})
	}
	return g
}

func mustKey(t *testing.T) Credential {
	t.Helper()
	k, err := NewCredential(testKey)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// hosted returns an Advisor for f with external consent and a guard.
func (f *fakeProvider) hosted(t *testing.T, p Provider, base string, logs *bytes.Buffer) Advisor {
	return Advisor{Endpoint: "https://" + f.host + base, Model: "m-1", Timeout: 5 * time.Second, Provider: p, ProviderName: "test", APIKey: mustKey(t), AllowExternal: true, AllowedHosts: []string{f.host}, TLSTrustFile: f.caFile, Guard: testGuard(t, DefaultEgressPolicy(), logs)}
}

const openAIReply = `{"model":"m-1-2025","choices":[{"message":{"content":"B"}}],"usage":{"prompt_tokens":12,"completion_tokens":1}}`

func TestOpenAICompatibleHostedWireFormat(t *testing.T) {
	f := newFakeProvider(t, func(int, captured) (int, http.Header, string) { return 200, nil, openAIReply })
	a := f.hosted(t, ProviderOpenAICompatible, "/v1beta/openai", nil)
	a.MaxCompletionTokens = true
	usage := &telemetry.GenAIUsage{}
	choice, err := a.Choose(telemetry.WithGenAIUsage(context.Background(), usage), "prompt", []string{"A", "B"})
	if err != nil || choice != "B" {
		t.Fatal(choice, err)
	}
	c := f.last(t)
	if c.path != "/v1beta/openai/chat/completions" || c.header.Get("Authorization") != "Bearer "+testKey {
		t.Fatalf("unexpected path or auth: %s %q", c.path, c.header.Get("Authorization"))
	}
	if _, ok := c.body["chat_template_kwargs"]; ok {
		t.Fatal("hosted request carried the vLLM chat_template_kwargs extension")
	}
	if c.body["max_completion_tokens"] != float64(10) || c.body["max_tokens"] != nil || c.body["temperature"] != float64(0) || c.body["model"] != "m-1" {
		t.Fatalf("unexpected body: %s", c.raw)
	}
	if !usage.Reported || usage.InputTokens != 12 || usage.OutputTokens != 1 || usage.ResponseModel != "m-1-2025" || usage.ProviderName != "openai-compatible" {
		t.Fatalf("usage not recorded: %+v", usage)
	}
	a.ReasoningEffort = "low"
	if _, err := a.Choose(context.Background(), "prompt", []string{"A", "B"}); err != nil {
		t.Fatal(err)
	}
	if c := f.last(t); c.body["reasoning_effort"] != "low" || c.body["temperature"] != nil {
		t.Fatalf("reasoning effort not applied: %s", c.raw)
	}
}

func TestOpenAICompatibleOriginDefaultsToV1(t *testing.T) {
	f := newFakeProvider(t, func(int, captured) (int, http.Header, string) { return 200, nil, openAIReply })
	if _, err := f.hosted(t, ProviderOpenAICompatible, "", nil).Choose(context.Background(), "p", []string{"A", "B"}); err != nil {
		t.Fatal(err)
	}
	if p := f.last(t).path; p != "/v1/chat/completions" {
		t.Fatalf("got %s", p)
	}
}

func TestAzureOpenAIWireFormats(t *testing.T) {
	f := newFakeProvider(t, func(int, captured) (int, http.Header, string) { return 200, nil, openAIReply })
	a := f.hosted(t, ProviderAzureOpenAI, "", nil)
	if _, err := a.Choose(context.Background(), "p", []string{"A", "B"}); err != nil {
		t.Fatal(err)
	}
	c := f.last(t)
	if c.path != "/openai/v1/chat/completions" || c.header.Get("api-key") != testKey || c.header.Get("Authorization") != "" || c.body["model"] != "m-1" {
		t.Fatalf("v1 API request wrong: %s %v %s", c.path, c.header, c.raw)
	}
	a.APIVersion = "2024-10-21"
	if _, err := a.Choose(context.Background(), "p", []string{"A", "B"}); err != nil {
		t.Fatal(err)
	}
	c = f.last(t)
	if c.path != "/openai/deployments/m-1/chat/completions" || c.query != "api-version=2024-10-21" || c.body["model"] != nil {
		t.Fatalf("deployment request wrong: %s?%s %s", c.path, c.query, c.raw)
	}
	a.APIVersion = "latest"
	if err := a.Validate(); err == nil {
		t.Fatal("accepted a malformed api-version")
	}
}

func TestAnthropicMessagesWireFormat(t *testing.T) {
	f := newFakeProvider(t, func(int, captured) (int, http.Header, string) {
		return 200, nil, `{"id":"msg_1","type":"message","role":"assistant","model":"claude-x","content":[{"type":"text","text":"A"}],"stop_reason":"end_turn","usage":{"input_tokens":30,"output_tokens":1}}`
	})
	a := f.hosted(t, ProviderAnthropic, "", nil)
	usage := &telemetry.GenAIUsage{}
	choice, err := a.Choose(telemetry.WithGenAIUsage(context.Background(), usage), "the prompt", []string{"A", "B"})
	if err != nil || choice != "A" {
		t.Fatal(choice, err)
	}
	c := f.last(t)
	if c.path != "/v1/messages" || c.header.Get("x-api-key") != testKey || c.header.Get("anthropic-version") != AnthropicVersion || c.header.Get("Authorization") != "" {
		t.Fatalf("unexpected request: %s %v", c.path, c.header)
	}
	sys, _ := c.body["system"].(string)
	msgs, _ := c.body["messages"].([]any)
	if !strings.Contains(sys, "read-only evidence queries") || len(msgs) != 1 || c.body["max_tokens"] != float64(10) || c.body["temperature"] != nil || c.body["chat_template_kwargs"] != nil {
		t.Fatalf("unexpected body: %s", c.raw)
	}
	if usage.InputTokens != 30 || usage.OutputTokens != 1 || usage.ProviderName != "anthropic" {
		t.Fatalf("usage: %+v", usage)
	}
}

func TestBedrockConverseWireFormat(t *testing.T) {
	f := newFakeProvider(t, func(int, captured) (int, http.Header, string) {
		return 200, nil, `{"output":{"message":{"role":"assistant","content":[{"text":"ABSTAIN"}]}},"stopReason":"end_turn","usage":{"inputTokens":40,"outputTokens":2,"totalTokens":42},"metrics":{"latencyMs":300}}`
	})
	a := f.hosted(t, ProviderBedrock, "", nil)
	a.Model = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
	usage := &telemetry.GenAIUsage{}
	choice, err := a.Choose(telemetry.WithGenAIUsage(context.Background(), usage), "p", []string{"A", "B"})
	if err != nil || choice != "ABSTAIN" {
		t.Fatal(choice, err)
	}
	c := f.last(t)
	if c.path != "/model/us.anthropic.claude-haiku-4-5-20251001-v1:0/converse" || c.header.Get("Authorization") != "Bearer "+testKey {
		t.Fatalf("unexpected request: %s %v", c.path, c.header)
	}
	cfg, _ := c.body["inferenceConfig"].(map[string]any)
	if cfg["maxTokens"] != float64(10) || c.body["system"] == nil || c.body["model"] != nil {
		t.Fatalf("unexpected body: %s", c.raw)
	}
	if usage.InputTokens != 40 || usage.ResponseModel != a.Model || usage.ProviderName != "aws.bedrock" {
		t.Fatalf("usage: %+v", usage)
	}
	a.Model = "arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.x"
	if _, err := a.Choose(context.Background(), "p", []string{"A", "B"}); err != nil {
		t.Fatal(err)
	}
	if p := f.last(t).path; p != "/model/arn:aws:bedrock:us-east-1:123456789012:inference-profile%2Fus.x/converse" {
		t.Fatalf("ARN not escaped as one path segment: %s", p)
	}
	a.APIKey = Credential{}
	if err := a.Validate(); err == nil {
		t.Fatal("bedrock without a key validated")
	}
}

func TestProviderResponsesAreParsedStrictly(t *testing.T) {
	cases := map[Provider][]string{
		ProviderOpenAICompatible: {`{"choices":[]}`, `{"choices":[{"message":{"content":"A"}},{"message":{"content":"B"}}]}`, `not json`},
		ProviderAnthropic:        {`{"type":"error"}`, `{"type":"message","content":[]}`, `{"type":"message","content":[{"type":"tool_use"}]}`},
		ProviderBedrock:          {`{}`, `{"output":{"message":{"content":[{"image":{}}]}}}`, `[]`},
	}
	for p, bodies := range cases {
		for _, body := range bodies {
			f := newFakeProvider(t, func(int, captured) (int, http.Header, string) { return 200, nil, body })
			if _, err := f.hosted(t, p, "", nil).Choose(context.Background(), "p", []string{"A", "B"}); err == nil {
				t.Errorf("%s accepted %s", p, body)
			}
		}
	}
	f := newFakeProvider(t, func(int, captured) (int, http.Header, string) {
		return 200, nil, `{"choices":[{"message":{"content":"A, because"}}]}`
	})
	var invalid *InvalidOutputError
	if _, err := f.hosted(t, ProviderOpenAICompatible, "", nil).Choose(context.Background(), "p", []string{"A", "B"}); !errors.As(err, &invalid) {
		t.Fatalf("expected exact-label parsing, got %v", err)
	}
}

func TestProviderErrorsNeverEchoBodiesOrKeys(t *testing.T) {
	for _, code := range []int{400, 401, 403, 404, 500} {
		f := newFakeProvider(t, func(int, captured) (int, http.Header, string) {
			return code, nil, `{"error":{"message":"bad key ` + testKey + ` for prompt SECRET-PROMPT-FRAGMENT","request_id":"req_123"}}`
		})
		var logs bytes.Buffer
		a := f.hosted(t, ProviderAnthropic, "", &logs)
		_, err := a.Choose(context.Background(), "p", []string{"A", "B"})
		var se *StatusError
		if !errors.As(err, &se) || se.Code != code {
			t.Fatalf("expected a StatusError %d, got %v", code, err)
		}
		for _, leak := range []string{testKey, "SECRET-PROMPT-FRAGMENT", "req_123", f.srv.URL} {
			if strings.Contains(err.Error(), leak) || strings.Contains(logs.String(), leak) {
				t.Fatalf("%d: %q leaked into %q / %q", code, leak, err, logs.String())
			}
		}
		if fmt.Sprintf("%v %+v %#v", a, a, a) == "" || strings.Contains(fmt.Sprintf("%v %+v %#v", a, a, a), testKey) {
			t.Fatal("formatting an Advisor printed its key")
		}
		raw, _ := json.Marshal(a)
		if strings.Contains(string(raw), testKey) {
			t.Fatal("encoding an Advisor printed its key")
		}
	}
}

func TestHostedRateLimitsAreRetriedWithinBounds(t *testing.T) {
	f := newFakeProvider(t, func(n int, _ captured) (int, http.Header, string) {
		if n == 1 {
			return 429, http.Header{"Retry-After": {"1"}}, `{}`
		}
		if n == 2 {
			return 503, nil, `{}`
		}
		return 200, nil, openAIReply
	})
	start := time.Now()
	if _, err := f.hosted(t, ProviderOpenAICompatible, "", nil).Choose(context.Background(), "p", []string{"A", "B"}); err != nil {
		t.Fatal(err)
	}
	if f.calls.Load() != 3 || time.Since(start) < time.Second {
		t.Fatalf("expected 3 attempts honouring Retry-After, got %d in %s", f.calls.Load(), time.Since(start))
	}

	f = newFakeProvider(t, func(int, captured) (int, http.Header, string) { return 529, nil, `{}` })
	if _, err := f.hosted(t, ProviderAnthropic, "", nil).Choose(context.Background(), "p", []string{"A", "B"}); err == nil || f.calls.Load() != 1+hostedRetries {
		t.Fatalf("expected %d bounded attempts, got %d (%v)", 1+hostedRetries, f.calls.Load(), err)
	}

	f = newFakeProvider(t, func(int, captured) (int, http.Header, string) {
		return 429, http.Header{"Retry-After": {"120"}}, `{}`
	})
	start = time.Now()
	_, err := f.hosted(t, ProviderOpenAICompatible, "", nil).Choose(context.Background(), "p", []string{"A", "B"})
	if err == nil || !strings.Contains(err.Error(), "429") || f.calls.Load() != 1 || time.Since(start) > 2*time.Second {
		t.Fatalf("a Retry-After above the cap must fail at once, got %d calls, %v", f.calls.Load(), err)
	}

	f = newFakeProvider(t, func(int, captured) (int, http.Header, string) { return 401, nil, `{}` })
	if _, err := f.hosted(t, ProviderOpenAICompatible, "", nil).Choose(context.Background(), "p", []string{"A", "B"}); err == nil || f.calls.Load() != 1 {
		t.Fatalf("401 must not be retried, got %d calls", f.calls.Load())
	}
}

func TestHostedRequestsRefuseRedirectsAndOversizedResponses(t *testing.T) {
	f := newFakeProvider(t, func(int, captured) (int, http.Header, string) {
		return 307, http.Header{"Location": {"https://attacker.example/v1/chat/completions"}}, ``
	})
	if _, err := f.hosted(t, ProviderOpenAICompatible, "", nil).Choose(context.Background(), "p", []string{"A", "B"}); err == nil || f.calls.Load() != 1 {
		t.Fatalf("followed a redirect: %v", err)
	}
	big := `{"choices":[{"message":{"content":"` + strings.Repeat("x", 9000) + `"}}]}`
	f = newFakeProvider(t, func(int, captured) (int, http.Header, string) { return 200, nil, big })
	if _, err := f.hosted(t, ProviderOpenAICompatible, "", nil).Choose(context.Background(), "p", []string{"A", "B"}); err == nil || !strings.Contains(err.Error(), "larger than the") {
		t.Fatalf("expected the response cap, got %v", err)
	}
}

func TestHostedEmbeddings(t *testing.T) {
	f := newFakeProvider(t, func(int, captured) (int, http.Header, string) {
		return 200, nil, `{"model":"e","data":[{"index":1,"embedding":[0,1]},{"index":0,"embedding":[1,0]}],"usage":{"prompt_tokens":4}}`
	})
	e := Embedder{Endpoint: "https://" + f.host + "/v1beta/openai", Model: "e", Timeout: 5 * time.Second, Provider: ProviderOpenAICompatible, APIKey: mustKey(t), AllowExternal: true, AllowedHosts: []string{f.host}, TLSTrustFile: f.caFile, Guard: testGuard(t, DefaultEgressPolicy(), nil)}
	vectors, err := e.Embed(context.Background(), []string{"a", "b"})
	if err != nil || len(vectors) != 2 || vectors[0][0] != 1 {
		t.Fatal(vectors, err)
	}
	if c := f.last(t); c.path != "/v1beta/openai/embeddings" || c.header.Get("Authorization") != "Bearer "+testKey || c.body["model"] != "e" {
		t.Fatalf("unexpected request %s %s", c.path, c.raw)
	}
	e.Provider, e.Endpoint = ProviderAzureOpenAI, "https://"+f.host
	if _, err := e.Embed(context.Background(), []string{"a", "b"}); err != nil {
		t.Fatal(err)
	}
	if c := f.last(t); c.path != "/openai/v1/embeddings" || c.header.Get("api-key") != testKey {
		t.Fatalf("unexpected azure request %s %v", c.path, c.header)
	}
	calls := f.calls.Load()
	for _, p := range []Provider{ProviderAnthropic, ProviderBedrock} {
		e.Provider = p
		if _, err := e.Embed(context.Background(), []string{"a"}); err == nil || !strings.Contains(err.Error(), "separate embedding endpoint") {
			t.Fatalf("%s embeddings not refused clearly: %v", p, err)
		}
	}
	if f.calls.Load() != calls {
		t.Fatal("a refused embedding provider still sent a request")
	}
}

func TestHostedEndpointsRequireConsentAndAGuard(t *testing.T) {
	for _, endpoint := range []string{"https://api.openai.com/v1", "https://api.anthropic.com", "https://res.openai.azure.com", "https://bedrock-runtime.us-east-1.amazonaws.com"} {
		a := Advisor{Endpoint: endpoint, Model: "m", Provider: ProviderOpenAICompatible, AllowNonLoopback: true, AllowedHosts: []string{strings.Split(strings.TrimPrefix(endpoint, "https://"), "/")[0]}}
		if endpoint == "https://api.anthropic.com" || strings.Contains(endpoint, "bedrock") {
			a.Provider = ProviderAnthropic
		}
		err := a.Validate()
		if err == nil || !strings.Contains(err.Error(), "allow-external") {
			t.Errorf("%s reachable as on-premises: %v", endpoint, err)
		}
		a.AllowExternal = true
		if err := a.Validate(); err == nil || !strings.Contains(err.Error(), "egress guard") {
			t.Errorf("%s accepted without a guard: %v", endpoint, err)
		}
		a.Guard = testGuard(t, DefaultEgressPolicy(), nil)
		if err := a.Validate(); err != nil {
			t.Errorf("%s rejected with consent and guard: %v", endpoint, err)
		}
	}
	bad := []Advisor{
		{Endpoint: "https://api.openai.com/v1/../x", Model: "m", Provider: ProviderOpenAICompatible, AllowExternal: true, AllowedHosts: []string{"api.openai.com"}},
		{Endpoint: "https://api.anthropic.com/v1", Model: "m", Provider: ProviderAnthropic, AllowExternal: true, AllowedHosts: []string{"api.anthropic.com"}},
		{Endpoint: "http://api.openai.com/v1", Model: "m", Provider: ProviderOpenAICompatible, AllowExternal: true, AllowedHosts: []string{"api.openai.com"}},
		{Endpoint: "https://api.openai.com/v1", Model: "m", Provider: ProviderOpenAICompatible, AllowExternal: true},
		{Endpoint: "https://api.openai.com/v1?x=1", Model: "m", Provider: ProviderOpenAICompatible, AllowExternal: true, AllowedHosts: []string{"api.openai.com"}},
	}
	for _, a := range bad {
		a.Guard = testGuard(t, DefaultEgressPolicy(), nil)
		if err := a.Validate(); err == nil {
			t.Errorf("accepted %s", a.Endpoint)
		}
	}
}

func TestCredentialRejectsHeaderInjection(t *testing.T) {
	for _, v := range []string{"", "a b", "a\r\nX-Evil: 1", "ключ", strings.Repeat("k", 4097)} {
		if _, err := NewCredential(v); err == nil {
			t.Errorf("accepted %q", v)
		}
	}
	c := mustKey(t)
	if c.String() != "[REDACTED]" || fmt.Sprintf("%v|%+v|%#v|%s", c, c, c, c) != "[REDACTED]|[REDACTED]|[REDACTED]|[REDACTED]" {
		t.Fatal("credential formatting leaks")
	}
	if c.redact("x "+testKey+" y") != "x [REDACTED] y" {
		t.Fatal("redact")
	}
}

// TestLegacyRequestIsByteForByteUnchanged pins the original local client's
// wire format: no provider, no key, no consent.
func TestLegacyRequestIsByteForByteUnchanged(t *testing.T) {
	var got []byte
	var header http.Header
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = io.ReadAll(r.Body)
		header = r.Header.Clone()
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("path %s", r.URL.Path)
		}
		fmt.Fprint(w, `{"choices":[{"message":{"content":"A"}}]}`)
	}))
	defer server.Close()
	if _, err := (Advisor{Endpoint: server.URL, Model: "qwen3", Timeout: time.Second}).Choose(context.Background(), "the prompt", []string{"A", "B"}); err != nil {
		t.Fatal(err)
	}
	system, _ := json.Marshal(chooseSystemForTest())
	want := `{"chat_template_kwargs":{"enable_thinking":false},"max_tokens":10,"messages":[{"content":` + string(system) + `,"role":"system"},{"content":"the prompt","role":"user"}],"model":"qwen3","stream":false,"temperature":0}`
	if string(got) != want {
		t.Fatalf("legacy request changed:\n got %s\nwant %s", got, want)
	}
	if header.Get("Authorization") != "" || header.Get("api-key") != "" || header.Get("x-api-key") != "" {
		t.Fatal("legacy request carried a credential header")
	}
}
