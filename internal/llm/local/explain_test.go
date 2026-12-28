package local

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSanitizeExplanationStripsControlAndFormatCharactersAndCollapsesNewlines(t *testing.T) {
	raw := "Check the deploy\nrollout\x1b[31m and recent node events.\x00"
	got := SanitizeExplanation(raw)
	if strings.ContainsAny(got, "\n\x1b\x00") {
		t.Fatalf("expected control/escape/format characters stripped, got %q", got)
	}
	if strings.Contains(got, "  ") {
		t.Fatalf("expected newlines collapsed to single spaces, got %q", got)
	}
}

func TestSanitizeExplanationRedactsRecognizableSecrets(t *testing.T) {
	got := SanitizeExplanation("contact admin@example.com for the AKIA" + "ABCDEFGHIJKLMNOP key")
	if strings.Contains(got, "admin@example.com") || strings.Contains(got, "AKIA"+"ABCDEFGHIJKLMNOP") {
		t.Fatalf("expected secret/PII shapes redacted, got %q", got)
	}
}

func TestSanitizeExplanationCapsLength(t *testing.T) {
	got := SanitizeExplanation(strings.Repeat("a", 1000))
	if len([]rune(got)) > 260 {
		t.Fatalf("expected evidence.Safe's length cap to apply, got %d runes", len([]rune(got)))
	}
}

func TestSanitizeExplanationReturnsEmptyForEmptyOrWhitespaceInput(t *testing.T) {
	for _, raw := range []string{"", "   ", "\n\t"} {
		if got := SanitizeExplanation(raw); got != "" {
			t.Fatalf("expected empty result for %q, got %q", raw, got)
		}
	}
}

func TestExplainRejectsAnOverBudgetPrompt(t *testing.T) {
	a := Advisor{Endpoint: "http://127.0.0.1:1", Model: "test"}
	if _, err := a.Explain(context.Background(), strings.Repeat("a", maxExplainPromptChars+1)); err == nil {
		t.Fatal("expected an over-budget prompt to be rejected before any network call")
	}
}

func TestExplainSanitizesTheModelsRawResponse(t *testing.T) {
	rawContent := "Check the\nrollout\x1b[31m and recent node events."
	body, err := json.Marshal(map[string]any{"choices": []map[string]any{{"message": map[string]string{"content": rawContent}}}})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" || r.Method != "POST" {
			t.Error("unexpected request")
		}
		w.Write(body)
	}))
	defer server.Close()
	text, err := (Advisor{Endpoint: server.URL, Model: "test", Timeout: time.Second}).Explain(context.Background(), "Resource: Pod a/b/c. restart count anomaly")
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(text, "\n\x1b") {
		t.Fatalf("expected the response to be sanitized before being returned, got %q", text)
	}
}

func TestExplainReturnsEmptyOnInvalidEnvelopeWithoutError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{`)
	}))
	defer server.Close()
	if _, err := (Advisor{Endpoint: server.URL, Model: "test", Timeout: time.Second}).Explain(context.Background(), "test"); err == nil {
		t.Fatal("expected an invalid envelope to be reported as an error, same as Choose")
	}
}

func TestGuardedExplainRequiresTheUnderlyingAdvisorToSupportIt(t *testing.T) {
	g := NewGuarded(&counting{value: "A"}, "test-model", 0, 0, 0, 0)
	if _, err := g.Explain(context.Background(), "test"); err == nil {
		t.Fatal("expected Explain to fail when the wrapped advisor does not implement Explainer")
	}
}

type countingExplainer struct {
	counting
	explainCalls int
	text         string
	err          error
}

func (c *countingExplainer) Explain(ctx context.Context, prompt string) (string, error) {
	c.explainCalls++
	return c.text, c.err
}

func TestGuardedExplainCachesAndSharesTheCircuitBreakerWithChoose(t *testing.T) {
	inner := &countingExplainer{text: "check recent deploys"}
	g := NewGuarded(inner, "test-model", time.Minute, 2, time.Hour, 0)
	for i := 0; i < 3; i++ {
		text, err := g.Explain(context.Background(), "same prompt")
		if err != nil || text != "check recent deploys" {
			t.Fatalf("call %d: got %q %v", i, text, err)
		}
	}
	if inner.explainCalls != 1 {
		t.Fatalf("expected the underlying advisor to be called exactly once (cache hits for the rest), got %d calls", inner.explainCalls)
	}
	inner.err = fmt.Errorf("endpoint down")
	for i := 0; i < 2; i++ {
		if _, err := g.Explain(context.Background(), "a different prompt"); err == nil {
			t.Fatal("expected the underlying failure to propagate")
		}
	}
	if _, err := g.Choose(context.Background(), "p", []string{"A", "B"}); !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("expected Explain's consecutive failures to also open Choose's shared circuit breaker, got %v", err)
	}
}

func TestRouterExplainSkipsProfilesThatDoNotSupportExplain(t *testing.T) {
	plain := &counting{value: "A"}
	explainer := &countingExplainer{text: "check node events"}
	r := NewRouter([]Profile{{Name: "no-explain", Tier: 0, Chooser: plain}, {Name: "explain", Tier: 0, Chooser: explainer}}, false)
	text, err := r.Explain(context.Background(), "test")
	if err != nil {
		t.Fatal(err)
	}
	if text != "check node events" {
		t.Fatalf("expected the explain-capable profile's answer, got %q", text)
	}
}

func TestRouterExplainFailsWhenNoProfileSupportsExplain(t *testing.T) {
	r := NewRouter([]Profile{{Name: "no-explain", Tier: 0, Chooser: &counting{value: "A"}}}, false)
	if _, err := r.Explain(context.Background(), "test"); err == nil {
		t.Fatal("expected an error when not a single configured profile supports Explain")
	}
}
