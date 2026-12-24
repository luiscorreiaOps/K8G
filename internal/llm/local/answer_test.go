package local

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

type countingAnswerer struct {
	counting
	calls int
	text  string
}

func (c *countingAnswerer) Answer(ctx context.Context, task, system, prompt string, maxTokens int) (string, error) {
	c.calls++
	return c.text, nil
}

func TestGuardedAndRouterAnswer(t *testing.T) {
	inner := &countingAnswerer{counting: counting{value: "A"}, text: "raw\nanswer"}
	g := NewGuarded(inner, "m", time.Minute, 0, 0, 0)
	for range 2 {
		if text, err := g.Answer(context.Background(), "ask", "sys", "p", 100); err != nil || text != "raw\nanswer" {
			t.Fatalf("%q %v", text, err)
		}
	}
	if inner.calls != 1 {
		t.Fatalf("the cache must serve the same question: %d calls", inner.calls)
	}
	if _, err := NewGuarded(&counting{value: "A"}, "m", 0, 0, 0, 0).Answer(context.Background(), "ask", "s", "p", 1); err == nil {
		t.Fatal("an advisor without Answer must fail")
	}
	r := NewRouter([]Profile{{Name: "plain", Chooser: &counting{value: "A"}}, {Name: "answers", Chooser: g, RateLimit: 1, RateWindow: time.Hour}}, false)
	if text, err := r.Answer(context.Background(), "ask", "sys", "other", 100); err != nil || text != "raw\nanswer" {
		t.Fatalf("router: %q %v", text, err)
	}
	if _, err := r.Answer(context.Background(), "ask", "sys", "third", 100); err == nil {
		t.Fatal("the router's rate budget must apply to answers")
	}
}

// TestHostedAnswerIsGuardedAndPseudonymized sends one answer request to a
// hosted provider: the body the provider receives has no registered name,
// and the answer comes back with the names restored, unsanitized.
func TestHostedAnswerIsGuardedAndPseudonymized(t *testing.T) {
	f := newFakeProvider(t, func(n int, c captured) (int, http.Header, string) {
		return 200, nil, `{"choices":[{"message":{"content":"<think>x</think>pod ` + pseudonymOf(t, c) + ` restarts\n[E1]"}}]}`
	})
	a := f.hosted(t, ProviderOpenAICompatible, "/v1", nil)
	a.Guard.RegisterNamespaces("payments")
	a.Guard.RegisterNames("checkout-api-7d9")
	text, err := a.Answer(context.Background(), "ask", "fixed system", `<<<K8G-DATA {"target":"Pod payments/checkout-api-7d9"} K8G-DATA>>>`, 200)
	if err != nil {
		t.Fatal(err)
	}
	body := string(f.last(t).raw)
	if strings.Contains(body, "checkout-api-7d9") || strings.Contains(body, "payments") || !strings.Contains(body, "fixed system") {
		t.Fatalf("names reached the provider: %s", body)
	}
	if text != "pod checkout-api-7d9 restarts\n[E1]" {
		t.Fatalf("answer not restored raw: %q", text)
	}
	if _, err := a.Answer(context.Background(), "ask", "s", strings.Repeat("x", MaxAnswerPromptBytes+1), 10); err == nil {
		t.Fatal("an oversize prompt was sent")
	}
}

// pseudonymOf finds the pseudonym the provider saw for the pod name.
func pseudonymOf(t *testing.T, c captured) string {
	t.Helper()
	raw := string(c.raw)
	i := strings.Index(raw, "Pod ")
	if i < 0 {
		return "unknown"
	}
	rest := raw[i+4:]
	if j := strings.Index(rest, "/"); j >= 0 {
		rest = rest[j+1:]
	}
	if j := strings.IndexAny(rest, `\"`); j >= 0 {
		rest = rest[:j]
	}
	return rest
}
