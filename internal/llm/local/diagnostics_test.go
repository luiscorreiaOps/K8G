package local

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/telemetry"
)

func logCtx() (context.Context, *bytes.Buffer) {
	var out bytes.Buffer
	return logx.WithLogger(context.Background(), logx.New(&out, logx.Options{Level: logx.Debug})), &out
}

func TestClampTimeoutLowersToTheMaximumAndSaysSo(t *testing.T) {
	ctx, out := logCtx()
	if got := clampTimeout(ctx, 0, "--model-timeout"); got != DefaultRequestTimeout {
		t.Fatalf("unset timeout must use the default, got %s", got)
	}
	if got := clampTimeout(ctx, 90*time.Second, "--model-timeout"); got != 90*time.Second || out.Len() != 0 {
		t.Fatalf("an in-range timeout must be kept silently, got %s and %q", got, out.String())
	}
	if got := clampTimeout(ctx, 5*time.Minute, "--timeout"); got != MaxRequestTimeout {
		t.Fatalf("a timeout above the maximum must be lowered to it, not reset to the default; got %s", got)
	}
	if line := out.String(); !strings.Contains(line, "WARN") || !strings.Contains(line, "5m0s (--timeout)") || !strings.Contains(line, "using 2m0s") {
		t.Fatalf("clamping must be logged naming the value, setting and maximum, got %q", line)
	}
}

func slowServer(t *testing.T, delay time.Duration) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"A"}}]}`)
	}))
	t.Cleanup(s.Close)
	return s
}

func TestTransportErrorsTellTheRequestTimeoutFromTheRunDeadline(t *testing.T) {
	s := slowServer(t, time.Second)
	_, err := (Advisor{Endpoint: s.URL, Model: "m", Timeout: 100 * time.Millisecond, TimeoutSetting: "--model-timeout"}).Choose(context.Background(), "p", []string{"A", "B"})
	if !errors.Is(err, ErrModelTimeout) || !strings.Contains(err.Error(), "no answer within 100ms (--model-timeout)") {
		t.Fatalf("expected the per-request timeout naming its flag, got %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err = (Advisor{Endpoint: s.URL, Model: "m", Timeout: 10 * time.Second}).Choose(ctx, "p", []string{"A", "B"})
	if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrModelTimeout) || !strings.Contains(err.Error(), "overall deadline") {
		t.Fatalf("expected the caller's deadline, not the request timeout, got %v", err)
	}

	ctx, cancel = context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	_, err = (Advisor{Endpoint: s.URL, Model: "m", Timeout: 10 * time.Second}).Choose(ctx, "p", []string{"A", "B"})
	if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "canceled") {
		t.Fatalf("expected a cancellation, got %v", err)
	}
}

func TestTransportErrorsNameRefusedConnectionsAndRedirectsWithoutTheURL(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	endpoint := "http://" + l.Addr().String()
	_ = l.Close()
	_, err = (Advisor{Endpoint: endpoint, Model: "m", Timeout: time.Second}).Choose(context.Background(), "p", []string{"A", "B"})
	if err == nil || !strings.Contains(err.Error(), "refused the connection") || strings.Contains(err.Error(), l.Addr().String()) {
		t.Fatalf("expected a refused connection without the address, got %v", err)
	}

	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:1/elsewhere", http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	_, err = (Advisor{Endpoint: redirect.URL, Model: "m", Timeout: time.Second}).Choose(context.Background(), "p", []string{"A", "B"})
	if err == nil || !strings.Contains(err.Error(), "redirect, which is refused") || strings.Contains(err.Error(), "elsewhere") {
		t.Fatalf("expected a refused redirect without its target, got %v", err)
	}
}

func TestChoosePromptLimitErrorNamesTheSizes(t *testing.T) {
	_, err := (Advisor{Endpoint: "http://127.0.0.1:1", Model: "m"}).Choose(context.Background(), strings.Repeat("x", 5000), []string{"A", "B"})
	if err == nil || !strings.Contains(err.Error(), "5000 bytes, above the 4096-byte limit") {
		t.Fatalf("got %v", err)
	}
	_, err = (Advisor{Endpoint: "http://127.0.0.1:1", Model: ""}).Choose(context.Background(), "p", []string{"A", "B"})
	if err == nil || !strings.Contains(err.Error(), "invalid model name") {
		t.Fatalf("got %v", err)
	}
}

const reasoningOnly = `{"model":"m","choices":[{"message":{"content":"","reasoning":"thinking"},"finish_reason":"length"}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`

func TestReasoningRetryRejectedByTheServerKeepsTheFirstAnswer(t *testing.T) {
	var calls atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req["reasoning_effort"] == "none" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(w, reasoningOnly)
	}))
	defer s.Close()
	ctx, out := logCtx()
	usage := &telemetry.GenAIUsage{}
	_, err := (Advisor{Endpoint: s.URL, Model: "m", Timeout: time.Second}).Choose(telemetry.WithGenAIUsage(ctx, usage), "p", []string{"A", "B"})
	var invalid *InvalidOutputError
	if !errors.As(err, &invalid) || !strings.Contains(err.Error(), "spent its 10-token answer budget reasoning") {
		t.Fatalf("a rejected retry must leave the first answer's invalid output, not a transport error; got %v", err)
	}
	if calls.Load() != 2 || !strings.Contains(out.String(), "rejected reasoning_effort=none for m (HTTP 400)") {
		t.Fatalf("expected one retry and a warning about the rejection, got %d calls and %q", calls.Load(), out.String())
	}
	if usage.InputTokens != 10 || usage.OutputTokens != 5 {
		t.Fatalf("usage of the answered request must be recorded, got %+v", usage)
	}
}

func TestReasoningRetryWarningIsRateLimitedAndPersistentReasoningIsExplicit(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, reasoningOnly)
	}))
	defer s.Close()
	ctx, out := logCtx()
	usage := &telemetry.GenAIUsage{}
	a := Advisor{Endpoint: s.URL, Model: "m", Timeout: time.Second}
	for i := 0; i < 3; i++ {
		_, err := a.Choose(telemetry.WithGenAIUsage(ctx, usage), "p", []string{"A", "B"})
		var invalid *InvalidOutputError
		if !errors.As(err, &invalid) || !strings.Contains(err.Error(), "even after asking for reasoning_effort=none") {
			t.Fatalf("got %v", err)
		}
	}
	if n := strings.Count(out.String(), "retrying with reasoning_effort=none"); n != 1 {
		t.Fatalf("the retry warning must be rate limited, got %d lines:\n%s", n, out.String())
	}
	if usage.InputTokens != 60 || usage.OutputTokens != 30 {
		t.Fatalf("usage must accumulate both requests of every call, got %+v", usage)
	}
}

func TestGuardedLogsCircuitOpeningOnceAndClosing(t *testing.T) {
	ctx, out := logCtx()
	c := &counting{err: errors.New("boom")}
	g := NewGuarded(c, "openai-compatible\x00127.0.0.1:1\x00m", 0, 2, 50*time.Millisecond, 0)
	for i := 0; i < 2; i++ {
		_, _ = g.Choose(ctx, "p", []string{"A", "B"})
	}
	for i := 0; i < 3; i++ {
		_, err := g.Choose(ctx, "p", []string{"A", "B"})
		if !errors.Is(err, ErrCircuitOpen) || !logx.IsReported(err) || !strings.Contains(err.Error(), "calls resume in") || !strings.Contains(err.Error(), "--model-circuit-cooldown 50ms") {
			t.Fatalf("got %v", err)
		}
	}
	if n := strings.Count(out.String(), "circuit breaker open"); n != 1 || !strings.Contains(out.String(), "model m failed 2 consecutive time(s)") || !strings.Contains(out.String(), "--model-max-consecutive-failures 2") {
		t.Fatalf("expected one opening line naming the model, count and flags, got:\n%s", out.String())
	}
	time.Sleep(60 * time.Millisecond)
	c.err, c.value = nil, "A"
	if _, err := g.Choose(ctx, "p", []string{"A", "B"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "model m answered again; circuit breaker closed") {
		t.Fatalf("expected the closing line, got:\n%s", out.String())
	}
}

func TestGuardedConcurrencyRejectionNamesTheFlag(t *testing.T) {
	ctx, out := logCtx()
	c := &counting{value: "A", delay: 200 * time.Millisecond}
	g := NewGuarded(c, "m", 0, 0, 0, 1)
	done := make(chan struct{})
	go func() { _, _ = g.Choose(ctx, "p", []string{"A", "B"}); close(done) }()
	time.Sleep(30 * time.Millisecond)
	_, err := g.Choose(ctx, "q", []string{"A", "B"})
	<-done
	if !errors.Is(err, ErrConcurrencyBudgetExhausted) || !logx.IsReported(err) || !strings.Contains(err.Error(), "--model-max-concurrent 1") {
		t.Fatalf("got %v", err)
	}
	if !strings.Contains(out.String(), "--model-max-concurrent 1") {
		t.Fatalf("expected a warning naming the flag, got %q", out.String())
	}
}

func TestEgressRefusalsAreWarnedOncePerKindAndMarkedReported(t *testing.T) {
	f := newFakeProvider(t, func(int, captured) (int, http.Header, string) { return 200, nil, openAIReply })
	var logs bytes.Buffer
	a := f.hosted(t, ProviderOpenAICompatible, "", &logs)
	a.Guard.Policy.MaxRunBytes = 1
	for i := 0; i < 4; i++ {
		_, err := a.Choose(context.Background(), "p", []string{"A", "B"})
		var pe *EgressPolicyError
		if !errors.As(err, &pe) || !logx.IsReported(err) || !strings.Contains(err.Error(), "maxRunBytes") {
			t.Fatalf("expected a reported run-budget refusal naming the policy field, got %v", err)
		}
	}
	if n := strings.Count(logs.String(), "egress limit"); n != 1 {
		t.Fatalf("an exhausted run budget must be warned about once, got %d lines:\n%s", n, logs.String())
	}
	if f.calls.Load() != 0 {
		t.Fatal("a refused request was sent")
	}
}

func TestEgressAttemptsAreDebugLinesWithOneSummary(t *testing.T) {
	f := newFakeProvider(t, func(int, captured) (int, http.Header, string) { return 200, nil, openAIReply })
	var logs bytes.Buffer
	a := f.hosted(t, ProviderOpenAICompatible, "", &logs)
	for i := 0; i < 2; i++ {
		if _, err := a.Choose(context.Background(), "p", []string{"A", "B"}); err != nil {
			t.Fatal(err)
		}
	}
	a.Guard.LogSummary()
	out := logs.String()
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "provider=") && !strings.Contains(line, "DEBUG") {
			t.Fatalf("per-attempt lines must be debug, got:\n%s", out)
		}
	}
	if strings.Count(out, "provider=") != 2 {
		t.Fatalf("expected one debug line per attempt, got:\n%s", out)
	}
	if !strings.Contains(out, "model egress: 2 request attempt(s) sent") {
		t.Fatalf("expected one summary line, got:\n%s", out)
	}
}

func TestEgressDryRunIsReportedNotAFailure(t *testing.T) {
	f := newFakeProvider(t, func(int, captured) (int, http.Header, string) { return 200, nil, openAIReply })
	var logs, preview bytes.Buffer
	a := f.hosted(t, ProviderOpenAICompatible, "", &logs)
	a.Guard.DryRun = &preview
	_, err := a.Choose(context.Background(), "p", []string{"A", "B"})
	if !errors.Is(err, ErrEgressDryRun) || !logx.IsReported(err) || preview.Len() == 0 {
		t.Fatalf("got %v", err)
	}
	if strings.Contains(logs.String(), "WARN") && strings.Contains(logs.String(), "dry run") {
		t.Fatalf("a dry run must not be warned about: %s", logs.String())
	}
}

func TestRouterNamesWhyNoProfileIsAvailable(t *testing.T) {
	open := NewGuarded(&counting{err: errors.New("down")}, "small", 0, 1, time.Minute, 0)
	_, _ = open.Choose(context.Background(), "p", []string{"A", "B"})
	r := NewRouter([]Profile{
		{Name: "small", Tier: 0, Chooser: open},
		{Name: "tiny", Tier: 0, Chooser: &counting{value: "A"}},
		{Name: "limited", Tier: 2, Chooser: &counting{value: "A"}, RateLimit: 1, RateWindow: time.Hour},
	}, false)
	if _, err := r.Choose(context.Background(), "p", []string{"A", "B", "C", "D"}); err != nil {
		t.Fatal(err)
	}
	_, err := r.Choose(context.Background(), "p", []string{"A", "B", "C", "D"})
	for _, want := range []string{"small: tier 0, below the required 2", "tiny: tier 0, below the required 2", "limited: rate limit of 1 call(s) per 1h0m0s reached"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("expected %q in %v", want, err)
		}
	}
	_, err = r.Choose(context.Background(), "p", []string{"A", "B"})
	if err != nil {
		t.Fatalf("tiny is still available for A/B: %v", err)
	}
	r = NewRouter([]Profile{{Name: "small", Chooser: open}}, false)
	if _, err := r.Choose(context.Background(), "p", []string{"A", "B"}); err == nil || !strings.Contains(err.Error(), "small: circuit breaker open") {
		t.Fatalf("got %v", err)
	}
}

func TestRetryWaitsAreLoggedAndALongRetryAfterIsWarned(t *testing.T) {
	f := newFakeProvider(t, func(n int, _ captured) (int, http.Header, string) {
		if n == 1 {
			return 503, http.Header{"Retry-After": {"0"}}, `{}`
		}
		return 429, http.Header{"Retry-After": {"30"}}, `{}`
	})
	ctx, out := logCtx()
	_, err := f.hosted(t, ProviderOpenAICompatible, "", nil).Choose(ctx, "p", []string{"A", "B"})
	var se *StatusError
	if !errors.As(err, &se) || se.Code != 429 || f.calls.Load() != 2 {
		t.Fatalf("expected the 429 after one retry, got %v (%d calls)", err, f.calls.Load())
	}
	logs := out.String()
	if !strings.Contains(logs, "DEBUG") || !strings.Contains(logs, "returned HTTP 503 on attempt 1 of 3; retrying") {
		t.Fatalf("expected a debug line per retry, got:\n%s", logs)
	}
	if !strings.Contains(logs, "WARN") || !strings.Contains(logs, "retry after 30s (HTTP 429), longer than the 5s K8G waits") {
		t.Fatalf("expected a warning for a Retry-After above the cap, got:\n%s", logs)
	}
}
