package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/luiscorreiaOps/K8G/internal/guardian"
)

func TestTruncateTextIsBoundedRuneSafeAndDeterministic(t *testing.T) {
	if got := truncateText("short", 100, "x"); got != "short" {
		t.Fatalf("expected text within budget unchanged, got %q", got)
	}
	long := strings.Repeat("é", 5000)
	a := truncateText(long, 3000, "incident 1")
	b := truncateText(long, 3000, "incident 1")
	if a != b {
		t.Fatal("expected the same input to truncate the same way")
	}
	if len(a) > 3000 || !utf8.ValidString(a) || !strings.HasSuffix(a, "[truncated; full text: incident 1]") {
		t.Fatalf("expected a valid UTF-8 result within 3000 bytes ending with a pointer, got %d bytes, suffix %q", len(a), a[len(a)-40:])
	}
}

// TestSlackAndTeamsCutAnOversizedSignalToTheirLimits: a Guardian signal
// whose explanation carries a long Falco output must still be accepted
// (Slack refuses a section text over 3000 characters, Teams a request over
// about 28 KB) instead of being rejected with a 4xx that is never retried.
func TestSlackAndTeamsCutAnOversizedSignalToTheirLimits(t *testing.T) {
	var slackText, teamsText string
	var teamsBody int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		if r.URL.Path == "/slack" {
			blocks := m["blocks"].([]any)
			slackText = blocks[0].(map[string]any)["text"].(map[string]any)["text"].(string)
		} else {
			teamsText, teamsBody = m["text"].(string), len(raw)
		}
	}))
	defer srv.Close()
	signal := guardian.Signal{ID: "sig-1", Category: "falco:x", Explanation: strings.Repeat("a", 64<<10)}
	if err := (Slack{WebhookURL: srv.URL + "/slack", Client: srv.Client()}).SendGuardianSignal(context.Background(), signal); err != nil {
		t.Fatal(err)
	}
	if err := (Teams{WebhookURL: srv.URL + "/teams", Client: srv.Client()}).SendGuardianSignal(context.Background(), signal); err != nil {
		t.Fatal(err)
	}
	if len(slackText) > slackTextBudget || !strings.Contains(slackText, "guardian signal sig-1") {
		t.Fatalf("expected Slack text within %d bytes pointing at the full signal, got %d bytes", slackTextBudget, len(slackText))
	}
	if len(teamsText) > teamsTextBudget || teamsBody > 28000 || !strings.Contains(teamsText, "guardian signal sig-1") {
		t.Fatalf("expected Teams text within %d bytes and a body under 28 KB, got text %d bytes, body %d bytes", teamsTextBudget, len(teamsText), teamsBody)
	}
}

func TestPagerDutySummaryCutOnARuneBoundary(t *testing.T) {
	var summary string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev pagerDutyEvent
		_ = json.NewDecoder(r.Body).Decode(&ev)
		summary = ev.Payload.Summary
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()
	p := PagerDuty{RoutingKey: "k", EventsURL: srv.URL, Client: srv.Client()}
	if err := p.SendGuardianSignal(context.Background(), guardian.Signal{ID: "s", Category: "c", Explanation: strings.Repeat("ü", 2000)}); err != nil {
		t.Fatal(err)
	}
	if len(summary) > pagerDutySummaryBudget || !utf8.ValidString(summary) || strings.ContainsRune(summary, utf8.RuneError) {
		t.Fatalf("expected a valid summary within %d bytes, got %d bytes", pagerDutySummaryBudget, len(summary))
	}
}

func TestDeliverHonoursRetryAfterOn429(t *testing.T) {
	var calls atomic.Int32
	var first, second time.Time
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			first = time.Now()
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		second = time.Now()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	if err := (Webhook{URL: srv.URL, MaxAttempts: 2}).Send(context.Background(), "incident", map[string]string{"id": "a"}); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 || second.Sub(first) < 900*time.Millisecond {
		t.Fatalf("expected the retry to wait for Retry-After (1s), got %d call(s), %s apart", calls.Load(), second.Sub(first))
	}
}

func TestDeliverDefersInsteadOfWaitingALongRetryAfter(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Retry-After", "3600")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	start := time.Now()
	err := (Webhook{URL: srv.URL, MaxAttempts: 5}).Send(context.Background(), "incident", map[string]string{"id": "a"})
	if err == nil || !strings.Contains(err.Error(), "retry after 1h0m0s") {
		t.Fatalf("expected a deferred error naming the requested wait, got %v", err)
	}
	if calls.Load() != 1 || time.Since(start) > 5*time.Second {
		t.Fatalf("expected one attempt and no in-process wait, got %d call(s) in %s", calls.Load(), time.Since(start))
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		in   string
		want time.Duration
		ok   bool
	}{
		{"", 0, false},
		{"5", 5 * time.Second, true},
		{"-1", 0, false},
		{"soon", 0, false},
		{now.Add(10 * time.Second).Format(http.TimeFormat), 10 * time.Second, true},
		{now.Add(-time.Minute).Format(http.TimeFormat), 0, true},
	} {
		got, ok := parseRetryAfter(c.in, now)
		if got != c.want || ok != c.ok {
			t.Fatalf("parseRetryAfter(%q) = %s, %t; want %s, %t", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestDedupCountsRepeatsAndOverflow(t *testing.T) {
	d := NewDedup(time.Minute, 1)
	now := time.Now()
	if !d.ShouldSend("a", now) {
		t.Fatal("expected the first fingerprint to be sent")
	}
	d.ShouldSend("a", now)
	d.ShouldSend("a", now)
	d.ShouldSend("b", now)
	if repeats, overflow := d.TakeSuppressed(); repeats != 2 || overflow != 1 {
		t.Fatalf("expected 2 repeats and 1 overflow, got %d and %d", repeats, overflow)
	}
	if repeats, overflow := d.TakeSuppressed(); repeats != 0 || overflow != 0 {
		t.Fatalf("expected counts reset after TakeSuppressed, got %d and %d", repeats, overflow)
	}
}
