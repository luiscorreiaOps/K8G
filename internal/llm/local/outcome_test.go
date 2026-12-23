package local

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/telemetry"
)

func TestAdvisorErrorsMapToMetricOutcomes(t *testing.T) {
	_, parseErr := Parse("maybe B", []string{"A", "B"})
	cases := map[string]error{
		telemetry.AdvisorInvalid:       parseErr,
		telemetry.AdvisorCircuitOpen:   logx.Reported(fmt.Errorf("%w for model m", ErrCircuitOpen)),
		telemetry.AdvisorEgressRefused: logx.Reported(refuse("namespace %s is denied", "x")),
		telemetry.AdvisorError:         errors.New("connection refused"),
	}
	for want, err := range cases {
		if got := telemetry.AdvisorErrorOutcome(err); got != want {
			t.Errorf("%v: got %s, want %s", err, got, want)
		}
	}
	if got := telemetry.AdvisorErrorOutcome(logx.Reported(ErrEgressDryRun)); got != telemetry.AdvisorEgressRefused {
		t.Errorf("dry run: got %s", got)
	}
	if !errors.Is(fmt.Errorf("x: %w", ErrCircuitOpen), ErrCircuitOpen) || errors.Is(ErrEgressDryRun, ErrCircuitOpen) {
		t.Fatal("sentinels must stay distinct and matchable")
	}
}

func TestGuardedAndRouterNameTheProfileInTheUsageSink(t *testing.T) {
	g := NewGuarded(&counting{value: "A"}, "scope\x00model", 0, 1, time.Hour, 0).WithProfile("small")
	usage := &telemetry.GenAIUsage{}
	if _, err := g.Choose(telemetry.WithGenAIUsage(context.Background(), usage), "p", []string{"A", "B"}); err != nil {
		t.Fatal(err)
	}
	if usage.Profile != "small" {
		t.Fatalf("Guarded profile: %q", usage.Profile)
	}

	failing := NewGuarded(&counting{err: errors.New("down")}, "m", 0, 1, time.Hour, 0).WithProfile("big")
	r := NewRouter([]Profile{{Name: "big", Chooser: failing}, {Name: "plain", Chooser: &counting{value: "B"}, Tier: 1}}, false)
	usage = &telemetry.GenAIUsage{}
	got, err := r.Choose(telemetry.WithGenAIUsage(context.Background(), usage), "p", []string{"A", "B"})
	if err != nil || got != "B" || usage.Profile != "plain" {
		t.Fatalf("Router fallthrough: %q %v profile %q", got, err, usage.Profile)
	}
}

func TestRouterWithEveryCircuitOpenReportsCircuitOpen(t *testing.T) {
	g := NewGuarded(&counting{err: errors.New("down")}, "m", 0, 1, time.Hour, 0)
	r := NewRouter([]Profile{{Name: "only", Chooser: g}}, false)
	if _, err := r.Choose(context.Background(), "p", []string{"A", "B"}); err == nil {
		t.Fatal("expected the first call to fail")
	}
	_, err := r.Choose(context.Background(), "p", []string{"A", "B"})
	if !errors.Is(err, ErrCircuitOpen) || telemetry.AdvisorErrorOutcome(err) != telemetry.AdvisorCircuitOpen {
		t.Fatalf("expected an open-circuit error, got %v", err)
	}
	// A profile out of budget is not an open circuit.
	r = NewRouter([]Profile{{Name: "budget", Chooser: &counting{value: "A"}, RateLimit: 1, RateWindow: time.Hour}}, false)
	_, _ = r.Choose(context.Background(), "p", []string{"A", "B"})
	if _, err := r.Choose(context.Background(), "p", []string{"A", "B"}); err == nil || errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("a rate-limited profile should report a plain error, got %v", err)
	}
}
