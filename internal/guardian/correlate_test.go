package guardian

import (
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

func timedSignal(id, category string, resource *domain.ResourceRef, at time.Time, hasTime bool) Signal {
	s := Signal{ID: id, Category: category, Status: "detected", Resource: resource}
	if hasTime {
		s.DetectedAt = &at
	}
	return s
}

func TestCorrelateGroupsSameResourceWithinWindow(t *testing.T) {
	res := &domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: "gk-violator"}
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	signals := []Signal{
		timedSignal("falco-1", "falco:read-sensitive-file-untrusted", res, base, true),
		timedSignal("tetragon-1", "tetragon-sensitive-file-read", res, base.Add(2*time.Second), true),
	}
	correlated := Correlate(signals, 10*time.Second)
	if len(correlated) != 1 {
		t.Fatalf("expected exactly 1 correlated signal, got %+v", correlated)
	}
	c := correlated[0]
	if c.Category != "correlated-runtime-signal" {
		t.Fatalf("expected category correlated-runtime-signal, got %q", c.Category)
	}
	if c.Resource == nil || c.Resource.Name != "gk-violator" {
		t.Fatalf("expected the group's resource identity, got %+v", c.Resource)
	}
	if len(c.EvidenceRefs) != 2 {
		t.Fatalf("expected both source signal IDs as evidence, got %+v", c.EvidenceRefs)
	}
}

func TestCorrelateIgnoresSignalsOutsideWindow(t *testing.T) {
	res := &domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: "gk-violator"}
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	signals := []Signal{
		timedSignal("falco-1", "falco:read-sensitive-file-untrusted", res, base, true),
		timedSignal("tetragon-1", "tetragon-sensitive-file-read", res, base.Add(time.Minute), true),
	}
	if correlated := Correlate(signals, 10*time.Second); len(correlated) != 0 {
		t.Fatalf("expected no correlation beyond the window, got %+v", correlated)
	}
}

func TestCorrelateIgnoresDifferentResources(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	signals := []Signal{
		timedSignal("falco-1", "falco:rule-a", &domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: "pod-a"}, base, true),
		timedSignal("tetragon-1", "tetragon-rule-b", &domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: "pod-b"}, base, true),
	}
	if correlated := Correlate(signals, 10*time.Second); len(correlated) != 0 {
		t.Fatalf("expected no correlation across different resources, got %+v", correlated)
	}
}

func TestCorrelateRequiresBothResourceAndDetectedAt(t *testing.T) {
	res := &domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: "gk-violator"}
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	signals := []Signal{
		timedSignal("audit-1", "exec-attach-portforward", res, base, false), // no DetectedAt, like Detect/DetectFromAudit signals
		timedSignal("falco-1", "falco:rule-a", res, base, true),
	}
	if correlated := Correlate(signals, 10*time.Second); len(correlated) != 0 {
		t.Fatalf("expected a signal missing DetectedAt to never participate in correlation, got %+v", correlated)
	}
}

func TestCorrelateRequiresAtLeastTwoSignals(t *testing.T) {
	res := &domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: "gk-violator"}
	signals := []Signal{timedSignal("falco-1", "falco:rule-a", res, time.Now(), true)}
	if correlated := Correlate(signals, 10*time.Second); len(correlated) != 0 {
		t.Fatalf("expected a lone signal to never produce a correlation, got %+v", correlated)
	}
}

func TestCorrelateHandlesNoSignals(t *testing.T) {
	if correlated := Correlate(nil, 10*time.Second); len(correlated) != 0 {
		t.Fatalf("expected no correlations for no signals, got %+v", correlated)
	}
}

func TestCorrelateChainsAcrossMultipleSignalsWithinRollingWindow(t *testing.T) {
	// Each successive signal is within the window of the one immediately
	// before it, but the first and last are not within the window of each
	// other directly -- the chained/rolling comparison must still group
	// all three, not just adjacent pairs.
	res := &domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: "gk-violator"}
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	signals := []Signal{
		timedSignal("s1", "cat-a", res, base, true),
		timedSignal("s2", "cat-b", res, base.Add(5*time.Second), true),
		timedSignal("s3", "cat-c", res, base.Add(10*time.Second), true),
	}
	correlated := Correlate(signals, 6*time.Second)
	if len(correlated) != 1 || len(correlated[0].EvidenceRefs) != 3 {
		t.Fatalf("expected one correlated signal chaining all 3, got %+v", correlated)
	}
}
