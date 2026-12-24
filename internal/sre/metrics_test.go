package sre

import (
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

func TestStats(t *testing.T) {
	s := time.Second
	cases := []struct {
		in                []time.Duration
		mean, median, p90 time.Duration
	}{
		{[]time.Duration{5 * s}, 5 * s, 5 * s, 5 * s},
		{[]time.Duration{4 * s, 2 * s}, 3 * s, 3 * s, 4 * s},
		{[]time.Duration{3 * s, 1 * s, 2 * s}, 2 * s, 2 * s, 3 * s},
		// ten values: p90 is the 9th smallest
		{[]time.Duration{10 * s, 1 * s, 2 * s, 3 * s, 4 * s, 5 * s, 6 * s, 7 * s, 8 * s, 9 * s}, 5500 * time.Millisecond, 5500 * time.Millisecond, 9 * s},
		// eleven values: ceil(9.9) = 10th smallest
		{[]time.Duration{1 * s, 2 * s, 3 * s, 4 * s, 5 * s, 6 * s, 7 * s, 8 * s, 9 * s, 10 * s, 100 * s}, 14090909091, 6 * s, 10 * s}, // 155s/11, rounded to the nanosecond
	}
	for _, tc := range cases {
		mean, median, p90, ok := Stats(tc.in)
		if !ok || mean != tc.mean || median != tc.median || p90 != tc.p90 {
			t.Errorf("Stats(%v) = %v %v %v %v, want %v %v %v", tc.in, mean, median, p90, ok, tc.mean, tc.median, tc.p90)
		}
	}
	if _, _, _, ok := Stats(nil); ok {
		t.Fatal("no samples must not report figures")
	}
}

func TestOnset(t *testing.T) {
	detected := at(0)
	tl := []domain.IncidentObservation{
		{EvidenceID: "a", ObservedAt: at(0), EventTime: at(-10).Format(time.RFC3339)},
		{EvidenceID: "b", ObservedAt: at(-3)},
		{EvidenceID: "c", ObservedAt: at(0), EventTime: "not a time"},
		{EvidenceID: "d", ObservedAt: at(0), EventTime: at(5).Format(time.RFC3339)}, // after detection: skew
		{EvidenceID: "e"}, // no time at all
	}
	if got := Onset(tl, time.Time{}, detected); got == nil || !got.Equal(at(-10)) {
		t.Fatalf("onset %v", got)
	}
	// A reopened episode ignores evidence of the previous one.
	if got := Onset(tl, at(-5), detected); got == nil || !got.Equal(at(-3)) {
		t.Fatalf("onset after %v", got)
	}
	if got := Onset(tl, at(0), detected); got != nil {
		t.Fatalf("no evidence after the previous end: %v", got)
	}
	if got := Onset(nil, time.Time{}, detected); got != nil {
		t.Fatal(got)
	}
}

func TestSeenKind(t *testing.T) {
	if SeenKind(false, false) != KindDetected || SeenKind(true, true) != KindReopened || SeenKind(true, false) != "" {
		t.Fatal("SeenKind")
	}
}

func TestCompute(t *testing.T) {
	// Case a: two episodes. Case b: one episode with no human response.
	// Case c: an episode before the window.
	a := Fold("a", []Event{
		{Seq: 1, At: at(0), Kind: KindDetected, Origin: OriginObserved, Onset: ptr(at(-2))},
		{Seq: 2, At: at(4), Kind: KindAcknowledged, Origin: OriginHuman},
		{Seq: 3, At: at(10), Kind: KindMitigated, Origin: OriginHuman},
		{Seq: 4, At: at(20), Kind: KindRecovered, Origin: OriginObserved},
		{Seq: 5, At: at(40), Kind: KindResolved, Origin: OriginHuman},
		{Seq: 6, At: at(80), Kind: KindReopened, Origin: OriginObserved, Onset: ptr(at(74))},
		{Seq: 7, At: at(82), Kind: KindResolved, Origin: OriginHuman, StillObserved: true},
	})
	b := Fold("b", []Event{
		{Seq: 1, At: at(30), Kind: KindDetected, Origin: OriginObserved},
		{Seq: 2, At: at(33), Kind: KindRecovered, Origin: OriginObserved},
	})
	c := Fold("c", []Event{
		{Seq: 1, At: at(-600), Kind: KindDetected, Origin: OriginObserved, Onset: ptr(at(-700))},
		{Seq: 2, At: at(-590), Kind: KindAcknowledged, Origin: OriginHuman},
	})
	m := Compute([]Case{a, b, c}, at(-60), at(120))
	if m.Cases != 2 || m.Episodes != 3 {
		t.Fatalf("cases %d episodes %d", m.Cases, m.Episodes)
	}
	get := func(metric Metric) Summary {
		for _, s := range m.Metrics {
			if s.Metric == metric {
				return s
			}
		}
		t.Fatalf("no %s", metric)
		return Summary{}
	}
	check := func(metric Metric, n, missing int, mean, median, p90 float64) {
		t.Helper()
		s := get(metric)
		if s.N != n || s.Missing != missing {
			t.Fatalf("%s n=%d missing=%d, want %d %d", metric, s.N, s.Missing, n, missing)
		}
		if n == 0 {
			if s.MeanSeconds != nil {
				t.Fatalf("%s has figures without samples", metric)
			}
			return
		}
		if *s.MeanSeconds != mean || *s.MedianSeconds != median || *s.P90Seconds != p90 {
			t.Fatalf("%s = %v %v %v, want %v %v %v", metric, *s.MeanSeconds, *s.MedianSeconds, *s.P90Seconds, mean, median, p90)
		}
	}
	check(MTTD, 2, 1, 240, 240, 360)           // 2m and 6m; b has no onset
	check(MTTA, 2, 1, 180, 180, 240)           // 4m and 2m; b never answered
	check(MTTM, 1, 2, 600, 600, 600)           // 10m
	check(MTTR, 2, 1, 1260, 1260, 2400)        // 40m and 2m
	check(TimeToRecover, 2, 1, 690, 690, 1200) // 20m and 3m; a's second episode not observed recovered
	check(MTBF, 1, 0, 3600, 3600, 3600)        // a: end 20m (recovered first), next detected 80m
	if len(m.Limits) == 0 || m.SchemaVersion != MetricsSchemaVersion {
		t.Fatal("limits and schema must be reported")
	}
	// An open window counts every episode.
	if all := Compute([]Case{a, b, c}, time.Time{}, time.Time{}); all.Episodes != 4 || all.Cases != 3 {
		t.Fatalf("open window: %d %d", all.Episodes, all.Cases)
	}
}
