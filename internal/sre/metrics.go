package sre

import (
	"math"
	"slices"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// MetricsSchemaVersion identifies the JSON form of Metrics.
const MetricsSchemaVersion = "k8g.sre-metrics/v1alpha1"

// Metric names a response-time metric.
type Metric string

const (
	MTTD          Metric = "MTTD"
	MTTA          Metric = "MTTA"
	MTTM          Metric = "MTTM"
	MTTR          Metric = "MTTR"
	TimeToRecover Metric = "TTR-observed"
	MTBF          Metric = "MTBF"
)

// MetricOrder is the order metrics are reported in.
var MetricOrder = []Metric{MTTD, MTTA, MTTM, MTTR, TimeToRecover, MTBF}

// Definitions are the exact definitions reported with each metric.
var Definitions = map[Metric]string{
	MTTD:          "detected - onset, onset being the earliest evidence timestamp of the episode (from earliest evidence, not the true start)",
	MTTA:          "first human response (acknowledged, mitigated or resolved) - detected",
	MTTM:          "first mitigated - detected",
	MTTR:          "resolved (declared by a person) - detected",
	TimeToRecover: "recovered (K8G no longer observes it) - detected",
	MTBF:          "next episode's detected - previous episode's end (first of resolved and recovered), per incident",
}

// Labels are the short human names of the metrics.
var Labels = map[Metric]string{
	MTTD:          "Time to detect",
	MTTA:          "Time to acknowledge",
	MTTM:          "Time to mitigate",
	MTTR:          "Time to resolve",
	TimeToRecover: "Time to observed recovery",
	MTBF:          "Time between failures",
}

// SeenKind is the event a detection sample records for an incident it
// observes: KindDetected for a new incident, KindReopened for one whose
// lifecycle was resolved (a new episode), "" when it was already open.
// An open incident that a complete sample no longer observes records
// KindRecovered.
func SeenKind(exists, wasResolved bool) string {
	switch {
	case !exists:
		return KindDetected
	case wasResolved:
		return KindReopened
	}
	return ""
}

// Onset is the earliest evidence timestamp of an episode: for each
// observation of the incident's timeline, its event time (RFC 3339) or
// else the time it was observed. Times after detected (clock skew) and,
// for a reopened episode, at or before the previous episode's end (after)
// are not this episode's evidence and are skipped. nil when none is left.
func Onset(timeline []domain.IncidentObservation, after, detected time.Time) *time.Time {
	var best time.Time
	for _, o := range timeline {
		t := o.ObservedAt
		if o.EventTime != "" {
			if et, err := time.Parse(time.RFC3339Nano, o.EventTime); err == nil {
				t = et
			}
		}
		if t.IsZero() || t.After(detected) || (!after.IsZero() && !t.After(after)) {
			continue
		}
		if best.IsZero() || t.Before(best) {
			best = t
		}
	}
	if best.IsZero() {
		return nil
	}
	return ptr(best)
}

// Summary aggregates one metric over the episodes of a window.
type Summary struct {
	Metric     Metric `json:"metric"`
	Label      string `json:"label"`
	Definition string `json:"definition"`
	// N samples went into the figures; Missing episodes (or, for MTBF,
	// pairs) lacked a timestamp and were left out.
	N             int      `json:"n"`
	Missing       int      `json:"missing"`
	MeanSeconds   *float64 `json:"meanSeconds,omitempty"`
	MedianSeconds *float64 `json:"medianSeconds,omitempty"`
	P90Seconds    *float64 `json:"p90Seconds,omitempty"`
}

// Metrics is the report of 'k8g cases metrics'.
type Metrics struct {
	SchemaVersion string     `json:"schemaVersion"`
	Since         *time.Time `json:"since,omitempty"`
	Until         *time.Time `json:"until,omitempty"`
	Cases         int        `json:"cases"`
	Episodes      int        `json:"episodes"`
	Metrics       []Summary  `json:"metrics"`
	// Truncated says the store's bound was reached and some cases were
	// not read.
	Truncated bool     `json:"truncated,omitempty"`
	Limits    []string `json:"limits"`
}

// Limits are stated with every metrics report.
var Limits = []string{
	"K8G sees only what it collects: an incident it did not observe, or observed late, is not in these figures.",
	"Onset is the earliest evidence K8G stored for the episode, not the true start of the problem.",
	"Human times are what people recorded with 'k8g cases'; an unrecorded acknowledgement is missing, not zero.",
	"SLOs and error budgets are not computed here: 'k8g slo status' computes them from declared objectives over time series (Prometheus) or these cases.",
}

// Compute aggregates the episodes of cases that started (DetectedAt, or
// StartedAt for an untracked one) within [since, until]; a zero bound is
// open. An MTBF pair counts when its later episode is in the window.
func Compute(cases []Case, since, until time.Time) Metrics {
	m := Metrics{SchemaVersion: MetricsSchemaVersion, Limits: Limits}
	if !since.IsZero() {
		m.Since = ptr(since)
	}
	if !until.IsZero() {
		m.Until = ptr(until)
	}
	in := func(ep Episode) bool {
		t := ep.StartedAt
		if ep.DetectedAt != nil {
			t = *ep.DetectedAt
		}
		return (since.IsZero() || !t.Before(since)) && (until.IsZero() || !t.After(until))
	}
	samples := map[Metric][]time.Duration{}
	missing := map[Metric]int{}
	for _, c := range cases {
		counted := false
		for i, ep := range c.Episodes {
			if !in(ep) {
				continue
			}
			counted = true
			m.Episodes++
			for _, metric := range MetricOrder[:5] {
				if d, ok := ep.Duration(metric); ok {
					samples[metric] = append(samples[metric], d)
				} else {
					missing[metric]++
				}
			}
			if i == 0 {
				continue
			}
			prev := c.Episodes[i-1]
			if d, ok := between(prev, ep); ok {
				samples[MTBF] = append(samples[MTBF], d)
			} else {
				missing[MTBF]++
			}
		}
		if counted {
			m.Cases++
		}
	}
	for _, metric := range MetricOrder {
		s := Summary{Metric: metric, Label: Labels[metric], Definition: Definitions[metric], N: len(samples[metric]), Missing: missing[metric]}
		if mean, median, p90, ok := Stats(samples[metric]); ok {
			s.MeanSeconds, s.MedianSeconds, s.P90Seconds = secs(mean), secs(median), secs(p90)
		}
		m.Metrics = append(m.Metrics, s)
	}
	return m
}

// between is the MTBF sample of two consecutive episodes.
func between(prev, next Episode) (time.Duration, bool) {
	if prev.EndedAt == nil || next.DetectedAt == nil || next.DetectedAt.Before(*prev.EndedAt) {
		return 0, false
	}
	return next.DetectedAt.Sub(*prev.EndedAt), true
}

// Stats returns the mean, the median (the mean of the two middle values
// for an even count) and the 90th percentile (nearest rank: the
// ceil(0.9*n)-th smallest value). ok is false for no samples.
func Stats(ds []time.Duration) (mean, median, p90 time.Duration, ok bool) {
	n := len(ds)
	if n == 0 {
		return 0, 0, 0, false
	}
	s := slices.Clone(ds)
	slices.Sort(s)
	var sum float64
	for _, d := range s {
		sum += float64(d)
	}
	mean = time.Duration(math.Round(sum / float64(n)))
	if n%2 == 1 {
		median = s[n/2]
	} else {
		median = s[n/2-1] + (s[n/2]-s[n/2-1])/2
	}
	rank := (9*n + 9) / 10 // ceil(0.9*n) without floating point
	p90 = s[max(rank, 1)-1]
	return mean, median, p90, true
}

func secs(d time.Duration) *float64 {
	s := d.Seconds()
	return &s
}
