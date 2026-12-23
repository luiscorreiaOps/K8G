// Package monitor samples read-only snapshots under explicit count/time bounds.
package monitor

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/analyzers"
	"github.com/luiscorreiaOps/K8G/internal/anomaly"
	"github.com/luiscorreiaOps/K8G/internal/anomaly/mlforest"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/guardian"
	"github.com/luiscorreiaOps/K8G/internal/history"
	"github.com/luiscorreiaOps/K8G/internal/incidents"
)

type Sample struct {
	SavedBundle   string                         `json:"savedBundle,omitempty"`
	SchemaVersion string                         `json:"schemaVersion"`
	Sequence      int                            `json:"sequence"`
	Report        domain.Report                  `json:"report"`
	Comparison    *history.Comparison            `json:"comparison,omitempty"`
	Guardian      []guardian.Signal              `json:"guardian,omitempty"`
	Anomaly       map[string]anomaly.Observation `json:"anomaly,omitempty"`
	// ResourceAnomaly holds per-Pod restart-count anomalies keyed by
	// "kind/namespace/name" (the --anomaly-exclude format), bounded by
	// maxTrackedResources. Only anomalous entries are included.
	ResourceAnomaly map[string]anomaly.Observation `json:"resourceAnomaly,omitempty"`
	// AnomalyExceptions echoes the --anomaly-exclude entries (key -> reason)
	// in effect, so exclusions travel with the evidence.
	AnomalyExceptions map[string]string `json:"anomalyExceptions,omitempty"`
	// AnomalySignals are Classifier.Signals for this sample. They are not
	// serialized; learned ranking attaches them to Findings when enabled.
	AnomalySignals map[string]domain.AnomalySignal `json:"-"`
}

const maxTrackedResources = 500

// trackedResource pairs a Pod's detectors with the UID they were built
// from, so a Pod recreated under the same key (new UID) starts a fresh
// baseline. detector tracks restart count; forest tracks several signals
// at once.
type trackedResource struct {
	uid      string
	detector *anomaly.Detector
	forest   *mlforest.Forest
}

// Run takes count samples and retains only the preceding bundle. The
// caller supplies a finite deadline. Samples never overlap; interval is the
// wait between them.
//
// exceptions maps a "kind/namespace/name" key to the operator's reason for
// excluding it from per-resource anomaly tracking. trigger, if non-nil
// (e.g. kubernetes.WatchTrigger), can start a sample before interval
// elapses, but never sooner than minTriggerSpacing after the previous one.
// baselinePath, if non-empty, is loaded before the first sample and
// rewritten after each one, so detector state survives restarts.
func Run(ctx context.Context, count int, interval time.Duration, exceptions map[string]string, trigger <-chan struct{}, baselinePath string, collect func(context.Context) (domain.Bundle, error), emit func(Sample) error) error {
	return RunAugmented(ctx, count, interval, exceptions, trigger, baselinePath, collect, nil, emit)
}

// Augment adds findings to a sample's report after the built-in analyzers
// and before anomaly classification and incident grouping (e.g.
// extanalyzer.Runner.Apply).
type Augment func(context.Context, domain.Bundle, *domain.Report)

// RunAugmented is Run with an optional augment applied to every sample.
func RunAugmented(ctx context.Context, count int, interval time.Duration, exceptions map[string]string, trigger <-chan struct{}, baselinePath string, collect func(context.Context) (domain.Bundle, error), augment Augment, emit func(Sample) error) error {
	if count < 1 || count > 60 || interval < time.Millisecond || interval > 5*time.Minute {
		return errors.New("invalid sampling count or interval")
	}
	if _, ok := ctx.Deadline(); !ok {
		return errors.New("sampling requires a finite deadline")
	}
	var loaded *Baseline
	if baselinePath != "" {
		var err error
		loaded, err = LoadBaseline(baselinePath)
		if err != nil {
			return err
		}
	}
	// The loaded baseline is applied only after the first sample's cluster
	// identity matches it, so one cluster's history is never applied to
	// another cluster's resources with the same names.
	var classifier *Classifier
	var previous domain.Bundle
	var lastSampleAt time.Time
	for n := 1; n <= count; n++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if n > 1 {
			if err := waitForNextSample(ctx, interval, trigger, lastSampleAt); err != nil {
				return err
			}
		}
		lastSampleAt = time.Now()
		b, err := collect(ctx)
		if err != nil {
			return err
		}
		if err := evidence.Validate(b); err != nil {
			return err
		}
		if n == 1 {
			if loaded != nil && loaded.Cluster != b.Cluster {
				reason := "belongs to a different cluster identity"
				if loaded.Cluster == "" {
					reason = "predates cluster-identity tracking and cannot be verified safe to reuse"
				}
				return fmt.Errorf("baseline file %s: refusing to reuse its learned history for cluster %q -- delete it to start a fresh baseline for this cluster", reason, b.Cluster)
			}
			classifier = NewClassifier(loaded, exceptions)
		}
		report := analyzers.Analyze(b)
		if augment != nil {
			augment(ctx, b, &report)
		}
		// Anomaly Findings are added before grouping so they merge into the
		// same incident as the resource's rule-based Findings (e.g.
		// pod.crash-loop).
		_, resourceAnomaly, totalRestarts := classifier.Classify(&report, b)
		analyzers.SortFindings(report.Findings)
		report.Incidents = incidents.Group(report)
		sample := Sample{SchemaVersion: domain.Version, Sequence: n, Report: report, AnomalySignals: classifier.Signals()}
		// Counts from a partial collection neither train the global detectors
		// nor get classified.
		if report.Status == "complete" {
			sample.Anomaly = classifier.ClassifyGlobal(&report, totalRestarts)
		}
		if len(resourceAnomaly) > 0 {
			sample.ResourceAnomaly = resourceAnomaly
		}
		if len(exceptions) > 0 {
			sample.AnomalyExceptions = exceptions
		}
		if n > 1 {
			comparison, err := history.Compare(previous, b)
			if err != nil {
				return err
			}
			sample.Comparison = &comparison
			if signals, err := guardian.Detect(previous, b); err == nil {
				sample.Guardian = signals
			}
		}
		if baselinePath != "" {
			if err := SaveBaseline(baselinePath, classifier.Capture(b.Cluster)); err != nil {
				return err
			}
		}
		if err := emit(sample); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		previous = b
	}
	return nil
}

// minTriggerSpacing is the minimum time between trigger-driven samples. It
// matches the CLI's --interval minimum, so a trigger never samples faster
// than interval polling can.
const minTriggerSpacing = time.Second

// waitForNextSample returns when interval has elapsed since lastSampleAt,
// when a trigger signal arrives and minTriggerSpacing has elapsed, or when
// ctx is done. A nil trigger never fires, leaving a plain interval wait.
func waitForNextSample(ctx context.Context, interval time.Duration, trigger <-chan struct{}, lastSampleAt time.Time) error {
	ceiling := interval - time.Since(lastSampleAt)
	if ceiling <= 0 {
		return nil
	}
	timer := time.NewTimer(ceiling)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	case <-trigger:
		floorDuration := minTriggerSpacing
		if interval < floorDuration {
			// The floor never exceeds interval itself.
			floorDuration = interval
		}
		floor := floorDuration - time.Since(lastSampleAt)
		if floor <= 0 {
			return nil
		}
		floorTimer := time.NewTimer(floor)
		defer floorTimer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-floorTimer.C:
			return nil
		}
	}
}
