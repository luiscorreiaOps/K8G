// Package monitor samples read-only snapshots under explicit count/time bounds.
package monitor

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/analyzers"
	"github.com/luiscorreiaOps/K8G/internal/anomaly"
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
	// ResourceAnomaly tracks per-Pod restart-count anomalies, keyed by
	// "kind/namespace/name" (matching the --anomaly-exclude flag format),
	// bounded to maxTrackedResources distinct keys per run. Only entries
	// classified anomalous are included -- a per-resource map with one row
	// per healthy pod every sample would swamp the output for no benefit.
	ResourceAnomaly map[string]anomaly.Observation `json:"resourceAnomaly,omitempty"`
	// AnomalyExceptions echoes the configured --anomaly-exclude entries
	// (key -> operator-supplied reason) actually in effect for this run, so
	// the exclusion and its justification travel with the evidence rather
	// than living only in shell history.
	AnomalyExceptions map[string]string `json:"anomalyExceptions,omitempty"`
}

const maxTrackedResources = 500

// trackedResource pairs a per-Pod anomaly.Detector with the UID it was
// built from, so a Pod recreated under the same "Kind/namespace/name" key
// (a new UID) resets its own baseline instead of inheriting one that
// belonged to a different, now-gone object.
type trackedResource struct {
	uid      string
	detector *anomaly.Detector
}

// Run retains only the preceding bundle. The caller supplies a finite
// deadline. Interval is a delay after collection/emission, never an
// overlapping schedule. exceptions maps a "kind/namespace/name" resource key
// to an operator-supplied reason for excluding it from per-resource restart
// anomaly tracking entirely (e.g. a known noisy batch workload); nil or
// empty excludes nothing. trigger, if non-nil, lets a caller (e.g.
// kubernetes.WatchTrigger) wake the wait between samples early in reaction
// to real cluster activity: interval becomes the MAXIMUM wait before a
// sample fires on its own during a quiet period, while a signal on trigger
// can make a sample fire sooner -- but never sooner than minTriggerSpacing
// after the previous sample, regardless of how large interval itself is
// configured, so a burst of real changes is still rate-limited to a fixed,
// small worst case rather than hammering the API as fast as events arrive.
// A nil trigger (or one that's never signaled) reproduces the exact prior
// pure-interval-based behavior. baselinePath, if non-empty, loads a
// previously persisted Baseline before the first sample and rewrites it
// after every sample (see baseline.go) so every anomaly.Detector this run
// maintains -- the three fixed named series plus every tracked per-resource
// detector -- survives a process restart; empty reproduces the exact prior
// always-starts-cold behavior.
func Run(ctx context.Context, count int, interval time.Duration, exceptions map[string]string, trigger <-chan struct{}, baselinePath string, collect func(context.Context) (domain.Bundle, error), emit func(Sample) error) error {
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
	// Every detector starts cold; a loaded baseline's state is only
	// spliced in once the first sample's real cluster identity has been
	// checked against it, below -- restoring eagerly here, before
	// collect() has ever run, would mean applying one cluster's learned
	// mean/deviation/CUSUM history to a DIFFERENT cluster's resources
	// whenever baselinePath is reused across contexts (e.g. two kind
	// clusters sharing the exact same lab fixture names), with no check
	// at all.
	detectors := map[string]*anomaly.Detector{}
	for _, name := range [...]string{"findings.count", "incidents.count", "pods.restarts.total"} {
		detectors[name] = anomaly.New(0.3, 5)
	}
	resourceDetectors := map[string]*trackedResource{}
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
		if n == 1 && loaded != nil {
			if loaded.Cluster != b.Cluster {
				reason := "belongs to a different cluster identity"
				if loaded.Cluster == "" {
					reason = "predates cluster-identity tracking and cannot be verified safe to reuse"
				}
				return fmt.Errorf("baseline file %s: refusing to reuse its learned history for cluster %q -- delete it to start a fresh baseline for this cluster", reason, b.Cluster)
			}
			for name, st := range loaded.Detectors {
				if _, ok := detectors[name]; ok {
					detectors[name] = anomaly.Restore(st)
				}
			}
			for key, rb := range loaded.Resources {
				if len(resourceDetectors) >= maxTrackedResources {
					break
				}
				resourceDetectors[key] = &trackedResource{uid: rb.UID, detector: anomaly.Restore(rb.State)}
			}
		}
		report := analyzers.Analyze(b)
		restarts := 0
		resourceAnomaly := map[string]anomaly.Observation{}
		seen := map[string]bool{}
		for _, e := range b.Evidence {
			var podRestarts int
			for _, c := range e.Observation.Containers {
				restarts += int(c.Restarts)
				podRestarts += int(c.Restarts)
			}
			if e.Observation.Ref.Kind != "Pod" {
				continue
			}
			key := e.Observation.Ref.Kind + "/" + e.Observation.Ref.Namespace + "/" + e.Observation.Ref.Name
			seen[key] = true
			if _, excluded := exceptions[key]; excluded {
				continue
			}
			tracked, exists := resourceDetectors[key]
			switch {
			case !exists:
				if len(resourceDetectors) >= maxTrackedResources {
					continue
				}
				tracked = &trackedResource{uid: e.Observation.Ref.UID, detector: anomaly.New(0.3, 5)}
				resourceDetectors[key] = tracked
			case tracked.uid != e.Observation.Ref.UID:
				// Same "Kind/namespace/name" key but a different UID: this
				// is a recreated resource (e.g. a Pod deleted and
				// rescheduled under the same name), not a continuation of
				// the one the baseline was built from. Reset rather than
				// silently inherit stale history -- a fresh Pod's restart
				// count legitimately starting back at zero should never
				// itself look like an anomalous drop against a baseline
				// that belonged to a different underlying object.
				tracked.uid = e.Observation.Ref.UID
				tracked.detector = anomaly.New(0.3, 5)
			}
			// A partial sample's restart count is itself untrustworthy --
			// the same reasoning that already gates baseline pruning
			// below on report.Status == "complete" -- so it must never
			// train this detector's mean/deviation/CUSUM state, nor be
			// reported as a classified anomaly against the real baseline.
			if report.Status == "complete" {
				if obs := tracked.detector.Observe(float64(podRestarts)); obs.Status == anomaly.StatusAnomalous {
					resourceAnomaly[key] = obs
				}
			}
		}
		if report.Status == "complete" {
			// Only a COMPLETE sample's absence of a key is trustworthy
			// proof the underlying Pod is actually gone, not merely
			// unobserved this round because of a missing permission or a
			// failed collector (the same reasoning incidentstore.Upsert
			// relies on for its own lifecycle transitions). Pruning here
			// is also what keeps maxTrackedResources from permanently
			// saturating: without it, once 500 distinct keys had ever
			// been seen, every genuinely new resource from then on was
			// silently never tracked again, forever, even as old Pods
			// were deleted and their slots never freed.
			for key := range resourceDetectors {
				if !seen[key] {
					delete(resourceDetectors, key)
				}
			}
		}
		// Turn each anomalous resource into a real Finding BEFORE grouping,
		// not after: this lets a resource
		// that already has a rule-based Finding (e.g. pod.crash-loop) merge
		// into the SAME incident as its own restart-count anomaly, instead
		// of the anomaly being invisible to incidents/list/show and any
		// --db persistence entirely. Confidence is deliberately "medium,"
		// not analyze.go's usual "high" -- this is a statistical deviation
		// from a learned baseline, not a directly observed documented
		// field, and should read differently to a human or an LLM advisor.
		for key, obs := range resourceAnomaly {
			for _, e := range b.Evidence {
				if e.Observation.Ref.Kind != "Pod" || e.Observation.Ref.Kind+"/"+e.Observation.Ref.Namespace+"/"+e.Observation.Ref.Name != key {
					continue
				}
				explanation := fmt.Sprintf("Pod restart count (%.0f) is a statistical anomaly relative to its own recent baseline (mean=%.2f, deviation=%.2f). This is a deviation signal, not a confirmed cause.", obs.Value, obs.Mean, obs.Deviation)
				if obs.TrendShift {
					explanation += " A sustained gradual drift was also detected (CUSUM trend shift), not just a single spike."
				}
				report.Findings = append(report.Findings, domain.Finding{
					ID:              domain.Hash([]string{"behavior.restart-count-anomalous", e.Observation.Ref.Key(), explanation}),
					Analyzer:        "behavior.restart-count-anomalous",
					AnalyzerVersion: "1",
					Severity:        "warning",
					Resource:        e.Observation.Ref,
					EvidenceRefs:    []string{e.ID},
					Confidence:      "medium",
					Explanation:     explanation,
					NextSteps:       []string{"Correlate with recent deploys, node events or dependency changes before concluding a regression; a statistical deviation alone is not proof of one."},
					Completeness:    report.Status,
					GitOpsManaged:   domain.GitOpsManagedFromHashedLabels(e.Observation.Labels),
				})
				break
			}
		}
		sort.Slice(report.Findings, func(i, j int) bool { return report.Findings[i].ID < report.Findings[j].ID })
		report.Incidents = incidents.Group(report)
		sample := Sample{SchemaVersion: domain.Version, Sequence: n, Report: report}
		// A partial sample's own counts (findings/incidents/restarts) are
		// computed from an incomplete collection and must not train these
		// detectors either -- the exact same reasoning as the per-resource
		// restart-count detector above. The underlying anomaly.Detector
		// state for each of these three is simply left alone this round;
		// Sample.Anomaly stays empty rather than report a classification
		// against data that could itself be an artifact of the partial
		// collection, not a real signal.
		if report.Status == "complete" {
			sample.Anomaly = map[string]anomaly.Observation{
				"findings.count":      detectors["findings.count"].Observe(float64(len(report.Findings))),
				"incidents.count":     detectors["incidents.count"].Observe(float64(len(report.Incidents))),
				"pods.restarts.total": detectors["pods.restarts.total"].Observe(float64(restarts)),
			}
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
			toSave := Baseline{Cluster: b.Cluster, Detectors: map[string]anomaly.State{}}
			for name, det := range detectors {
				toSave.Detectors[name] = det.Capture()
			}
			if len(resourceDetectors) > 0 {
				toSave.Resources = map[string]ResourceBaseline{}
				for key, tracked := range resourceDetectors {
					toSave.Resources[key] = ResourceBaseline{UID: tracked.uid, State: tracked.detector.Capture()}
				}
			}
			if err := SaveBaseline(baselinePath, toSave); err != nil {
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

// minTriggerSpacing bounds how often a signal on trigger can make a sample
// fire -- independent of interval, which only bounds the quiet-period
// maximum wait. This is the same floor already enforced on --interval
// itself elsewhere (1s minimum), chosen so trigger-driven sampling can
// never exceed the fastest rate this project already considers acceptable
// for ordinary interval-based polling.
const minTriggerSpacing = time.Second

// waitForNextSample blocks until whichever comes first: interval has
// elapsed since lastSampleAt (the quiet-period ceiling), or a signal on
// trigger arrives AND at least minTriggerSpacing has elapsed since
// lastSampleAt (the burst-of-real-changes floor) -- or ctx is done. A nil
// trigger channel is never selected (a nil channel blocks forever in a
// select), so this reduces to a plain interval timer wait when no trigger
// is wired up, identical to this package's behavior before trigger
// existed.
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
			// Never let the trigger-driven floor exceed the caller's own
			// configured interval -- for an interval already at or below
			// minTriggerSpacing, triggering must behave exactly like the
			// plain ceiling wait, never slower.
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
