package monitor

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/anomaly"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

func fixture(t *testing.T) domain.Bundle {
	t.Helper()
	b, err := evidence.Load("../../testdata/replay.json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func TestBoundedSampling(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	b := fixture(t)
	calls := 0
	samples := []Sample{}
	err := Run(ctx, 3, time.Millisecond, nil, nil, "", func(context.Context) (domain.Bundle, error) {
		calls++
		b.CollectedAt = b.CollectedAt.Add(time.Second)
		return b, nil
	}, func(s Sample) error { samples = append(samples, s); return nil })
	if err != nil || calls != 3 || len(samples) != 3 {
		t.Fatalf("%v %d", err, calls)
	}
	if samples[0].Comparison != nil || samples[2].Comparison == nil || samples[2].Sequence != 3 {
		t.Fatal(samples)
	}
	for _, s := range samples {
		if s.Report.Model.Calls != 0 || s.Report.Remediation != "not_executed" {
			t.Fatal(s)
		}
	}
}
func podEvidence(name string, restarts int32) domain.Evidence {
	return podEvidenceWithUID(name, "uid-"+name, restarts)
}
func podEvidenceWithUID(name, uid string, restarts int32) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "v1", Kind: "Pod", Namespace: "demo", Name: name, UID: uid, ResourceVersion: "1"}
	return evidence.New(domain.Observation{Ref: ref, Containers: []domain.Container{{Name: "app", Restarts: restarts}}}, time.Now().UTC())
}

func TestPerResourceRestartAnomalyTracksAndExcludes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	// A flat, noisy baseline for enough samples to clear warmup, then a
	// sudden restart-count jump for the last two tracked pods.
	sequences := [][2]int32{{0, 0}, {1, 0}, {0, 1}, {1, 0}, {0, 1}, {1, 0}, {50, 50}, {50, 50}}
	i := 0
	collect := func(context.Context) (domain.Bundle, error) {
		pair := sequences[i]
		if i < len(sequences)-1 {
			i++
		}
		b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{podEvidence("noisy", pair[0]), podEvidence("excluded", pair[1])}, Coverage: []domain.Coverage{{Resource: "pods", Namespace: "demo", Status: "complete"}}}
		return b, nil
	}
	var last Sample
	err := Run(ctx, len(sequences), time.Millisecond, map[string]string{"Pod/demo/excluded": "known noisy batch pod"}, nil, "", collect, func(s Sample) error { last = s; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := last.ResourceAnomaly["Pod/demo/noisy"]; !ok {
		t.Fatalf("expected Pod/demo/noisy to be flagged anomalous by the last sample: %+v", last.ResourceAnomaly)
	}
	if _, ok := last.ResourceAnomaly["Pod/demo/excluded"]; ok {
		t.Fatalf("expected Pod/demo/excluded to never be tracked (excluded): %+v", last.ResourceAnomaly)
	}
	if reason := last.AnomalyExceptions["Pod/demo/excluded"]; reason != "known noisy batch pod" {
		t.Fatalf("expected the configured exclusion reason to be echoed back, got %q", reason)
	}
}

// TestAnomalousResourceBecomesAnInvestigableFinding covers turning
// anomalies into investigable findings: a
// resource flagged anomalous in ResourceAnomaly must also appear as a real
// domain.Finding (behavior.restart-count-anomalous) in the same sample's
// Report, grouped into Report.Incidents like any other finding -- not only
// visible through the separate ResourceAnomaly side-channel.
func TestAnomalousResourceBecomesAnInvestigableFinding(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	sequence := []int32{0, 1, 0, 1, 0, 1, 50}
	i := 0
	collect := func(context.Context) (domain.Bundle, error) {
		v := sequence[i]
		if i < len(sequence)-1 {
			i++
		}
		return domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{podEvidence("noisy", v)}, Coverage: []domain.Coverage{{Resource: "pods", Namespace: "demo", Status: "complete"}}}, nil
	}
	var last Sample
	err := Run(ctx, len(sequence), time.Millisecond, nil, nil, "", collect, func(s Sample) error { last = s; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := last.ResourceAnomaly["Pod/demo/noisy"]; !ok {
		t.Fatalf("expected Pod/demo/noisy to be flagged anomalous: %+v", last.ResourceAnomaly)
	}
	var found *domain.Finding
	for i := range last.Report.Findings {
		if last.Report.Findings[i].Analyzer == "behavior.restart-count-anomalous" {
			found = &last.Report.Findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected a behavior.restart-count-anomalous Finding, got %+v", last.Report.Findings)
	}
	if found.Resource.Name != "noisy" || found.Confidence != "medium" || len(found.EvidenceRefs) != 1 {
		t.Fatalf("unexpected finding shape: %+v", found)
	}
	groupedIntoIncident := false
	for _, inc := range last.Report.Incidents {
		for _, ref := range inc.FindingRefs {
			if ref == found.ID {
				groupedIntoIncident = true
			}
		}
	}
	if !groupedIntoIncident {
		t.Fatalf("expected the anomaly finding to be grouped into an Incident, incidents=%+v", last.Report.Incidents)
	}
}

// podEvidenceOOM builds a Pod whose single container is either steady
// (healthy, Ready=true) or degraded across several signals at once (just
// OOM-killed, not ready, waiting to restart) -- a combined, multi-
// dimension burst a single-series detector could never classify, which is
// exactly what the mlforest-based classifier is for. Deliberately NOT a
// single-dimension burst (unlike the restart-rate tests above): a lone
// OOM-kill occurrence or a lone not-ready flag is already a common,
// expected transient any real workload sees occasionally, and shouldn't
// alone cross the multivariate anomaly threshold -- only several
// dimensions moving together, never seen in combination before, should.
func podEvidenceOOM(name string, degraded bool) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "v1", Kind: "Pod", Namespace: "demo", Name: name, UID: "uid-" + name, ResourceVersion: "1"}
	ctr := domain.Container{Name: "app", Ready: "True"}
	if degraded {
		ctr.Terminated = "OOMKilled"
		ctr.Ready = "False"
		ctr.Waiting = "CrashLoopBackOff"
	}
	return evidence.New(domain.Observation{Ref: ref, Containers: []domain.Container{ctr}}, time.Now().UTC())
}

// TestMLAnomalyBecomesAnInvestigableFinding covers the ML-based
// multivariate classifier (internal/anomaly/mlforest), wired in alongside
// the univariate restart-count detector: a Pod whose combined behavioral
// signature (here, OOM kills) suddenly deviates from its own learned
// baseline must surface as a real behavior.ml-anomaly Finding, exactly as
// investigable (resource, evidence refs, grouped into an Incident) as the
// existing behavior.restart-count-anomalous Finding.
func TestMLAnomalyBecomesAnInvestigableFinding(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	const stableSamples = 30 // mlforest.DefaultWindow
	i := 0
	collect := func(context.Context) (domain.Bundle, error) {
		burst := i >= stableSamples
		if i < stableSamples {
			i++
		}
		return domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{podEvidenceOOM("flaky", burst)}, Coverage: []domain.Coverage{{Resource: "pods", Namespace: "demo", Status: "complete"}}}, nil
	}
	var last Sample
	err := Run(ctx, stableSamples+1, time.Millisecond, nil, nil, "", collect, func(s Sample) error { last = s; return nil })
	if err != nil {
		t.Fatal(err)
	}
	var found *domain.Finding
	for i := range last.Report.Findings {
		if last.Report.Findings[i].Analyzer == "behavior.ml-anomaly" {
			found = &last.Report.Findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected a behavior.ml-anomaly Finding after a sudden OOM-kill burst, got %+v", last.Report.Findings)
	}
	if found.Resource.Name != "flaky" || found.Confidence != "low" || len(found.EvidenceRefs) != 1 {
		t.Fatalf("unexpected finding shape: %+v", found)
	}
	groupedIntoIncident := false
	for _, inc := range last.Report.Incidents {
		for _, ref := range inc.FindingRefs {
			if ref == found.ID {
				groupedIntoIncident = true
			}
		}
	}
	if !groupedIntoIncident {
		t.Fatalf("expected the ml-anomaly finding to be grouped into an Incident, incidents=%+v", last.Report.Incidents)
	}
}

// TestMLForestStatePersistsAcrossRunInvocations proves the mlforest.State
// added to ResourceBaseline actually round-trips through SaveBaseline/
// LoadBaseline, the same persistence contract internal/anomaly.State
// already relies on -- a process restart must resume classifying against
// the same learned multivariate history, not silently re-warm from zero.
func TestMLForestStatePersistsAcrossRunInvocations(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	path := t.TempDir() + "/baseline.json"
	const stableSamples = 30
	i := 0
	collect := func(context.Context) (domain.Bundle, error) {
		if i < stableSamples-1 {
			i++
		}
		return domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{podEvidenceOOM("flaky", false)}, Coverage: []domain.Coverage{{Resource: "pods", Namespace: "demo", Status: "complete"}}}, nil
	}
	if err := Run(ctx, stableSamples, time.Millisecond, nil, nil, path, collect, func(Sample) error { return nil }); err != nil {
		t.Fatal(err)
	}
	reloaded, err := LoadBaseline(path)
	if err != nil {
		t.Fatal(err)
	}
	rb, ok := reloaded.Resources["Pod/demo/flaky"]
	if !ok || rb.MLForest == nil {
		t.Fatalf("expected a persisted MLForest state for Pod/demo/flaky, got %+v", rb)
	}
	if !rb.MLForest.WarmedUp {
		t.Fatalf("expected the forest to have completed its first window after %d samples, got %+v", stableSamples, rb.MLForest)
	}
	// Second process: load the same baseline, then a single OOM-kill burst
	// must classify anomalous immediately, proving the restored forest
	// actually carried over its learned reference masses rather than
	// silently starting a cold, unwarmed forest.
	collectBurst := func(context.Context) (domain.Bundle, error) {
		return domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{podEvidenceOOM("flaky", true)}, Coverage: []domain.Coverage{{Resource: "pods", Namespace: "demo", Status: "complete"}}}, nil
	}
	var last Sample
	if err := Run(ctx, 1, time.Millisecond, nil, nil, path, collectBurst, func(s Sample) error { last = s; return nil }); err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, f := range last.Report.Findings {
		if f.Analyzer == "behavior.ml-anomaly" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected a behavior.ml-anomaly Finding against the restored baseline, got %+v", last.Report.Findings)
	}
}

// TestRecreatedResourceResetsBaselineInsteadOfInheritingStaleHistory
// reproduces identifying resources by UID, to avoid mixing
// up recreated Pods or restarted counters. Without the UID check, a Pod
// recreated under the same name (a new UID) would silently keep the old
// detector's already-past-warmup baseline (mean~=10 here) and immediately
// flag its own legitimately-reset restart count of 0 as an anomalous drop
// -- status: "anomalous" and present in the sample's ResourceAnomaly map.
// With the fix, the new UID resets the detector, so the very first
// post-recreation sample is "insufficient-baseline" (correctly excluded
// from ResourceAnomaly, which only ever surfaces "anomalous" entries) --
// the same observable distinction a stale vs. fresh baseline produces
// through the public Sample output, with no access to monitor.Run's
// private per-resource detector map required.
func TestRecreatedResourceResetsBaselineInsteadOfInheritingStaleHistory(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	i := 0
	collect := func(context.Context) (domain.Bundle, error) {
		i++
		var e domain.Evidence
		if i <= 6 {
			e = podEvidenceWithUID("noisy", "uid-original", 10)
		} else {
			// Same name, a different UID: a real recreation, not a
			// continuation of the same object's history.
			e = podEvidenceWithUID("noisy", "uid-recreated", 0)
		}
		return domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{e}, Coverage: []domain.Coverage{{Resource: "pods", Namespace: "demo", Status: "complete"}}}, nil
	}
	var last Sample
	err := Run(ctx, 7, time.Millisecond, nil, nil, "", collect, func(s Sample) error { last = s; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if _, flagged := last.ResourceAnomaly["Pod/demo/noisy"]; flagged {
		t.Fatalf("a recreated Pod's reset restart count must not be flagged anomalous against the previous object's stale baseline: %+v", last.ResourceAnomaly)
	}
}

func TestStopOnCancellationAndOutputFailure(t *testing.T) {
	for _, mode := range []string{"cancel", "writer", "collector", "invalid", "scope"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			calls, emitted := 0, 0
			b := fixture(t)
			boom := errors.New("failure")
			err := Run(ctx, 3, time.Millisecond, nil, nil, "", func(context.Context) (domain.Bundle, error) {
				calls++
				switch mode {
				case "collector":
					return b, boom
				case "invalid":
					b.SchemaVersion = "invalid"
				case "scope":
					if calls == 2 {
						b.ClusterIdentity = "other"
					}
				}
				return b, nil
			}, func(s Sample) error {
				emitted++
				if mode == "cancel" {
					cancel()
				}
				if mode == "writer" {
					return boom
				}
				return nil
			})
			if err == nil {
				t.Fatal("error ignored")
			}
			if mode == "scope" {
				if calls != 2 || emitted != 1 {
					t.Fatal(calls, emitted)
				}
			} else if calls != 1 {
				t.Fatal("continued after failure", calls)
			}
		})
	}
}
func TestDeadlineInterruptsWait(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	b := fixture(t)
	calls := 0
	start := time.Now()
	err := Run(ctx, 2, time.Second, nil, nil, "", func(context.Context) (domain.Bundle, error) { calls++; return b, nil }, func(Sample) error { return nil })
	if !errors.Is(err, context.DeadlineExceeded) || calls != 1 || time.Since(start) > 500*time.Millisecond {
		t.Fatal(err, calls)
	}
}
func TestInvalidBudgetsNeverCollect(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	collect := func(context.Context) (domain.Bundle, error) {
		t.Fatal("collected with invalid budget")
		return domain.Bundle{}, nil
	}
	emit := func(Sample) error { return nil }
	for _, count := range []int{0, 61} {
		if Run(ctx, count, time.Second, nil, nil, "", collect, emit) == nil {
			t.Fatal(count)
		}
	}
	for _, delay := range []time.Duration{0, 6 * time.Minute} {
		if Run(ctx, 1, delay, nil, nil, "", collect, emit) == nil {
			t.Fatal(delay)
		}
	}
	if Run(context.Background(), 1, time.Second, nil, nil, "", collect, emit) == nil {
		t.Fatal("missing deadline accepted")
	}
}

func TestTriggerFiresWellBeforeALongIntervalCeiling(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	b := fixture(t)
	trigger := make(chan struct{}, 1)
	var sampleTimes []time.Time
	interval := 2500 * time.Millisecond // well above minTriggerSpacing (1s)
	go func() {
		time.Sleep(100 * time.Millisecond)
		trigger <- struct{}{}
	}()
	err := Run(ctx, 2, interval, nil, trigger, "", func(context.Context) (domain.Bundle, error) {
		sampleTimes = append(sampleTimes, time.Now())
		return b, nil
	}, func(Sample) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if len(sampleTimes) != 2 {
		t.Fatalf("expected exactly 2 samples, got %d", len(sampleTimes))
	}
	gap := sampleTimes[1].Sub(sampleTimes[0])
	if gap >= interval {
		t.Fatalf("expected the trigger to make sample 2 fire well before the %v interval ceiling, got gap=%v", interval, gap)
	}
	if gap < minTriggerSpacing-100*time.Millisecond {
		t.Fatalf("expected sample 2 to respect the minTriggerSpacing floor (~%v), got gap=%v", minTriggerSpacing, gap)
	}
}

func TestTriggerCoalescedBeforeFloorNeverExceedsRate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	b := fixture(t)
	trigger := make(chan struct{}, 1)
	var sampleTimes []time.Time
	go func() {
		// Fire the trigger immediately and repeatedly -- a burst of real
		// changes must never make Run sample faster than interval allows.
		for i := 0; i < 5; i++ {
			select {
			case trigger <- struct{}{}:
			default:
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	interval := 150 * time.Millisecond
	err := Run(ctx, 3, interval, nil, trigger, "", func(context.Context) (domain.Bundle, error) {
		sampleTimes = append(sampleTimes, time.Now())
		return b, nil
	}, func(Sample) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if len(sampleTimes) != 3 {
		t.Fatalf("expected exactly 3 samples, got %d", len(sampleTimes))
	}
	for i := 1; i < len(sampleTimes); i++ {
		gap := sampleTimes[i].Sub(sampleTimes[i-1])
		if gap < interval-20*time.Millisecond {
			t.Fatalf("sample %d came %v after the previous one, less than interval %v allows (a trigger burst must not exceed the configured rate)", i, gap, interval)
		}
	}
}

// TestBaselinePersistsAcrossRunInvocations reproduces persisting baselines
// between restarts: a second, independent Run call
// (standing in for a restarted process) that loads the same --baseline-file
// a first Run call wrote must resume classifying as if it were a
// continuation of the same series, not start back over at
// insufficient-baseline.
func TestBaselinePersistsAcrossRunInvocations(t *testing.T) {
	path := t.TempDir() + "/baseline.json"
	seriesA := []int32{10, 10, 10, 10, 10, 10}
	i := 0
	collectFlat := func(context.Context) (domain.Bundle, error) {
		v := seriesA[i]
		if i < len(seriesA)-1 {
			i++
		}
		return domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{podEvidence("steady", v)}, Coverage: []domain.Coverage{{Resource: "pods", Namespace: "demo", Status: "complete"}}}, nil
	}
	ctx1, cancel1 := context.WithTimeout(context.Background(), time.Second)
	defer cancel1()
	if err := Run(ctx1, len(seriesA), time.Millisecond, nil, nil, path, collectFlat, func(Sample) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("expected baseline file to be written: %v", err)
	}
	// A fresh Run call, standing in for a restarted process: the warmup
	// is 5, so a cold start fed exactly one sample would be
	// insufficient-baseline; loading the persisted state instead must
	// already be past warmup, and a value equal to the learned mean must
	// classify "normal" (never "insufficient-baseline") right away.
	ctx2, cancel2 := context.WithTimeout(context.Background(), time.Second)
	defer cancel2()
	var last Sample
	collectOnce := func(context.Context) (domain.Bundle, error) {
		return domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{podEvidence("steady", 10)}, Coverage: []domain.Coverage{{Resource: "pods", Namespace: "demo", Status: "complete"}}}, nil
	}
	if err := Run(ctx2, 1, time.Millisecond, nil, nil, path, collectOnce, func(s Sample) error { last = s; return nil }); err != nil {
		t.Fatal(err)
	}
	if obs, ok := last.ResourceAnomaly["Pod/demo/steady"]; ok {
		t.Fatalf("a value matching the persisted baseline must not be anomalous: %+v", obs)
	}
	// Not directly observable through ResourceAnomaly (which only surfaces
	// "anomalous" entries), so confirm warmup was actually skipped by
	// reading the saved file back and checking its restored count exceeds
	// the single sample this second Run call fed it.
	reloaded, err := LoadBaseline(path)
	if err != nil {
		t.Fatal(err)
	}
	rb, ok := reloaded.Resources["Pod/demo/steady"]
	if !ok {
		t.Fatal("expected the resource baseline to still be present after the second run")
	}
	if rb.State.Count <= 1 {
		t.Fatalf("expected the restored detector's count to reflect prior runs too, got %d", rb.State.Count)
	}
}

// TestBaselineResetsOnResourceRecreationEvenAcrossRestart extends the
// intra-process UID-reset behavior (TestRecreatedResourceResetsBaselineInsteadOfInheritingStaleHistory)
// to a persisted-then-reloaded baseline: a Pod recreated (new UID) while the
// process was stopped must not resume the old UID's stale series just
// because the key ("Kind/namespace/name") matches.
func TestBaselineResetsOnResourceRecreationEvenAcrossRestart(t *testing.T) {
	path := t.TempDir() + "/baseline.json"
	ctx1, cancel1 := context.WithTimeout(context.Background(), time.Second)
	defer cancel1()
	collectOriginal := func(context.Context) (domain.Bundle, error) {
		return domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{podEvidenceWithUID("noisy", "uid-original", 10)}, Coverage: []domain.Coverage{{Resource: "pods", Namespace: "demo", Status: "complete"}}}, nil
	}
	if err := Run(ctx1, 6, time.Millisecond, nil, nil, path, collectOriginal, func(Sample) error { return nil }); err != nil {
		t.Fatal(err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), time.Second)
	defer cancel2()
	var last Sample
	collectRecreated := func(context.Context) (domain.Bundle, error) {
		return domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{podEvidenceWithUID("noisy", "uid-recreated", 0)}, Coverage: []domain.Coverage{{Resource: "pods", Namespace: "demo", Status: "complete"}}}, nil
	}
	if err := Run(ctx2, 1, time.Millisecond, nil, nil, path, collectRecreated, func(s Sample) error { last = s; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, flagged := last.ResourceAnomaly["Pod/demo/noisy"]; flagged {
		t.Fatalf("a recreated Pod loaded from a stale persisted baseline must still reset, not flag anomalous: %+v", last.ResourceAnomaly)
	}
	reloaded, err := LoadBaseline(path)
	if err != nil {
		t.Fatal(err)
	}
	if rb := reloaded.Resources["Pod/demo/noisy"]; rb.UID != "uid-recreated" {
		t.Fatalf("expected the persisted UID to be updated to the recreated resource's, got %q", rb.UID)
	}
}

// TestRunRejectsABaselineFromADifferentCluster reproduces a real gap: a
// --baseline-file path reused across two different clusters (e.g. two
// kind clusters sharing identical lab fixture resource names) would
// otherwise silently apply one cluster's learned mean/deviation/CUSUM
// history to a different cluster's resources, matched purely by
// coincidental "Kind/namespace/name" key collision.
func TestRunRejectsABaselineFromADifferentCluster(t *testing.T) {
	path := t.TempDir() + "/baseline.json"
	podEvidenceInCluster := func(cluster, name string, restarts int32) domain.Evidence {
		ref := domain.ResourceRef{Cluster: cluster, APIVersion: "v1", Kind: "Pod", Namespace: "demo", Name: name, UID: "uid-" + name, ResourceVersion: "1"}
		return evidence.New(domain.Observation{Ref: ref, Containers: []domain.Container{{Name: "app", Restarts: restarts}}}, time.Now().UTC())
	}
	collectClusterA := func(context.Context) (domain.Bundle, error) {
		return domain.Bundle{SchemaVersion: domain.Version, Cluster: "cluster-a", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{podEvidenceInCluster("cluster-a", "steady", 10)}, Coverage: []domain.Coverage{{Resource: "pods", Namespace: "demo", Status: "complete"}}}, nil
	}
	ctx1, cancel1 := context.WithTimeout(context.Background(), time.Second)
	defer cancel1()
	if err := Run(ctx1, 3, time.Millisecond, nil, nil, path, collectClusterA, func(Sample) error { return nil }); err != nil {
		t.Fatal(err)
	}
	collectClusterB := func(context.Context) (domain.Bundle, error) {
		return domain.Bundle{SchemaVersion: domain.Version, Cluster: "cluster-b", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{podEvidenceInCluster("cluster-b", "steady", 10)}, Coverage: []domain.Coverage{{Resource: "pods", Namespace: "demo", Status: "complete"}}}, nil
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), time.Second)
	defer cancel2()
	if err := Run(ctx2, 1, time.Millisecond, nil, nil, path, collectClusterB, func(Sample) error { return nil }); err == nil {
		t.Fatal("expected Run to refuse a baseline file recorded against a different cluster")
	}
}

// TestRunRejectsALegacyBaselineWithNoRecordedClusterIdentity covers a
// baseline file written before Baseline.Cluster existed: it cannot be
// verified safe to reuse, so it is treated the same as a mismatch rather
// than silently trusted.
func TestRunRejectsALegacyBaselineWithNoRecordedClusterIdentity(t *testing.T) {
	path := t.TempDir() + "/baseline.json"
	if err := os.WriteFile(path, []byte(`{"schemaVersion":"k8g.monitor.baseline/v1","detectors":{"findings.count":{}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	collect := func(context.Context) (domain.Bundle, error) {
		return domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{podEvidence("steady", 10)}, Coverage: []domain.Coverage{{Resource: "pods", Namespace: "demo", Status: "complete"}}}, nil
	}
	if err := Run(context.Background(), 1, time.Millisecond, nil, nil, path, collect, func(Sample) error { return nil }); err == nil {
		t.Fatal("expected Run to refuse a legacy baseline with no recorded cluster identity")
	}
}

// TestResourceDetectorsExpireWhenGoneOnACompleteSample reproduces the
// other real gap: once maxTrackedResources distinct keys had ever been
// seen, a genuinely new resource was silently never tracked again,
// forever, even after old Pods were deleted and their slots never freed.
func TestResourceDetectorsExpireWhenGoneOnACompleteSample(t *testing.T) {
	path := t.TempDir() + "/baseline.json"
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	i := 0
	collect := func(context.Context) (domain.Bundle, error) {
		i++
		if i == 1 {
			// Sample 1: only "old" exists.
			return domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{podEvidence("old", 0)}, Coverage: []domain.Coverage{{Resource: "pods", Namespace: "demo", Status: "complete"}}}, nil
		}
		// Sample 2: "old" is gone (a complete sample), "new" has
		// appeared instead.
		return domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{podEvidence("new", 0)}, Coverage: []domain.Coverage{{Resource: "pods", Namespace: "demo", Status: "complete"}}}, nil
	}
	if err := Run(ctx, 2, time.Millisecond, nil, nil, path, collect, func(Sample) error { return nil }); err != nil {
		t.Fatal(err)
	}
	reloaded, err := LoadBaseline(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reloaded.Resources["Pod/demo/old"]; ok {
		t.Fatal("expected the baseline for a resource gone from a COMPLETE sample to be pruned")
	}
	if _, ok := reloaded.Resources["Pod/demo/new"]; !ok {
		t.Fatal("expected the newly appeared resource to be tracked")
	}
}

// TestResourceDetectorsDoNotExpireOnAPartialSample mirrors the
// incidentstore.Upsert fix: a resource's absence from a PARTIAL sample
// (missing permissions, a failed collector) must never be trusted as
// proof it is actually gone, so its learned baseline must survive.
func TestResourceDetectorsDoNotExpireOnAPartialSample(t *testing.T) {
	path := t.TempDir() + "/baseline.json"
	ctx1, cancel1 := context.WithTimeout(context.Background(), time.Second)
	defer cancel1()
	collectComplete := func(context.Context) (domain.Bundle, error) {
		return domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{podEvidence("steady", 10)}, Coverage: []domain.Coverage{{Resource: "pods", Namespace: "demo", Status: "complete"}}}, nil
	}
	if err := Run(ctx1, 6, time.Millisecond, nil, nil, path, collectComplete, func(Sample) error { return nil }); err != nil {
		t.Fatal(err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), time.Second)
	defer cancel2()
	// A single partial sample that does not mention "steady" at all --
	// its own baseline must not be pruned just because this round's
	// collection could not see it.
	collectPartial := func(context.Context) (domain.Bundle, error) {
		return domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: nil, Coverage: []domain.Coverage{{Resource: "pods", Namespace: "demo", Status: "partial"}}}, nil
	}
	if err := Run(ctx2, 1, time.Millisecond, nil, nil, path, collectPartial, func(Sample) error { return nil }); err != nil {
		t.Fatal(err)
	}
	reloaded, err := LoadBaseline(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reloaded.Resources["Pod/demo/steady"]; !ok {
		t.Fatal("expected the baseline for a resource absent only from a PARTIAL sample to survive")
	}
}

// TestPartialSampleNeverTrainsAnomalyDetectors confirms a PARTIAL sample's
// own numbers (restart counts, findings/incidents counts) never reach
// anomaly.Detector.Observe at all: a wildly outlying value reported only
// during a partial collection must leave every detector's learned
// baseline completely untouched, so a later COMPLETE sample at the real,
// steady value still classifies as normal -- and the partial sample
// itself must carry no anomaly classification whatsoever, for either the
// per-resource or the three sample-level detectors.
func TestPartialSampleNeverTrainsAnomalyDetectors(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	i := 0
	var samples []Sample
	collect := func(context.Context) (domain.Bundle, error) {
		i++
		switch {
		case i <= 7:
			return domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{podEvidence("steady", 0)}, Coverage: []domain.Coverage{{Resource: "pods", Namespace: "demo", Status: "complete"}}}, nil
		case i == 8:
			// A partial round reporting a massive restart-count outlier
			// for the SAME pod.
			return domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{podEvidence("steady", 999)}, Coverage: []domain.Coverage{{Resource: "pods", Namespace: "demo", Status: "partial", Reason: "rbac"}}}, nil
		default:
			return domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{podEvidence("steady", 0)}, Coverage: []domain.Coverage{{Resource: "pods", Namespace: "demo", Status: "complete"}}}, nil
		}
	}
	if err := Run(ctx, 9, time.Millisecond, nil, nil, "", collect, func(s Sample) error {
		samples = append(samples, s)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(samples) != 9 {
		t.Fatalf("expected 9 samples, got %d", len(samples))
	}
	partial := samples[7] // sequence 8, index 7
	if partial.Report.Status != "partial" {
		t.Fatalf("expected sample 8 to be partial, got %q", partial.Report.Status)
	}
	if len(partial.Anomaly) != 0 {
		t.Fatalf("expected a partial sample to carry no sample-level anomaly classification, got %v", partial.Anomaly)
	}
	if len(partial.ResourceAnomaly) != 0 {
		t.Fatalf("expected a partial sample to carry no per-resource anomaly classification, got %v", partial.ResourceAnomaly)
	}
	final := samples[8] // the complete sample right after the partial outlier
	if final.Report.Status != "complete" {
		t.Fatalf("expected the final sample to be complete, got %q", final.Report.Status)
	}
	if obs, ok := final.Anomaly["pods.restarts.total"]; !ok || obs.Status == anomaly.StatusAnomalous {
		t.Fatalf("expected the restart-count detector's baseline to be untouched by the partial outlier, got %+v (present=%v)", obs, ok)
	}
	if len(final.ResourceAnomaly) != 0 {
		t.Fatalf("expected the steady pod to classify as normal (not anomalous) right after the ignored partial outlier, got %v", final.ResourceAnomaly)
	}
}

func TestLoadBaselineMissingFileIsNotAnError(t *testing.T) {
	b, err := LoadBaseline(t.TempDir() + "/does-not-exist.json")
	if err != nil || b != nil {
		t.Fatalf("expected (nil, nil) for a missing file, got (%v, %v)", b, err)
	}
}

func TestLoadBaselineRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	real := dir + "/real.json"
	if err := os.WriteFile(real, []byte(`{"schemaVersion":"k8g.monitor.baseline/v1"}`), 0600); err != nil {
		t.Fatal(err)
	}
	link := dir + "/link.json"
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBaseline(link); err == nil {
		t.Fatal("expected symlink to be rejected")
	}
}

func TestLoadBaselineRejectsSchemaVersionMismatch(t *testing.T) {
	path := t.TempDir() + "/baseline.json"
	if err := os.WriteFile(path, []byte(`{"schemaVersion":"some-other-version"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBaseline(path); err == nil {
		t.Fatal("expected schema version mismatch to be rejected")
	}
}

func TestNilTriggerBehavesLikePureIntervalPolling(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	b := fixture(t)
	var sampleTimes []time.Time
	interval := 100 * time.Millisecond
	err := Run(ctx, 3, interval, nil, nil, "", func(context.Context) (domain.Bundle, error) {
		sampleTimes = append(sampleTimes, time.Now())
		return b, nil
	}, func(Sample) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i < len(sampleTimes); i++ {
		if gap := sampleTimes[i].Sub(sampleTimes[i-1]); gap < interval-20*time.Millisecond {
			t.Fatalf("sample %d came too soon with a nil trigger: gap=%v interval=%v", i, gap, interval)
		}
	}
}
