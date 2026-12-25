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

// TestAnomalousResourceBecomesAnInvestigableFinding: a resource flagged in
// ResourceAnomaly must also appear as a behavior.restart-count-anomalous
// Finding, grouped into Report.Incidents.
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
	// Detector values are exposed beside the Finding, not inside it, so
	// output is unchanged unless ranking attaches them.
	if found.AnomalySignal != nil {
		t.Fatal("the anomaly signal must not be attached by monitor itself")
	}
	if sig, ok := last.AnomalySignals[found.ID]; !ok || sig.Detector != "ewma-mad-cusum" || sig.ZScore < 3 {
		t.Fatalf("expected the univariate signal for %s, got %+v", found.ID, last.AnomalySignals)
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

// podEvidenceOOM builds a Pod whose container is either healthy or degraded
// across several signals at once (OOM-killed, not ready, waiting). A lone
// signal is a common transient; the multivariate classifier should flag
// only the combination.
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

// TestMLAnomalyBecomesAnInvestigableFinding: a multivariate deviation must
// surface as a behavior.ml-anomaly Finding with resource, evidence refs and
// an Incident.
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
	if sig, ok := last.AnomalySignals[found.ID]; !ok || sig.Detector != "mlforest" || !(sig.Score > 0 && sig.Score <= 1) {
		t.Fatalf("expected the forest signal for %s, got %+v", found.ID, last.AnomalySignals)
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

// TestMLForestStatePersistsAcrossRunInvocations: forest state must
// round-trip through SaveBaseline/LoadBaseline.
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
	// Second process: a burst must classify anomalous immediately, which
	// a cold forest could not do.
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

// TestRecreatedResourceResetsBaselineInsteadOfInheritingStaleHistory: a Pod
// recreated under the same name (new UID) must not inherit the old baseline
// (mean ~10), which would flag its reset restart count of 0 as anomalous.
// With a fresh detector the first sample is insufficient-baseline and so
// absent from ResourceAnomaly.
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
			// Same name, different UID: a recreation.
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
	b := fixture(t) // built first: under -race it can take longer than the deadline
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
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
		// A burst of triggers must not make Run sample faster than allowed.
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

// TestBaselinePersistsAcrossRunInvocations: a second Run (a restarted
// process) loading the same --baseline-file must continue the series rather
// than restart at insufficient-baseline.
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
	// Warmup is 5, so one sample on a cold start would be
	// insufficient-baseline; the restored state must already be past it.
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
	// ResourceAnomaly only shows anomalous entries, so check the saved
	// count instead.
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

// TestBaselineResetsOnResourceRecreationEvenAcrossRestart: a Pod recreated
// (new UID) while the process was stopped must not resume the persisted
// series of the old UID.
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

// TestRunRejectsABaselineFromADifferentCluster: a --baseline-file reused
// across clusters must not apply one cluster's history to same-named
// resources in another.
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

// TestRunRejectsALegacyBaselineWithNoRecordedClusterIdentity: a baseline
// without Cluster cannot be verified and is treated as a mismatch.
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

// TestResourceDetectorsExpireWhenGoneOnACompleteSample: once
// maxTrackedResources keys have been seen, slots for deleted resources must
// be freed, or a new resource would never be tracked.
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
		// Sample 2 (complete): "old" is gone, "new" appeared.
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

// TestResourceDetectorsDoNotExpireOnAPartialSample: absence from a partial
// sample (missing permissions, failed collector) does not prove a resource
// is gone, so its baseline must survive.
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
	// A partial sample that omits "steady" must not prune its baseline.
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

// TestPartialSampleNeverTrainsAnomalyDetectors: an outlier reported only in
// a partial sample must neither train any detector nor be classified, so a
// later complete sample at the steady value is still normal.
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
			// A partial round with a large outlier for the same pod.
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
