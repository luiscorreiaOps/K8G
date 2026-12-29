package analyzers

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

func findingsOf(r domain.Report, rule string) []domain.Finding {
	var out []domain.Finding
	for _, f := range r.Findings {
		if f.Analyzer == rule {
			out = append(out, f)
		}
	}
	return out
}

func bundleOf(at time.Time, ev ...domain.Evidence) domain.Bundle {
	return domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: at, Evidence: ev}
}

// An evicted Pod is reported at once, naming what ran short, and not only
// once it has lingered for a day (pod.failed-lingering).
func TestEvictedPodNamesWhatRanShort(t *testing.T) {
	for category, want := range map[string]string{
		"ephemeral-storage-limit": "ephemeral-storage limits",
		"emptydir-limit":          "sizeLimit",
		"node-memory":             "low on memory",
		"node-disk":               "low on disk",
		"node-inodes":             "out of inodes",
		"node-pids":               "process IDs",
		"unclassified":            "does not recognize",
	} {
		ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "v1", Kind: "Pod", Namespace: "demo", Name: "disk-" + category, UID: "uid-" + category, ResourceVersion: "1"}
		pod := evidence.New(domain.Observation{Ref: ref, Phase: "Failed", EvictedFor: category, CreatedAt: time.Now().UTC().Format(time.RFC3339)}, time.Now().UTC())
		r := Analyze(bundleOf(time.Now().UTC(), pod))
		got := findingsOf(r, "pod.evicted")
		if len(got) != 1 || !strings.Contains(got[0].Explanation, want) || got[0].NextSteps[0] == "" {
			t.Errorf("%s: want one pod.evicted naming %q, got %+v", category, want, got)
		}
		if len(findingsOf(r, "pod.failed-lingering")) != 0 {
			t.Errorf("%s: a Pod evicted just now is not lingering", category)
		}
	}
	running := runningPodEvidence("fine", []domain.Container{{Name: "app", Ready: "True"}})
	if got := findingsOf(Analyze(bundleOf(time.Now().UTC(), running)), "pod.evicted"); len(got) != 0 {
		t.Fatalf("a Pod that was not evicted: %+v", got)
	}
}

// A container that exited saying its disk is full is reported under its
// own rule, with the inode case spelled out.
func TestContainerExitCauseIsReported(t *testing.T) {
	for category, rule := range map[string]string{"no-space": "pod.no-space-left", "read-only-filesystem": "pod.read-only-filesystem", "too-many-open-files": "pod.too-many-open-files"} {
		pod := runningPodEvidence("writer-"+category, []domain.Container{{Name: "app", PreviousTermination: "Error", Restarts: 4, Waiting: "CrashLoopBackOff", ExitCategory: category}})
		got := findingsOf(Analyze(bundleOf(time.Now().UTC(), pod)), rule)
		if len(got) != 1 || !strings.Contains(got[0].Explanation, "Container app exited reporting") {
			t.Errorf("%s: want one %s, got %+v", category, rule, got)
		}
	}
	pod := runningPodEvidence("inode", []domain.Container{{Name: "app", PreviousTermination: "Error", Restarts: 4, Waiting: "CrashLoopBackOff", ExitCategory: "no-space"}})
	f := findingsOf(Analyze(bundleOf(time.Now().UTC(), pod)), "pod.no-space-left")[0]
	loop := findingsOf(Analyze(bundleOf(time.Now().UTC(), pod)), "pod.crash-loop")
	if len(loop) != 1 || !strings.Contains(loop[0].Explanation, `It last exited reporting "no space left on device"`) || strings.Contains(loop[0].Explanation, "unresolved") {
		t.Fatalf("the crash loop should point at the recorded cause: %+v", loop)
	}
	if !strings.Contains(f.Explanation, "inodes") || !strings.Contains(f.NextSteps[0], "pvc.inodes-saturated") || !strings.Contains(f.NextSteps[0], "df -i") {
		t.Fatalf("the full-disk finding should cover inodes and say how to check: %+v", f)
	}
}

// A crash loop whose exit reason the kubelet does not record says how to
// make it record one; with the logs fallback on, it does not.
func TestCrashLoopSaysHowToRecordTheExitReason(t *testing.T) {
	next := func(c domain.Container) string {
		got := findingsOf(Analyze(bundleOf(time.Now().UTC(), runningPodEvidence("crash", []domain.Container{c}))), "pod.crash-loop")
		if len(got) != 1 {
			t.Fatalf("want one pod.crash-loop, got %+v", got)
		}
		return got[0].NextSteps[0]
	}
	c := domain.Container{Name: "app", PreviousTermination: "Error", Restarts: 4, Waiting: "CrashLoopBackOff"}
	if !strings.Contains(next(c), "terminationMessagePolicy: FallbackToLogsOnError") {
		t.Error("without a recorded exit reason the next step should name terminationMessagePolicy")
	}
	c.LogsOnError = true
	if strings.Contains(next(c), "terminationMessagePolicy") {
		t.Error("the logs fallback is already on")
	}
	c.LogsOnError, c.ExitCategory = false, "no-space"
	if strings.Contains(next(c), "terminationMessagePolicy") {
		t.Error("the exit reason is already recorded")
	}
}

func unhealthyEvent(pod domain.ResourceRef, name string, count int64, first, last time.Time) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "v1", Kind: "Event", Namespace: pod.Namespace, Name: name, UID: "uid-" + name, ResourceVersion: "1"}
	return evidence.New(domain.Observation{Ref: ref, EventReason: "Unhealthy", EventCategory: "probe-failure", EventCount: count, EventFirstTime: first.Format(time.RFC3339), EventTime: last.Format(time.RFC3339), Regarding: &pod}, time.Now().UTC())
}

func probePod(name string, restarts int32, ready string, readyChanged time.Time) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "v1", Kind: "Pod", Namespace: "demo", Name: name, UID: "uid-" + name, ResourceVersion: "1"}
	return evidence.New(domain.Observation{Ref: ref, Phase: "Running", Containers: []domain.Container{{Name: "app", Ready: ready, Restarts: restarts, Probed: true}}, Conditions: []domain.Condition{{Type: "Ready", Status: ready, LastTransitionTime: readyChanged.Format(time.RFC3339)}}}, time.Now().UTC())
}

// A Pod whose readiness probe fails at intervals while it keeps running
// (the 10-seconds-up, 10-seconds-down case) reads as flapping, with how
// many failures over how long, in one finding however many Events
// carry them.
func TestProbeFailuresTellFlappingFromDown(t *testing.T) {
	now := time.Date(2026, 12, 28, 23, 58, 24, 0, time.UTC)
	first := now.Add(-3*time.Minute - 23*time.Second)
	for _, tc := range []struct {
		name         string
		restarts     int32
		ready        string
		readyChanged time.Time
		count        int64
		last         time.Time
		flapping     bool
	}{
		{"down-now-flapping", 0, "False", now.Add(-4 * time.Second), 9, now.Add(-3 * time.Second), true},
		{"up-now-back", 0, "True", now.Add(-6 * time.Second), 9, now.Add(-15 * time.Second), false},
		{"events-capped", 0, "False", now.Add(-4 * time.Second), 25, now.Add(-2*time.Minute - 20*time.Second), true},
		{"down-long-ago", 0, "False", now.Add(-5 * time.Minute), 9, now.Add(-5 * time.Minute), false},
		{"down-since-first-failure", 0, "False", first.Add(3 * time.Second), 9, now.Add(-3 * time.Second), false},
		{"liveness-restarts", 3, "False", now.Add(-4 * time.Second), 9, now.Add(-3 * time.Second), false},
		{"two-failures", 0, "False", now.Add(-4 * time.Second), 2, now.Add(-3 * time.Second), false},
		{"recovered-long-ago", 0, "True", now.Add(-20 * time.Minute), 9, now.Add(-25 * time.Minute), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, l := first, tc.last
			if tc.name == "recovered-long-ago" {
				f = now.Add(-40 * time.Minute)
			}
			pod := probePod(tc.name, tc.restarts, tc.ready, tc.readyChanged)
			a := unhealthyEvent(pod.Observation.Ref, tc.name+"-a", tc.count-1, f, l)
			b := unhealthyEvent(pod.Observation.Ref, tc.name+"-b", 1, f.Add(time.Minute), l)
			got := findingsOf(Analyze(bundleOf(now, pod, a, b)), "pod.probe-failing")
			if len(got) != 1 {
				t.Fatalf("want one pod.probe-failing, got %+v", got)
			}
			ex := got[0].Explanation
			if !strings.Contains(ex, "recorded "+strconv.FormatInt(tc.count, 10)+" failed probe(s)") {
				t.Errorf("the count is the sum of the Events' counts: %q", ex)
			}
			if strings.Contains(ex, "it is flapping") != tc.flapping {
				t.Errorf("flapping = %v, want %v: %q", !tc.flapping, tc.flapping, ex)
			}
			if strings.Contains(ex, "there may be more") != (tc.count >= 25) {
				t.Errorf("a count at the kubelet's burst limit is a lower bound: %q", ex)
			}
			if tc.name == "up-now-back" && !strings.Contains(ex, "ready again") {
				t.Errorf("a Pod back in service says so: %q", ex)
			}
			if len(got[0].EvidenceRefs) < 3 {
				t.Errorf("both Events back the finding: %v", got[0].EvidenceRefs)
			}
		})
	}
	pod := probePod("span", 0, "False", now)
	got := findingsOf(Analyze(bundleOf(now, pod, unhealthyEvent(pod.Observation.Ref, "span", 9, first, now))), "pod.probe-failing")
	if !strings.Contains(got[0].Explanation, "over about 3m") {
		t.Errorf("the span is rounded to minutes: %q", got[0].Explanation)
	}
}

// A workload short of replicas whose every replica already runs the
// current revision is not called a possible rollout.
func TestUnavailableWorkloadSaysWhenItIsNoRollout(t *testing.T) {
	for _, tc := range []struct {
		updated, generation, observed int64
		want                          string
	}{
		{1, 2, 2, "this is not a rollout in progress"},
		{0, 2, 2, "this may be a rollout in progress"},
		{1, 3, 2, "Controller has not observed the current generation"},
	} {
		ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "apps/v1", Kind: "Deployment", Namespace: "demo", Name: "web", UID: "uid-web", ResourceVersion: "1"}
		d := evidence.New(domain.Observation{Ref: ref, Desired: 1, Available: 0, UpdatedReplicas: tc.updated, Generation: tc.generation, ObservedGeneration: tc.observed}, time.Now().UTC())
		got := findingsOf(Analyze(bundleOf(time.Now().UTC(), d)), "workload.unavailable")
		if len(got) != 1 || !strings.Contains(got[0].Explanation, tc.want) {
			t.Errorf("updated %d: want %q, got %+v", tc.updated, tc.want, got)
		}
	}
}
