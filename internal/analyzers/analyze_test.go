package analyzers

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	collector "github.com/luiscorreiaOps/K8G/internal/collect/kubernetes"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/graph"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

var update = flag.Bool("update", false, "Update sanitized replay fixture")

func fixture(t *testing.T) domain.Bundle {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/scenarios.json")
	if err != nil {
		t.Fatal(err)
	}
	var objects []map[string]any
	// Unstructured JSON decoding preserves Kubernetes integer fields.
	var raws []json.RawMessage
	if err = json.Unmarshal(raw, &raws); err != nil {
		t.Fatal(err)
	}
	_ = objects
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: now}
	for _, raw := range raws {
		u := unstructured.Unstructured{}
		if err = u.UnmarshalJSON(raw); err != nil {
			t.Fatal(err)
		}
		b.Evidence = append(b.Evidence, evidence.New(collector.Normalize(u, b.Cluster), now))
	}
	for _, r := range collector.Resources {
		b.Coverage = append(b.Coverage, domain.Coverage{Resource: r.String(), Namespace: "demo", Status: "complete", Pages: 1})
	}
	return b
}
func TestKnownFaultsAndReplay(t *testing.T) {
	b := fixture(t)
	r := Analyze(b)
	rules := map[string]int{}
	for _, f := range r.Findings {
		rules[f.Analyzer]++
		if len(f.EvidenceRefs) == 0 {
			t.Fatal("missing evidence")
		}
		if f.Resource.Name == "healthy" {
			t.Fatal("healthy false positive")
		}
	}
	for _, rule := range []string{"pod.crash-loop", "pod.oom-killed", "pod.image-pull", "pod.pending", "workload.unavailable", "service.no-endpoints", "storage.pvc-pending"} {
		if rules[rule] != 1 {
			t.Errorf("%s count=%d", rule, rules[rule])
		}
	}
	if r.Model.Calls != 0 || r.Model.Mode != "off" {
		t.Fatal("model must be off")
	}
	raw, _ := json.Marshal(b)
	if strings.Contains(string(raw), "do-not-export") || strings.Contains(string(raw), "private") {
		t.Fatal("sensitive data leaked")
	}
	decoded, err := evidence.Decode(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if !sameReport(r, Analyze(decoded)) {
		t.Fatal("replay differs")
	}
	if *update {
		raw, _ := json.MarshalIndent(b, "", "  ")
		if err := os.WriteFile("../../testdata/replay.json", append(raw, '\n'), 0600); err != nil {
			t.Fatal(err)
		}
	}
	stored, err := evidence.Load("../../testdata/replay.json")
	if err != nil {
		t.Fatal(err)
	}
	if !sameReport(r, Analyze(stored)) {
		t.Fatal("golden fixture differs; review and use -update")
	}
}

// TestCorrelationQueries: a Pod gets a restart-count PromQL query and a
// pod-scoped LogQL query, other namespaced Kinds get a namespace-scoped
// LogQL query, and cluster-scoped resources get none.
func TestCorrelationQueries(t *testing.T) {
	t.Run("pod-gets-promql-and-pod-scoped-logql", func(t *testing.T) {
		qs := correlationQueriesFor(domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: "checkout-abc"})
		if len(qs) != 2 {
			t.Fatalf("expected 2 queries, got %+v", qs)
		}
		if qs[0].Type != "promql" || !strings.Contains(qs[0].Query, `namespace="demo"`) || !strings.Contains(qs[0].Query, `pod="checkout-abc"`) {
			t.Fatalf("unexpected promql query: %+v", qs[0])
		}
		if qs[1].Type != "logql" || qs[1].Query != `{namespace="demo", pod="checkout-abc"}` {
			t.Fatalf("unexpected logql query: %+v", qs[1])
		}
	})
	t.Run("non-pod-gets-namespace-scoped-logql-only", func(t *testing.T) {
		qs := correlationQueriesFor(domain.ResourceRef{Kind: "Deployment", Namespace: "demo", Name: "checkout"})
		if len(qs) != 1 || qs[0].Type != "logql" || qs[0].Query != `{namespace="demo"}` {
			t.Fatalf("unexpected queries: %+v", qs)
		}
	})
	t.Run("cluster-scoped-gets-no-queries", func(t *testing.T) {
		qs := correlationQueriesFor(domain.ResourceRef{Kind: "Node", Name: "node-1"})
		if qs != nil {
			t.Fatalf("expected no queries for a cluster-scoped resource, got %+v", qs)
		}
	})
}

func TestFindingsCarryCorrelationQueries(t *testing.T) {
	b := fixture(t)
	r := Analyze(b)
	if len(r.Findings) == 0 {
		t.Fatal("expected at least one finding from the fixture")
	}
	for _, f := range r.Findings {
		if len(f.CorrelationQueries) == 0 {
			t.Fatalf("expected %s to carry correlation queries (namespace=%q)", f.Analyzer, f.Resource.Namespace)
		}
	}
}
func jobEvidence(name string, failedTransitionTime string) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "batch/v1", Kind: "Job", Namespace: "demo", Name: name, UID: "uid-" + name, ResourceVersion: "1"}
	o := domain.Observation{Ref: ref, Conditions: []domain.Condition{{Type: "Failed", Status: "True", Reason: "BackoffLimitExceeded", LastTransitionTime: failedTransitionTime}}}
	return evidence.New(o, time.Now().UTC())
}

// TestJobFailedLingering: job.failed-lingering is added on top of
// job.failed, which fires regardless of the failure's age.
func TestJobFailedLingering(t *testing.T) {
	now := time.Now().UTC()
	cases := []struct {
		name          string
		failedAt      string
		wantLingering bool
	}{
		{"just-failed", now.Add(-1 * time.Minute).Format(time.RFC3339), false},
		{"failed-12h-ago", now.Add(-12 * time.Hour).Format(time.RFC3339), false},
		{"failed-25h-ago", now.Add(-25 * time.Hour).Format(time.RFC3339), true},
		{"failed-30d-ago", now.Add(-30 * 24 * time.Hour).Format(time.RFC3339), true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: now, Evidence: []domain.Evidence{jobEvidence(c.name, c.failedAt)}, Coverage: []domain.Coverage{{Resource: "jobs", Namespace: "demo", Status: "complete"}}}
			r := Analyze(b)
			gotFailed, gotLingering := false, false
			for _, f := range r.Findings {
				if f.Analyzer == "job.failed" {
					gotFailed = true
				}
				if f.Analyzer == "job.failed-lingering" {
					gotLingering = true
				}
			}
			if !gotFailed {
				t.Fatal("expected job.failed to fire regardless of how long ago the failure happened")
			}
			if gotLingering != c.wantLingering {
				t.Fatalf("job.failed-lingering: want %v got %v", c.wantLingering, gotLingering)
			}
		})
	}
}

func podFailedEvidence(name, createdAt string) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "v1", Kind: "Pod", Namespace: "demo", Name: name, UID: "uid-" + name, ResourceVersion: "1"}
	return evidence.New(domain.Observation{Ref: ref, Phase: "Failed", CreatedAt: createdAt}, time.Now().UTC())
}

func TestPodFailedLingering(t *testing.T) {
	now := time.Now().UTC()
	cases := []struct {
		name string
		age  time.Duration
		want bool
	}{
		{"fresh", time.Minute, false},
		{"12h", 12 * time.Hour, false},
		{"25h", 25 * time.Hour, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: now, Evidence: []domain.Evidence{podFailedEvidence(c.name, now.Add(-c.age).Format(time.RFC3339))}, Coverage: []domain.Coverage{{Resource: "pods", Namespace: "demo", Status: "complete"}}}
			r := Analyze(b)
			got := false
			for _, f := range r.Findings {
				if f.Analyzer == "pod.failed-lingering" {
					got = true
				}
			}
			if got != c.want {
				t.Fatalf("want %v got %v findings=%+v", c.want, got, r.Findings)
			}
		})
	}
}

func cronJobEvidence(name string, suspend bool, schedule, lastScheduleTime, lastSuccessfulTime string) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "batch/v1", Kind: "CronJob", Namespace: "demo", Name: name, UID: "uid-" + name, ResourceVersion: "1"}
	o := domain.Observation{Ref: ref, Schedule: schedule, Suspend: suspend, LastScheduleTime: lastScheduleTime, LastSuccessfulTime: lastSuccessfulTime}
	return evidence.New(o, time.Now().UTC())
}

func TestCronJobLastRunNotSuccessful(t *testing.T) {
	cases := []struct {
		name                                           string
		suspend                                        bool
		schedule, lastScheduleTime, lastSuccessfulTime string
		wantFinding                                    bool
	}{
		{"never-scheduled", false, "*/5 * * * *", "", "", false},
		// On success, lastSuccessfulTime is a few seconds after
		// lastScheduleTime, never equal to it.
		{"succeeded", false, "*/5 * * * *", "2026-12-09T00:05:00Z", "2026-12-09T00:05:04Z", false},
		{"failed-or-running", false, "*/5 * * * *", "2026-12-09T00:05:00Z", "2026-12-09T00:00:04Z", true},
		{"never-succeeded", false, "*/5 * * * *", "2026-12-09T00:05:00Z", "", true},
		{"suspended-not-flagged", true, "*/5 * * * *", "2026-12-09T00:05:00Z", "", false},
		{"no-schedule-not-flagged", false, "", "2026-12-09T00:05:00Z", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{cronJobEvidence(c.name, c.suspend, c.schedule, c.lastScheduleTime, c.lastSuccessfulTime)}, Coverage: []domain.Coverage{{Resource: "cronjobs", Namespace: "demo", Status: "complete"}}}
			r := Analyze(b)
			found := false
			for _, f := range r.Findings {
				if f.Analyzer == "cronjob.last-run-not-successful" {
					found = true
				}
			}
			if found != c.wantFinding {
				t.Fatalf("wantFinding=%v got=%v findings=%+v", c.wantFinding, found, r.Findings)
			}
		})
	}
}

func TestCronJobGracePeriodSuppressesStillRunning(t *testing.T) {
	now := time.Now().UTC()
	cases := []struct {
		name string
		age  time.Duration
		want bool
	}{
		{"just-scheduled", time.Minute, false},
		{"within-grace-period", 30 * time.Minute, false},
		{"past-grace-period", 90 * time.Minute, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			scheduled := now.Add(-c.age).Format(time.RFC3339)
			b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: now, Evidence: []domain.Evidence{cronJobEvidence(c.name, false, "*/5 * * * *", scheduled, "")}, Coverage: []domain.Coverage{{Resource: "cronjobs", Namespace: "demo", Status: "complete"}}}
			r := Analyze(b)
			found := false
			for _, f := range r.Findings {
				if f.Analyzer == "cronjob.last-run-not-successful" {
					found = true
				}
			}
			if found != c.want {
				t.Fatalf("want %v got %v findings=%+v", c.want, found, r.Findings)
			}
		})
	}
}

func nodeEvidence(name string, conditions []domain.Condition) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "v1", Kind: "Node", Name: name, UID: "uid-" + name, ResourceVersion: "1"}
	return evidence.New(domain.Observation{Ref: ref, Conditions: conditions}, time.Now().UTC())
}

// TestNodePressureConditions: pressure conditions are problems when True,
// Ready when not True.
func TestNodePressureConditions(t *testing.T) {
	cases := []struct {
		name       string
		conditions []domain.Condition
		want       string
	}{
		{"healthy", []domain.Condition{{Type: "Ready", Status: "True"}, {Type: "MemoryPressure", Status: "False"}, {Type: "DiskPressure", Status: "False"}, {Type: "PIDPressure", Status: "False"}}, ""},
		{"memory", []domain.Condition{{Type: "Ready", Status: "True"}, {Type: "MemoryPressure", Status: "True", Reason: "KubeletHasInsufficientMemory"}}, "node.memory-pressure"},
		{"disk", []domain.Condition{{Type: "Ready", Status: "True"}, {Type: "DiskPressure", Status: "True", Reason: "KubeletHasDiskPressure"}}, "node.disk-pressure"},
		{"pid", []domain.Condition{{Type: "Ready", Status: "True"}, {Type: "PIDPressure", Status: "True", Reason: "KubeletHasInsufficientPID"}}, "node.pid-pressure"},
		{"not-ready", []domain.Condition{{Type: "Ready", Status: "False", Reason: "KubeletNotReady"}}, "node.not-ready"},
		{"unknown-ready", []domain.Condition{{Type: "Ready", Status: "Unknown"}}, "node.not-ready"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{nodeEvidence(c.name, c.conditions)}, Coverage: []domain.Coverage{{Resource: "nodes", Status: "complete"}}}
			r := Analyze(b)
			var got []string
			for _, f := range r.Findings {
				got = append(got, f.Analyzer)
			}
			if c.want == "" {
				if len(got) != 0 {
					t.Fatalf("expected no findings for a healthy node, got %v", got)
				}
				return
			}
			found := false
			for _, a := range got {
				if a == c.want {
					found = true
				}
			}
			if !found {
				t.Fatalf("expected %q among findings, got %v", c.want, got)
			}
		})
	}
}

// TestNodeNotReadySuppressedForDeliberatelyDrainedNodes: a cordoned or
// shutdown-tainted Node suppresses node.not-ready but not the pressure
// findings, which still affect its running Pods.
func TestNodeNotReadySuppressedForDeliberatelyDrainedNodes(t *testing.T) {
	notReady := []domain.Condition{{Type: "Ready", Status: "False", Reason: "KubeletNotReady"}, {Type: "MemoryPressure", Status: "True", Reason: "KubeletHasInsufficientMemory"}}
	cases := []struct {
		name          string
		unschedulable bool
		taints        []string
		wantNotReady  bool
	}{
		{"ordinary-not-ready", false, nil, true},
		{"cordoned", true, nil, false},
		{"shutdown-taint", false, []string{"node.cloudprovider.kubernetes.io/shutdown"}, false},
		{"unschedulable-taint", false, []string{"node.kubernetes.io/unschedulable"}, false},
		{"out-of-service-taint", false, []string{"node.kubernetes.io/out-of-service"}, false},
		{"unrelated-taint-still-flagged", false, []string{"dedicated=gpu:NoSchedule"}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "v1", Kind: "Node", Name: c.name, UID: "uid-" + c.name, ResourceVersion: "1"}
			ev := evidence.New(domain.Observation{Ref: ref, Conditions: notReady, NodeUnschedulable: c.unschedulable, NodeTaints: c.taints}, time.Now().UTC())
			b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{ev}, Coverage: []domain.Coverage{{Resource: "nodes", Status: "complete"}}}
			r := Analyze(b)
			gotNotReady, gotMemoryPressure := false, false
			for _, f := range r.Findings {
				if f.Analyzer == "node.not-ready" {
					gotNotReady = true
				}
				if f.Analyzer == "node.memory-pressure" {
					gotMemoryPressure = true
				}
			}
			if gotNotReady != c.wantNotReady {
				t.Fatalf("node.not-ready: want %v got %v (findings=%+v)", c.wantNotReady, gotNotReady, r.Findings)
			}
			if !gotMemoryPressure {
				t.Fatal("expected node.memory-pressure to still fire regardless of drain state")
			}
		})
	}
}

func deploymentReplicasEvidence(name string, desired, created int64) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "apps/v1", Kind: "Deployment", Namespace: "demo", Name: name, UID: "uid-" + name, ResourceVersion: "1"}
	return evidence.New(domain.Observation{Ref: ref, Desired: desired, Available: created, CreatedReplicas: created}, time.Now().UTC())
}

func TestReplicasNotCreated(t *testing.T) {
	t.Run("all-created-no-finding", func(t *testing.T) {
		b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{deploymentReplicasEvidence("ok", 3, 3)}, Coverage: []domain.Coverage{{Resource: "deployments", Namespace: "demo", Status: "complete"}}}
		for _, f := range Analyze(b).Findings {
			if f.Analyzer == "workload.replicas-not-created" {
				t.Fatalf("unexpected finding: %+v", f)
			}
		}
	})
	t.Run("some-missing-flagged-without-quota-correlation", func(t *testing.T) {
		b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{deploymentReplicasEvidence("short", 5, 2)}, Coverage: []domain.Coverage{{Resource: "deployments", Namespace: "demo", Status: "complete"}}}
		r := Analyze(b)
		var found *domain.Finding
		for i, f := range r.Findings {
			if f.Analyzer == "workload.replicas-not-created" {
				found = &r.Findings[i]
			}
		}
		if found == nil {
			t.Fatal("expected workload.replicas-not-created")
		}
		if strings.Contains(found.Explanation, "ResourceQuota finding") {
			t.Fatalf("expected no quota correlation without an actual quota finding: %q", found.Explanation)
		}
	})
	t.Run("correlated-with-quota-finding-in-same-namespace", func(t *testing.T) {
		b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{
			deploymentReplicasEvidence("short", 5, 2),
			quotaEvidence("tight-quota", map[string]string{"pods": "2"}, map[string]string{"pods": "2"}),
		}, Coverage: []domain.Coverage{{Resource: "deployments", Namespace: "demo", Status: "complete"}, {Resource: "resourcequotas", Namespace: "demo", Status: "complete"}}}
		r := Analyze(b)
		var found *domain.Finding
		for i, f := range r.Findings {
			if f.Analyzer == "workload.replicas-not-created" {
				found = &r.Findings[i]
			}
		}
		if found == nil {
			t.Fatal("expected workload.replicas-not-created")
		}
		if !strings.Contains(found.Explanation, "ResourceQuota finding") {
			t.Fatalf("expected the explanation to mention the correlated quota finding: %q", found.Explanation)
		}
		if found.ID != domain.Hash([]string{found.Analyzer, found.Resource.Key(), found.Explanation}) {
			t.Fatal("expected Finding.ID to be recomputed after the explanation was enriched")
		}
	})
}

func quotaEvidence(name string, hard, used map[string]string) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "v1", Kind: "ResourceQuota", Namespace: "demo", Name: name, UID: "uid-" + name, ResourceVersion: "1"}
	return evidence.New(domain.Observation{Ref: ref, QuotaHard: hard, QuotaUsed: used}, time.Now().UTC())
}

// TestResourceQuotaThresholds also checks that equivalent quantities such
// as "100m" and "0.1" compare equal.
func TestResourceQuotaThresholds(t *testing.T) {
	cases := []struct {
		name       string
		hard, used map[string]string
		want       string
	}{
		{"plenty", map[string]string{"pods": "100"}, map[string]string{"pods": "5"}, ""},
		{"near", map[string]string{"pods": "100"}, map[string]string{"pods": "91"}, "quota.near-limit"},
		{"exact-threshold", map[string]string{"requests.cpu": "10"}, map[string]string{"requests.cpu": "9"}, "quota.near-limit"},
		{"exceeded", map[string]string{"pods": "10"}, map[string]string{"pods": "10"}, "quota.exceeded"},
		{"over", map[string]string{"secrets": "5"}, map[string]string{"secrets": "7"}, "quota.exceeded"},
		{"textual-forms-equal", map[string]string{"requests.cpu": "1"}, map[string]string{"requests.cpu": "1000m"}, "quota.exceeded"},
		{"zero-hard-ignored", map[string]string{"pods": "0"}, map[string]string{"pods": "0"}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{quotaEvidence(c.name, c.hard, c.used)}, Coverage: []domain.Coverage{{Resource: "resourcequotas", Namespace: "demo", Status: "complete"}}}
			r := Analyze(b)
			var got []string
			for _, f := range r.Findings {
				got = append(got, f.Analyzer)
			}
			if c.want == "" {
				if len(got) != 0 {
					t.Fatalf("expected no findings, got %v", got)
				}
				return
			}
			found := false
			for _, a := range got {
				if a == c.want {
					found = true
				}
			}
			if !found {
				t.Fatalf("expected %q among findings, got %v", c.want, got)
			}
		})
	}
}

func ingressEvidence(name string, addresses, backends []string) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "networking.k8s.io/v1", Kind: "Ingress", Namespace: "demo", Name: name, UID: "uid-" + name, ResourceVersion: "1"}
	return evidence.New(domain.Observation{Ref: ref, IngressAddresses: addresses, IngressBackendServices: backends}, time.Now().UTC())
}

func serviceEvidence(name string) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "v1", Kind: "Service", Namespace: "demo", Name: name, UID: "uid-" + name, ResourceVersion: "1"}
	return evidence.New(domain.Observation{Ref: ref}, time.Now().UTC())
}

func certificateEvidence(name, notAfter string) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "cert-manager.io/v1", Kind: "Certificate", Namespace: "demo", Name: name, UID: "uid-" + name, ResourceVersion: "1"}
	return evidence.New(domain.Observation{Ref: ref, CertNotAfter: notAfter}, time.Now().UTC())
}

func TestCertificateExpiry(t *testing.T) {
	now := time.Now().UTC()
	cases := []struct {
		name     string
		notAfter string
		want     string
	}{
		{"healthy", now.Add(90 * 24 * time.Hour).Format(time.RFC3339), ""},
		{"expiring-soon", now.Add(10 * 24 * time.Hour).Format(time.RFC3339), "cert.expiring-soon"},
		{"expired", now.Add(-24 * time.Hour).Format(time.RFC3339), "cert.expired"},
		{"no-notafter-not-flagged", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: now, Evidence: []domain.Evidence{certificateEvidence(c.name, c.notAfter)}, Coverage: []domain.Coverage{{Resource: "certificates", Namespace: "demo", Status: "complete"}}}
			r := Analyze(b)
			var got []string
			for _, f := range r.Findings {
				got = append(got, f.Analyzer)
			}
			if c.want == "" {
				if len(got) != 0 {
					t.Fatalf("expected no findings, got %v", got)
				}
				return
			}
			found := false
			for _, a := range got {
				if a == c.want {
					found = true
				}
			}
			if !found {
				t.Fatalf("expected %q among findings, got %v", c.want, got)
			}
		})
	}
}

// TestIngressNoAddressAndMissingBackend: missing-backend-service is only
// reported when Service collection is complete.
func TestIngressNoAddressAndMissingBackend(t *testing.T) {
	t.Run("no-address", func(t *testing.T) {
		b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{ingressEvidence("no-addr", nil, nil)}, Coverage: []domain.Coverage{{Resource: "ingresses", Namespace: "demo", Status: "complete"}}}
		r := Analyze(b)
		found := false
		for _, f := range r.Findings {
			if f.Analyzer == "ingress.no-address" {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected ingress.no-address, got %+v", r.Findings)
		}
	})
	t.Run("has-address-no-finding", func(t *testing.T) {
		b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{ingressEvidence("has-addr", []string{"1.2.3.4"}, nil)}, Coverage: []domain.Coverage{{Resource: "ingresses", Namespace: "demo", Status: "complete"}}}
		r := Analyze(b)
		if len(r.Findings) != 0 {
			t.Fatalf("expected no findings, got %+v", r.Findings)
		}
	})
	t.Run("missing-backend-when-services-complete", func(t *testing.T) {
		b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{ingressEvidence("ing", []string{"1.2.3.4"}, []string{"ghost-service"})}, Coverage: []domain.Coverage{{Resource: "networking.k8s.io/v1, Resource=ingresses", Namespace: "demo", Status: "complete"}, {Resource: "/v1, Resource=services", Namespace: "demo", Status: "complete"}}}
		r := Analyze(b)
		found := false
		for _, f := range r.Findings {
			if f.Analyzer == "ingress.missing-backend-service" {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected ingress.missing-backend-service, got %+v", r.Findings)
		}
	})
	t.Run("existing-backend-no-finding", func(t *testing.T) {
		b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{ingressEvidence("ing", []string{"1.2.3.4"}, []string{"real-service"}), serviceEvidence("real-service")}, Coverage: []domain.Coverage{{Resource: "networking.k8s.io/v1, Resource=ingresses", Namespace: "demo", Status: "complete"}, {Resource: "/v1, Resource=services", Namespace: "demo", Status: "complete"}}}
		r := Analyze(b)
		for _, f := range r.Findings {
			if f.Analyzer == "ingress.missing-backend-service" {
				t.Fatalf("unexpected finding for an existing backend: %+v", f)
			}
		}
	})
	t.Run("not-flagged-when-service-coverage-incomplete", func(t *testing.T) {
		b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{ingressEvidence("ing", []string{"1.2.3.4"}, []string{"ghost-service"})}, Coverage: []domain.Coverage{{Resource: "networking.k8s.io/v1, Resource=ingresses", Namespace: "demo", Status: "complete"}, {Resource: "/v1, Resource=services", Namespace: "demo", Status: "partial", Reason: "access-denied"}}}
		r := Analyze(b)
		for _, f := range r.Findings {
			if f.Analyzer == "ingress.missing-backend-service" {
				t.Fatalf("must not infer a missing backend from incomplete Service coverage: %+v", f)
			}
		}
	})
}

func pvcEvidence(name, storageClassName, phase string) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "v1", Kind: "PersistentVolumeClaim", Namespace: "demo", Name: name, UID: "uid-" + name, ResourceVersion: "1"}
	return evidence.New(domain.Observation{Ref: ref, Phase: phase, StorageClassName: storageClassName}, time.Now().UTC())
}

func storageClassEvidence(name string) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "storage.k8s.io/v1", Kind: "StorageClass", Name: name, UID: "uid-" + name, ResourceVersion: "1"}
	return evidence.New(domain.Observation{Ref: ref}, time.Now().UTC())
}

func TestPVCMissingStorageClass(t *testing.T) {
	t.Run("missing-when-storageclass-coverage-complete", func(t *testing.T) {
		b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{pvcEvidence("data", "ghost-class", "Pending")}, Coverage: []domain.Coverage{{Resource: "/v1, Resource=persistentvolumeclaims", Namespace: "demo", Status: "complete"}, {Resource: "storage.k8s.io/v1, Resource=storageclasses", Namespace: "demo", Status: "complete"}}}
		r := Analyze(b)
		found := false
		for _, f := range r.Findings {
			if f.Analyzer == "storage.missing-storageclass" {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected storage.missing-storageclass, got %+v", r.Findings)
		}
	})
	t.Run("existing-storageclass-no-finding", func(t *testing.T) {
		b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{pvcEvidence("data", "real-class", "Bound"), storageClassEvidence("real-class")}, Coverage: []domain.Coverage{{Resource: "/v1, Resource=persistentvolumeclaims", Namespace: "demo", Status: "complete"}, {Resource: "storage.k8s.io/v1, Resource=storageclasses", Namespace: "demo", Status: "complete"}}}
		r := Analyze(b)
		for _, f := range r.Findings {
			if f.Analyzer == "storage.missing-storageclass" {
				t.Fatalf("unexpected finding for an existing StorageClass: %+v", f)
			}
		}
	})
	t.Run("not-flagged-when-storageclass-coverage-incomplete", func(t *testing.T) {
		b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{pvcEvidence("data", "ghost-class", "Pending")}, Coverage: []domain.Coverage{{Resource: "/v1, Resource=persistentvolumeclaims", Namespace: "demo", Status: "complete"}, {Resource: "storage.k8s.io/v1, Resource=storageclasses", Namespace: "demo", Status: "partial", Reason: "access-denied"}}}
		r := Analyze(b)
		for _, f := range r.Findings {
			if f.Analyzer == "storage.missing-storageclass" {
				t.Fatalf("must not infer a missing StorageClass from incomplete coverage: %+v", f)
			}
		}
	})
	t.Run("no-finding-without-a-storageclass-name", func(t *testing.T) {
		b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{pvcEvidence("data", "", "Bound")}, Coverage: []domain.Coverage{{Resource: "/v1, Resource=persistentvolumeclaims", Namespace: "demo", Status: "complete"}, {Resource: "storage.k8s.io/v1, Resource=storageclasses", Namespace: "demo", Status: "complete"}}}
		r := Analyze(b)
		for _, f := range r.Findings {
			if f.Analyzer == "storage.missing-storageclass" {
				t.Fatalf("unexpected finding with no StorageClassName at all (cluster default): %+v", f)
			}
		}
	})
}

func hpaEvidence(name string, conditions []domain.Condition) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "autoscaling/v2", Kind: "HorizontalPodAutoscaler", Namespace: "demo", Name: name, UID: "uid-" + name, ResourceVersion: "1"}
	return evidence.New(domain.Observation{Ref: ref, Conditions: conditions}, time.Now().UTC())
}

func TestHPAConditions(t *testing.T) {
	cases := []struct {
		name       string
		conditions []domain.Condition
		want       string
	}{
		{"scaling-active-false", []domain.Condition{{Type: "ScalingActive", Status: "False", Reason: "FailedGetResourceMetric"}}, "hpa.scaling-inactive"},
		{"able-to-scale-false", []domain.Condition{{Type: "AbleToScale", Status: "False", Reason: "FailedGetScale"}}, "hpa.unable-to-scale"},
		{"scaling-limited-true", []domain.Condition{{Type: "ScalingLimited", Status: "True", Reason: "TooFewReplicas"}}, "hpa.scaling-limited"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{hpaEvidence("web", c.conditions)}, Coverage: []domain.Coverage{{Resource: "horizontalpodautoscalers", Namespace: "demo", Status: "complete"}}}
			r := Analyze(b)
			found := false
			for _, f := range r.Findings {
				if f.Analyzer == c.want {
					found = true
				}
			}
			if !found {
				t.Fatalf("expected %s, got %+v", c.want, r.Findings)
			}
		})
	}
}

func TestHPAHealthyConditionsProduceNoFindings(t *testing.T) {
	healthy := []domain.Condition{
		{Type: "AbleToScale", Status: "True", Reason: "ReadyForNewScale"},
		{Type: "ScalingActive", Status: "True", Reason: "ValidMetricFound"},
		{Type: "ScalingLimited", Status: "False", Reason: "DesiredWithinRange"},
	}
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{hpaEvidence("web", healthy)}, Coverage: []domain.Coverage{{Resource: "horizontalpodautoscalers", Namespace: "demo", Status: "complete"}}}
	r := Analyze(b)
	if len(r.Findings) != 0 {
		t.Fatalf("expected no findings for a fully healthy HPA, got %+v", r.Findings)
	}
}

func TestHPAAtCeilingAboveTargetFindingUsesResourceMetrics(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "autoscaling/v2", Kind: "HorizontalPodAutoscaler", Namespace: "demo", Name: "web", UID: "uid-web", ResourceVersion: "1"}
	above := int64(95)
	target := int64(80)
	o := domain.Observation{
		Ref:               ref,
		HPABoundsObserved: true, HPAMinReplicas: 2, HPAMaxReplicas: 8,
		HPAObservedReplicas: true, HPACurrentReplicas: 8, HPADesiredReplicas: 8,
		HPAResourceMetrics: []domain.HPAResourceMetric{
			{Resource: "cpu", TargetType: "Utilization", TargetAverageUtilization: &target, CurrentAverageUtilization: &above},
		},
	}
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{evidence.New(o, time.Now().UTC())}, Coverage: []domain.Coverage{{Resource: "horizontalpodautoscalers", Namespace: "demo", Status: "complete"}}}
	r := Analyze(b)
	found := false
	for _, f := range r.Findings {
		if f.Analyzer == "hpa.at-ceiling-above-target" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected hpa.at-ceiling-above-target, got %+v", r.Findings)
	}
}

func TestHPABelowCeilingWithHighUtilizationProducesNoCeilingFinding(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "autoscaling/v2", Kind: "HorizontalPodAutoscaler", Namespace: "demo", Name: "web", UID: "uid-web", ResourceVersion: "1"}
	above := int64(95)
	target := int64(80)
	o := domain.Observation{
		Ref:               ref,
		HPABoundsObserved: true, HPAMinReplicas: 2, HPAMaxReplicas: 8,
		// Below the ceiling the HPA can still scale, so utilization above
		// target alone must not produce the ceiling finding.
		HPAObservedReplicas: true, HPACurrentReplicas: 5, HPADesiredReplicas: 6,
		HPAResourceMetrics: []domain.HPAResourceMetric{
			{Resource: "cpu", TargetType: "Utilization", TargetAverageUtilization: &target, CurrentAverageUtilization: &above},
		},
	}
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{evidence.New(o, time.Now().UTC())}, Coverage: []domain.Coverage{{Resource: "horizontalpodautoscalers", Namespace: "demo", Status: "complete"}}}
	r := Analyze(b)
	for _, f := range r.Findings {
		if f.Analyzer == "hpa.at-ceiling-above-target" {
			t.Fatalf("unexpected hpa.at-ceiling-above-target when not at maxReplicas: %+v", r.Findings)
		}
	}
}

func vpaEvidence(name string, conditions []domain.Condition) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "autoscaling.k8s.io/v1", Kind: "VerticalPodAutoscaler", Namespace: "demo", Name: name, UID: "uid-" + name, ResourceVersion: "1"}
	return evidence.New(domain.Observation{Ref: ref, Conditions: conditions}, time.Now().UTC())
}

func TestVPAConditions(t *testing.T) {
	cases := []struct {
		name       string
		conditions []domain.Condition
		want       string
	}{
		{"recommendation-provided-false", []domain.Condition{{Type: "RecommendationProvided", Status: "False", Reason: "NoPodsMatched"}}, "vpa.recommendation-unavailable"},
		{"low-confidence-true", []domain.Condition{{Type: "LowConfidence", Status: "True", Reason: "NotEnoughHistory"}}, "vpa.low-confidence"},
		{"no-pods-matched-true", []domain.Condition{{Type: "NoPodsMatched", Status: "True", Reason: "NoPodsMatched"}}, "vpa.no-pods-matched"},
		{"fetching-history-true", []domain.Condition{{Type: "FetchingHistory", Status: "True", Reason: "FetchingHistory"}}, "vpa.fetching-history"},
		{"config-deprecated-true", []domain.Condition{{Type: "ConfigDeprecated", Status: "True", Reason: "DeprecatedField"}}, "vpa.config-deprecated"},
		{"config-unsupported-true", []domain.Condition{{Type: "ConfigUnsupported", Status: "True", Reason: "UnsupportedUpdateMode"}}, "vpa.config-unsupported"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{vpaEvidence("web", c.conditions)}, Coverage: []domain.Coverage{{Resource: "verticalpodautoscalers", Namespace: "demo", Status: "complete"}}}
			r := Analyze(b)
			found := false
			for _, f := range r.Findings {
				if f.Analyzer == c.want {
					found = true
				}
			}
			if !found {
				t.Fatalf("expected %s, got %+v", c.want, r.Findings)
			}
		})
	}
}

func TestVPAHealthyConditionsProduceNoFindings(t *testing.T) {
	healthy := []domain.Condition{
		{Type: "RecommendationProvided", Status: "True", Reason: "RecommendationProvided"},
	}
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{vpaEvidence("web", healthy)}, Coverage: []domain.Coverage{{Resource: "verticalpodautoscalers", Namespace: "demo", Status: "complete"}}}
	r := Analyze(b)
	if len(r.Findings) != 0 {
		t.Fatalf("expected no findings for a fully healthy VPA, got %+v", r.Findings)
	}
}

func fluxEvidence(kind, apiVersion, name string, conditions []domain.Condition) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: apiVersion, Kind: kind, Namespace: "demo", Name: name, UID: "uid-" + name, ResourceVersion: "1"}
	return evidence.New(domain.Observation{Ref: ref, Conditions: conditions}, time.Now().UTC())
}

func TestKustomizationNotReady(t *testing.T) {
	notReady := []domain.Condition{{Type: "Ready", Status: "False", Reason: "BuildFailed"}}
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{fluxEvidence("Kustomization", "kustomize.toolkit.fluxcd.io/v1", "web", notReady)}, Coverage: []domain.Coverage{{Resource: "kustomizations", Namespace: "demo", Status: "complete"}}}
	r := Analyze(b)
	found := false
	for _, f := range r.Findings {
		if f.Analyzer == "gitops.kustomization-not-ready" && strings.Contains(f.Explanation, "BuildFailed") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected gitops.kustomization-not-ready citing BuildFailed, got %+v", r.Findings)
	}
}

func TestKustomizationReadyProducesNoFindings(t *testing.T) {
	ready := []domain.Condition{{Type: "Ready", Status: "True", Reason: "ReconciliationSucceeded"}}
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{fluxEvidence("Kustomization", "kustomize.toolkit.fluxcd.io/v1", "web", ready)}, Coverage: []domain.Coverage{{Resource: "kustomizations", Namespace: "demo", Status: "complete"}}}
	r := Analyze(b)
	if len(r.Findings) != 0 {
		t.Fatalf("expected no findings for a Ready Kustomization, got %+v", r.Findings)
	}
}

func TestHelmReleaseNotReady(t *testing.T) {
	notReady := []domain.Condition{{Type: "Ready", Status: "False", Reason: "UpgradeFailed"}}
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{fluxEvidence("HelmRelease", "helm.toolkit.fluxcd.io/v2", "web", notReady)}, Coverage: []domain.Coverage{{Resource: "helmreleases", Namespace: "demo", Status: "complete"}}}
	r := Analyze(b)
	found := false
	for _, f := range r.Findings {
		if f.Analyzer == "gitops.helmrelease-not-ready" && strings.Contains(f.Explanation, "UpgradeFailed") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected gitops.helmrelease-not-ready citing UpgradeFailed, got %+v", r.Findings)
	}
}

func TestHelmReleaseReadyProducesNoFindings(t *testing.T) {
	ready := []domain.Condition{{Type: "Ready", Status: "True", Reason: "InstallSucceeded"}}
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{fluxEvidence("HelmRelease", "helm.toolkit.fluxcd.io/v2", "web", ready)}, Coverage: []domain.Coverage{{Resource: "helmreleases", Namespace: "demo", Status: "complete"}}}
	r := Analyze(b)
	if len(r.Findings) != 0 {
		t.Fatalf("expected no findings for a Ready HelmRelease, got %+v", r.Findings)
	}
}

func TestPersistentVolumeFailed(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", Kind: "PersistentVolume", Name: "pv-1", UID: "pv-1"}
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{evidence.New(domain.Observation{Ref: ref, Phase: "Failed"}, time.Now().UTC())}, Coverage: []domain.Coverage{{Resource: "/v1, Resource=persistentvolumes", Status: "complete"}}}
	r := Analyze(b)
	found := false
	for _, f := range r.Findings {
		if f.Analyzer == "pv.failed" && f.Severity == "critical" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected pv.failed (critical), got %+v", r.Findings)
	}
}

func TestPartialCoverageDoesNotInventMissingEndpoints(t *testing.T) {
	b := fixture(t)
	for i := range b.Coverage {
		if strings.Contains(b.Coverage[i].Resource, "endpointslices") {
			b.Coverage[i].Status = "partial"
		}
	}
	r := Analyze(b)
	if r.Status != "partial" {
		t.Fatal(r.Status)
	}
	for _, f := range r.Findings {
		if f.Analyzer == "service.no-endpoints" {
			t.Fatal("absence inferred from missing permission")
		}
	}
}
func TestGraphScopeAndOwners(t *testing.T) {
	b := fixture(t)
	g := graph.Build(b)
	var root string
	for _, n := range g.Nodes {
		if n.Resource.Name == "checkout" {
			root = n.ID
		}
	}
	related := graph.Related(g, root)
	count := 0
	for _, n := range g.Nodes {
		if related[n.ID] {
			count++
		}
	}
	if count != 3 {
		t.Fatalf("expected deployment/RS/pod, got %d", count)
	}
	for i := range b.Evidence {
		if b.Evidence[i].Observation.Ref.Kind == "Pod" && b.Evidence[i].Observation.Ref.Name == "healthy" {
			b.Evidence[i].Observation.Ref.Namespace = "other"
		}
	}
	g = graph.Build(b)
	for _, e := range g.Edges {
		if e.Relation == "selects" {
			t.Fatal("cross namespace selector edge")
		}
	}
}
func TestHealthyAndScaledZero(t *testing.T) {
	b := fixture(t)
	b.Evidence = nil
	for _, e := range fixture(t).Evidence {
		if e.Observation.Ref.Name == "healthy" || e.Observation.Ref.Name == "healthy-ep" {
			b.Evidence = append(b.Evidence, e)
		}
		if e.Observation.Ref.Kind == "Deployment" {
			e.Observation.Desired = 0
			e.Observation.Available = 0
			b.Evidence = append(b.Evidence, e)
		}
	}
	if f := Analyze(b).Findings; len(f) != 0 {
		t.Fatal(f)
	}
}
func unavailableDeployment(t *testing.T, name string, labels map[string]any) domain.Evidence {
	t.Helper()
	u := unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "apps/v1", "kind": "Deployment",
		"metadata": map[string]any{"name": name, "namespace": "demo", "uid": "uid-" + name, "resourceVersion": "1", "labels": labels, "generation": int64(1)},
		"spec":     map[string]any{"replicas": int64(1)},
		"status":   map[string]any{"replicas": int64(0), "availableReplicas": int64(0), "readyReplicas": int64(0), "updatedReplicas": int64(0), "observedGeneration": int64(1)},
	}}
	return evidence.New(collector.Normalize(u, "fixture-cluster"), time.Now().UTC())
}

func TestGitOpsManagedDetectedFromHashedLabelKeyOnly(t *testing.T) {
	managed := unavailableDeployment(t, "helm-owned", map[string]any{"app.kubernetes.io/managed-by": "Helm"})
	unmanaged := unavailableDeployment(t, "hand-applied", map[string]any{"app": "hand-applied"})
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{managed, unmanaged}}
	findings := Analyze(b).Findings
	seen := map[string]bool{}
	for _, f := range findings {
		seen[f.Resource.Name] = true
		switch f.Resource.Name {
		case "helm-owned":
			if !f.GitOpsManaged {
				t.Fatalf("expected helm-owned's finding to be flagged gitOpsManaged: %+v", f)
			}
		case "hand-applied":
			if f.GitOpsManaged {
				t.Fatalf("expected hand-applied's finding to NOT be flagged gitOpsManaged: %+v", f)
			}
		}
	}
	if !seen["helm-owned"] || !seen["hand-applied"] {
		t.Fatalf("expected findings for both deployments, got %+v", findings)
	}
}

func BenchmarkAnalyze(b *testing.B) {
	raw, err := os.ReadFile("../../testdata/replay.json")
	if err != nil {
		b.Fatal(err)
	}
	bundle, err := evidence.Decode(strings.NewReader(string(raw)))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Analyze(bundle)
	}
}

func sameReport(a, b domain.Report) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

func TestPolicyReportResultsBecomeFindingsOnTheirOwnTargetResource(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "c", APIVersion: "wgpolicyk8s.io/v1alpha2", Kind: "PolicyReport", Namespace: "demo", Name: "polr-ns-demo", UID: "polr-uid"}
	target := domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Pod", Namespace: "demo", Name: "checkout-abc", UID: "pod-uid"}
	errorTarget := domain.ResourceRef{Cluster: "c", APIVersion: "apps/v1", Kind: "Deployment", Namespace: "demo", Name: "checkout", UID: "deploy-uid"}
	b := domain.Bundle{
		Cluster: "c", Namespace: "demo", CollectedAt: time.Now().UTC(),
		Evidence: []domain.Evidence{{
			ID: "polr-evidence",
			Observation: domain.Observation{
				Ref: ref,
				PolicyResults: []domain.PolicyResult{
					{Resource: target, Policy: "disallow-latest-tag", Rule: "require-image-tag", Result: "fail", Category: "Best Practices", Severity: "medium"},
					{Resource: errorTarget, Policy: "require-requests-limits", Result: "error"},
				},
			},
		}},
	}
	r := Analyze(b)
	var found []domain.Finding
	for _, f := range r.Findings {
		if f.Analyzer == "policy.violation" {
			found = append(found, f)
		}
	}
	if len(found) != 2 {
		t.Fatalf("expected 2 policy.violation findings, got %d: %+v", len(found), r.Findings)
	}
	byTarget := map[string]domain.Finding{}
	for _, f := range found {
		byTarget[f.Resource.Key()] = f
	}
	podFinding, ok := byTarget[target.Key()]
	if !ok {
		t.Fatalf("expected a finding scoped to the violating Pod itself, not the PolicyReport object: %+v", found)
	}
	if podFinding.Resource.Kind != "Pod" || podFinding.Severity != "warning" {
		t.Fatalf("unexpected pod finding: %+v", podFinding)
	}
	if podFinding.EvidenceRefs[0] != "polr-evidence" {
		t.Fatalf("expected the finding to cite the real PolicyReport evidence it came from: %+v", podFinding.EvidenceRefs)
	}
	if strings.Contains(podFinding.Explanation, "raw") {
		t.Fatal("sanity: explanation should never claim to carry a raw message")
	}
	deployFinding, ok := byTarget[errorTarget.Key()]
	if !ok {
		t.Fatalf("expected a finding scoped to the erroring Deployment: %+v", found)
	}
	if deployFinding.Severity != "critical" {
		t.Fatalf("expected an 'error' result to be severity critical, got %+v", deployFinding)
	}
	if len(deployFinding.CorrelationQueries) == 0 {
		t.Fatal("expected correlation queries scoped to the violating Deployment")
	}
}

func TestGatekeeperViolationsBecomeFindingsOnTheirOwnTargetResource(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "c", APIVersion: "constraints.gatekeeper.sh/v1beta1", Kind: "K8sRequiredLabels", Name: "require-team-label", UID: "constraint-uid"}
	denyTarget := domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Pod", Namespace: "demo", Name: "checkout-abc"}
	dryrunTarget := domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Pod", Namespace: "demo", Name: "pending"}
	b := domain.Bundle{
		Cluster: "c", Namespace: "demo", CollectedAt: time.Now().UTC(),
		Evidence: []domain.Evidence{{
			ID: "constraint-evidence",
			Observation: domain.Observation{
				Ref: ref,
				GatekeeperViolations: []domain.GatekeeperViolation{
					{Resource: denyTarget, ConstraintKind: "K8sRequiredLabels", ConstraintName: "require-team-label", EnforcementAction: "deny"},
					{Resource: dryrunTarget, ConstraintKind: "K8sRequiredLabels", ConstraintName: "require-team-label", EnforcementAction: "dryrun"},
				},
			},
		}},
	}
	r := Analyze(b)
	var found []domain.Finding
	for _, f := range r.Findings {
		if f.Analyzer == "gatekeeper.violation" {
			found = append(found, f)
		}
	}
	if len(found) != 2 {
		t.Fatalf("expected 2 gatekeeper.violation findings, got %d: %+v", len(found), r.Findings)
	}
	byTarget := map[string]domain.Finding{}
	for _, f := range found {
		byTarget[f.Resource.Key()] = f
	}
	denyFinding, ok := byTarget[denyTarget.Key()]
	if !ok {
		t.Fatalf("expected a finding scoped to the deny-violating Pod itself, not the Constraint object: %+v", found)
	}
	if denyFinding.Severity != "critical" {
		t.Fatalf("expected a 'deny' enforcementAction to be severity critical, got %+v", denyFinding)
	}
	if denyFinding.EvidenceRefs[0] != "constraint-evidence" {
		t.Fatalf("expected the finding to cite the real Constraint evidence it came from: %+v", denyFinding.EvidenceRefs)
	}
	dryrunFinding, ok := byTarget[dryrunTarget.Key()]
	if !ok {
		t.Fatalf("expected a finding scoped to the dryrun-violating Pod: %+v", found)
	}
	if dryrunFinding.Severity != "warning" {
		t.Fatalf("expected a 'dryrun' enforcementAction to be severity warning (not actively blocking), got %+v", dryrunFinding)
	}
	if !strings.Contains(dryrunFinding.Explanation, "dryrun") {
		t.Fatalf("expected the explanation to surface the enforcementAction so a reader can tell dryrun apart from deny: %+v", dryrunFinding)
	}
	if strings.Contains(dryrunFinding.Explanation, "must provide labels") {
		t.Fatal("a violation's free-form message must never appear in the Explanation")
	}
	if len(dryrunFinding.CorrelationQueries) == 0 {
		t.Fatal("expected correlation queries scoped to the violating Pod")
	}
}

func TestGatewayAPIConditionsBecomeFindings(t *testing.T) {
	gcRef := domain.ResourceRef{Cluster: "c", APIVersion: "gateway.networking.k8s.io/v1", Kind: "GatewayClass", Name: "example-gc", UID: "gc-uid"}
	gwRef := domain.ResourceRef{Cluster: "c", APIVersion: "gateway.networking.k8s.io/v1", Kind: "Gateway", Namespace: "demo", Name: "main-gateway", UID: "gw-uid"}
	routeRef := domain.ResourceRef{Cluster: "c", APIVersion: "gateway.networking.k8s.io/v1", Kind: "HTTPRoute", Namespace: "demo", Name: "checkout-route", UID: "route-uid"}
	grpcRouteRef := domain.ResourceRef{Cluster: "c", APIVersion: "gateway.networking.k8s.io/v1", Kind: "GRPCRoute", Namespace: "demo", Name: "checkout-grpc-route", UID: "grpc-route-uid"}
	b := domain.Bundle{
		Cluster: "c", Namespace: "demo", CollectedAt: time.Now().UTC(),
		Evidence: []domain.Evidence{
			{ID: "gc-ev", Observation: domain.Observation{Ref: gcRef, Conditions: []domain.Condition{{Type: "Accepted", Status: "False", Reason: "InvalidParameters"}}}},
			{ID: "gw-ev", Observation: domain.Observation{Ref: gwRef, Conditions: []domain.Condition{{Type: "Programmed", Status: "False", Reason: "NoReadyListeners"}}}},
			{ID: "route-ev", Observation: domain.Observation{Ref: routeRef, Conditions: []domain.Condition{{Type: "ResolvedRefs", Status: "False", Reason: "BackendNotFound"}}}},
			{ID: "grpc-route-ev", Observation: domain.Observation{Ref: grpcRouteRef, Conditions: []domain.Condition{{Type: "Accepted", Status: "False", Reason: "NoMatchingParent"}}}},
		},
	}
	r := Analyze(b)
	want := map[string]bool{"gatewayclass.not-accepted": false, "gateway.not-programmed": false, "httproute.unresolved-refs": false, "grpcroute.not-accepted": false}
	for _, f := range r.Findings {
		if _, ok := want[f.Analyzer]; ok {
			want[f.Analyzer] = true
		}
	}
	for analyzer, found := range want {
		if !found {
			t.Fatalf("expected a %s finding, got findings: %+v", analyzer, r.Findings)
		}
	}
}

func TestGatewayAPIAcceptedConditionsDoNotBecomeFindings(t *testing.T) {
	gwRef := domain.ResourceRef{Cluster: "c", APIVersion: "gateway.networking.k8s.io/v1", Kind: "Gateway", Namespace: "demo", Name: "main-gateway", UID: "gw-uid"}
	b := domain.Bundle{
		Cluster: "c", Namespace: "demo", CollectedAt: time.Now().UTC(),
		Evidence: []domain.Evidence{
			{ID: "gw-ev", Observation: domain.Observation{Ref: gwRef, Conditions: []domain.Condition{{Type: "Programmed", Status: "True", Reason: "Programmed"}, {Type: "Accepted", Status: "True", Reason: "Accepted"}}}},
		},
	}
	r := Analyze(b)
	for _, f := range r.Findings {
		if f.Analyzer == "gateway.not-programmed" || f.Analyzer == "gateway.not-accepted" {
			t.Fatalf("expected no finding for a healthy, Programmed/Accepted Gateway, got %+v", f)
		}
	}
}

func TestVulnerabilityReportBecomesFindingOnItsOwnTargetResource(t *testing.T) {
	reportRef := domain.ResourceRef{Cluster: "c", APIVersion: "aquasecurity.github.io/v1alpha1", Kind: "VulnerabilityReport", Namespace: "demo", Name: "replicaset-checkout-app", UID: "report-uid"}
	target := domain.ResourceRef{Cluster: "c", Kind: "Deployment", Namespace: "demo", Name: "checkout"}
	b := domain.Bundle{
		Cluster: "c", Namespace: "demo", CollectedAt: time.Now().UTC(),
		Evidence: []domain.Evidence{{
			ID: "trivy-evidence",
			Observation: domain.Observation{
				Ref:                  reportRef,
				VulnerabilitySummary: &domain.VulnerabilitySummary{Resource: target, Container: "app", CriticalCount: 2, HighCount: 5, MediumCount: 10, LowCount: 20},
			},
		}},
	}
	r := Analyze(b)
	var found []domain.Finding
	for _, f := range r.Findings {
		if f.Analyzer == "image.vulnerable" {
			found = append(found, f)
		}
	}
	if len(found) != 1 {
		t.Fatalf("expected exactly 1 image.vulnerable finding, got %d: %+v", len(found), r.Findings)
	}
	f := found[0]
	if f.Resource.Key() != target.Key() {
		t.Fatalf("expected the finding scoped to the scanned Deployment, not the VulnerabilityReport object: %+v", f.Resource)
	}
	if f.Severity != "critical" {
		t.Fatalf("expected a non-zero criticalCount to be severity critical, got %+v", f)
	}
	if f.EvidenceRefs[0] != "trivy-evidence" {
		t.Fatalf("expected the finding to cite the real VulnerabilityReport evidence it came from: %+v", f.EvidenceRefs)
	}
	if len(f.CorrelationQueries) == 0 {
		t.Fatal("expected correlation queries scoped to the scanned Deployment")
	}
}

func TestVulnerabilityReportWithOnlyLowSeverityDoesNotBecomeAFinding(t *testing.T) {
	reportRef := domain.ResourceRef{Cluster: "c", APIVersion: "aquasecurity.github.io/v1alpha1", Kind: "VulnerabilityReport", Namespace: "demo", Name: "replicaset-checkout-app", UID: "report-uid"}
	target := domain.ResourceRef{Cluster: "c", Kind: "Deployment", Namespace: "demo", Name: "checkout"}
	b := domain.Bundle{
		Cluster: "c", Namespace: "demo", CollectedAt: time.Now().UTC(),
		Evidence: []domain.Evidence{{
			ID: "trivy-evidence",
			Observation: domain.Observation{
				Ref:                  reportRef,
				VulnerabilitySummary: &domain.VulnerabilitySummary{Resource: target, MediumCount: 10, LowCount: 20},
			},
		}},
	}
	r := Analyze(b)
	for _, f := range r.Findings {
		if f.Analyzer == "image.vulnerable" {
			t.Fatalf("expected no finding when only medium/low vulnerabilities are present, got %+v", f)
		}
	}
}

func runningPodEvidence(name string, containers []domain.Container) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "v1", Kind: "Pod", Namespace: "demo", Name: name, UID: "uid-" + name, ResourceVersion: "1"}
	return evidence.New(domain.Observation{Ref: ref, Phase: "Running", Containers: containers}, time.Now().UTC())
}

func TestPodRunningButNotReady(t *testing.T) {
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{runningPodEvidence("web", []domain.Container{{Name: "app", Ready: "False"}})}, Coverage: []domain.Coverage{{Resource: "pods", Namespace: "demo", Status: "complete"}}}
	r := Analyze(b)
	found := false
	for _, f := range r.Findings {
		if f.Analyzer == "pod.not-ready" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected pod.not-ready for a Running container reporting Ready: false, got %+v", r.Findings)
	}
}

// An uncollected Ready (e.g. an older bundle) is not evidence of a failing
// probe.
func TestPodRunningWithUnknownReadinessProducesNoFinding(t *testing.T) {
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{runningPodEvidence("web", []domain.Container{{Name: "app"}})}, Coverage: []domain.Coverage{{Resource: "pods", Namespace: "demo", Status: "complete"}}}
	r := Analyze(b)
	for _, f := range r.Findings {
		if f.Analyzer == "pod.not-ready" {
			t.Fatalf("expected no finding when readiness was never collected, got %+v", f)
		}
	}
}

func TestPodRunningAndReadyProducesNoFinding(t *testing.T) {
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{runningPodEvidence("web", []domain.Container{{Name: "app", Ready: "True"}})}, Coverage: []domain.Coverage{{Resource: "pods", Namespace: "demo", Status: "complete"}}}
	r := Analyze(b)
	for _, f := range r.Findings {
		if f.Analyzer == "pod.not-ready" {
			t.Fatalf("expected no finding for a Ready container, got %+v", f)
		}
	}
}

// A Waiting container is reported by pod.crash-loop and must not also be
// reported as pod.not-ready.
func TestPodWaitingContainerDoesNotAlsoReportNotReady(t *testing.T) {
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{runningPodEvidence("web", []domain.Container{{Name: "app", Ready: "False", Waiting: "CrashLoopBackOff", Restarts: 5}})}, Coverage: []domain.Coverage{{Resource: "pods", Namespace: "demo", Status: "complete"}}}
	r := Analyze(b)
	for _, f := range r.Findings {
		if f.Analyzer == "pod.not-ready" {
			t.Fatalf("expected no pod.not-ready when the container is already Waiting, got %+v", f)
		}
	}
}

func daemonSetEvidence(name string, desired, available, misscheduled int64) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "apps/v1", Kind: "DaemonSet", Namespace: "demo", Name: name, UID: "uid-" + name, ResourceVersion: "1"}
	return evidence.New(domain.Observation{Ref: ref, Desired: desired, Available: available, Misscheduled: misscheduled}, time.Now().UTC())
}

func TestDaemonSetMisscheduled(t *testing.T) {
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{daemonSetEvidence("agent", 3, 3, 1)}, Coverage: []domain.Coverage{{Resource: "daemonsets", Namespace: "demo", Status: "complete"}}}
	r := Analyze(b)
	found := false
	for _, f := range r.Findings {
		if f.Analyzer == "daemonset.misscheduled" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected daemonset.misscheduled, got %+v", r.Findings)
	}
}

func TestDaemonSetNoMisscheduledProducesNoFinding(t *testing.T) {
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{daemonSetEvidence("agent", 3, 3, 0)}, Coverage: []domain.Coverage{{Resource: "daemonsets", Namespace: "demo", Status: "complete"}}}
	r := Analyze(b)
	for _, f := range r.Findings {
		if f.Analyzer == "daemonset.misscheduled" {
			t.Fatalf("expected no finding when numberMisscheduled is 0, got %+v", f)
		}
	}
}

func statefulSetEvidence(name string, desired, available, updated int64, currentRevision, updateRevision string) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "apps/v1", Kind: "StatefulSet", Namespace: "demo", Name: name, UID: "uid-" + name, ResourceVersion: "1"}
	return evidence.New(domain.Observation{Ref: ref, Desired: desired, Available: available, CreatedReplicas: desired, UpdatedReplicas: updated, CurrentRevision: currentRevision, UpdateRevision: updateRevision}, time.Now().UTC())
}

func TestStatefulSetOutdatedRevision(t *testing.T) {
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{statefulSetEvidence("db", 3, 3, 1, "db-5f8c", "db-7a1e")}, Coverage: []domain.Coverage{{Resource: "statefulsets", Namespace: "demo", Status: "complete"}}}
	r := Analyze(b)
	found := false
	for _, f := range r.Findings {
		if f.Analyzer == "statefulset.outdated-revision" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected statefulset.outdated-revision, got %+v", r.Findings)
	}
}

func TestStatefulSetFullyUpdatedRevisionProducesNoFinding(t *testing.T) {
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{statefulSetEvidence("db", 3, 3, 3, "db-7a1e", "db-7a1e")}, Coverage: []domain.Coverage{{Resource: "statefulsets", Namespace: "demo", Status: "complete"}}}
	r := Analyze(b)
	for _, f := range r.Findings {
		if f.Analyzer == "statefulset.outdated-revision" {
			t.Fatalf("expected no finding once currentRevision == updateRevision, got %+v", f)
		}
	}
}

func waitingContainerPodEvidence(name, containerName, waiting string) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "v1", Kind: "Pod", Namespace: "demo", Name: name, UID: "uid-" + name, ResourceVersion: "1"}
	return evidence.New(domain.Observation{Ref: ref, Phase: "Pending", Containers: []domain.Container{{Name: containerName, Waiting: waiting}}}, time.Now().UTC())
}

func TestPodContainerConfigAndCreateErrors(t *testing.T) {
	cases := []struct {
		name    string
		waiting string
		want    string
	}{
		{"missing-configmap", "CreateContainerConfigError", "pod.container-config-error"},
		{"runtime-create-failure", "CreateContainerError", "pod.container-create-error"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{waitingContainerPodEvidence("web", "app", c.waiting)}, Coverage: []domain.Coverage{{Resource: "pods", Namespace: "demo", Status: "complete"}}}
			r := Analyze(b)
			found := false
			for _, f := range r.Findings {
				if f.Analyzer == c.want {
					found = true
				}
			}
			if !found {
				t.Fatalf("expected %s, got %+v", c.want, r.Findings)
			}
		})
	}
}

func networkPolicyEvidence(name string, selector map[string]string) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy", Namespace: "demo", Name: name, UID: "uid-" + name, ResourceVersion: "1"}
	return evidence.New(domain.Observation{Ref: ref, Selector: hashSelectorForTest(selector)}, time.Now().UTC())
}

// hashSelectorForTest mirrors the collector's hashedMap: Observation.Selector
// is stored hashed.
func hashSelectorForTest(sel map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range sel {
		out[domain.Hash(k)] = domain.Hash(v)
	}
	return out
}

func podWithLabelsEvidence(name string, labels map[string]string) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "v1", Kind: "Pod", Namespace: "demo", Name: name, UID: "uid-" + name, ResourceVersion: "1"}
	return evidence.New(domain.Observation{Ref: ref, Labels: hashSelectorForTest(labels)}, time.Now().UTC())
}

func TestNetworkPolicySelectsNoPods(t *testing.T) {
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{networkPolicyEvidence("deny-legacy", map[string]string{"app": "legacy"})}, Coverage: []domain.Coverage{{Resource: "networking.k8s.io/v1, Resource=networkpolicies", Namespace: "demo", Status: "complete"}, {Resource: "/v1, Resource=pods", Namespace: "demo", Status: "complete"}}}
	r := Analyze(b)
	found := false
	for _, f := range r.Findings {
		if f.Analyzer == "networkpolicy.selects-no-pods" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected networkpolicy.selects-no-pods, got %+v", r.Findings)
	}
}

func TestNetworkPolicyMatchingAPodProducesNoFinding(t *testing.T) {
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{
		networkPolicyEvidence("allow-web", map[string]string{"app": "web"}),
		podWithLabelsEvidence("web-1", map[string]string{"app": "web"}),
	}, Coverage: []domain.Coverage{{Resource: "networking.k8s.io/v1, Resource=networkpolicies", Namespace: "demo", Status: "complete"}, {Resource: "/v1, Resource=pods", Namespace: "demo", Status: "complete"}}}
	r := Analyze(b)
	for _, f := range r.Findings {
		if f.Analyzer == "networkpolicy.selects-no-pods" {
			t.Fatalf("expected no finding when a real Pod matches the selector, got %+v", f)
		}
	}
}

// An empty podSelector ("{}") selects every Pod, not none.
func TestNetworkPolicyEmptySelectorNeverFlagged(t *testing.T) {
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{networkPolicyEvidence("deny-all", nil)}, Coverage: []domain.Coverage{{Resource: "networking.k8s.io/v1, Resource=networkpolicies", Namespace: "demo", Status: "complete"}, {Resource: "/v1, Resource=pods", Namespace: "demo", Status: "complete"}}}
	r := Analyze(b)
	for _, f := range r.Findings {
		if f.Analyzer == "networkpolicy.selects-no-pods" {
			t.Fatalf("expected no finding for an empty (select-all) podSelector, got %+v", f)
		}
	}
}

func TestNetworkPolicyBlocksDNSWhenEgressDeniedEntirely(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy", Namespace: "demo", Name: "deny-all-egress", UID: "uid-deny-all-egress", ResourceVersion: "1"}
	np := evidence.New(domain.Observation{Ref: ref, Selector: hashSelectorForTest(map[string]string{"app": "web"}), NetPolPolicyTypes: []string{"Egress"}, NetPolEgressRuleCount: 0}, time.Now().UTC())
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{
		np,
		podWithLabelsEvidence("web-1", map[string]string{"app": "web"}),
	}, Coverage: []domain.Coverage{{Resource: "networking.k8s.io/v1, Resource=networkpolicies", Namespace: "demo", Status: "complete"}, {Resource: "/v1, Resource=pods", Namespace: "demo", Status: "complete"}}}
	r := Analyze(b)
	found := false
	for _, f := range r.Findings {
		if f.Analyzer == "networkpolicy.blocks-dns-egress" {
			found = true
			if !strings.Contains(f.Explanation, "no egress rules at all") {
				t.Fatalf("expected deny-all explanation, got %q", f.Explanation)
			}
		}
	}
	if !found {
		t.Fatalf("expected networkpolicy.blocks-dns-egress, got %+v", r.Findings)
	}
}

func TestNetworkPolicyBlocksDNSWhenRulesOmitPort53(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy", Namespace: "demo", Name: "allow-https-only", UID: "uid-allow-https-only", ResourceVersion: "1"}
	np := evidence.New(domain.Observation{Ref: ref, Selector: hashSelectorForTest(map[string]string{"app": "web"}), NetPolPolicyTypes: []string{"Egress"}, NetPolEgressRuleCount: 1, NetPolEgressMayAllowDNS: false}, time.Now().UTC())
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{
		np,
		podWithLabelsEvidence("web-1", map[string]string{"app": "web"}),
	}, Coverage: []domain.Coverage{{Resource: "networking.k8s.io/v1, Resource=networkpolicies", Namespace: "demo", Status: "complete"}, {Resource: "/v1, Resource=pods", Namespace: "demo", Status: "complete"}}}
	r := Analyze(b)
	found := false
	for _, f := range r.Findings {
		if f.Analyzer == "networkpolicy.blocks-dns-egress" {
			found = true
			if !strings.Contains(f.Explanation, "none of them 53") {
				t.Fatalf("expected port-53-missing explanation, got %q", f.Explanation)
			}
		}
	}
	if !found {
		t.Fatalf("expected networkpolicy.blocks-dns-egress, got %+v", r.Findings)
	}
}

func TestNetworkPolicyDoesNotFlagDNSWhenRulesMayAllowIt(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy", Namespace: "demo", Name: "allow-dns-and-https", UID: "uid-allow-dns-and-https", ResourceVersion: "1"}
	np := evidence.New(domain.Observation{Ref: ref, Selector: hashSelectorForTest(map[string]string{"app": "web"}), NetPolPolicyTypes: []string{"Egress"}, NetPolEgressRuleCount: 1, NetPolEgressMayAllowDNS: true}, time.Now().UTC())
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{
		np,
		podWithLabelsEvidence("web-1", map[string]string{"app": "web"}),
	}, Coverage: []domain.Coverage{{Resource: "networking.k8s.io/v1, Resource=networkpolicies", Namespace: "demo", Status: "complete"}, {Resource: "/v1, Resource=pods", Namespace: "demo", Status: "complete"}}}
	r := Analyze(b)
	for _, f := range r.Findings {
		if f.Analyzer == "networkpolicy.blocks-dns-egress" {
			t.Fatalf("expected no finding when a rule may allow DNS, got %+v", f)
		}
	}
}

func TestNetworkPolicyIngressOnlyNeverFlaggedForDNS(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy", Namespace: "demo", Name: "ingress-only", UID: "uid-ingress-only", ResourceVersion: "1"}
	np := evidence.New(domain.Observation{Ref: ref, Selector: hashSelectorForTest(map[string]string{"app": "web"}), NetPolPolicyTypes: []string{"Ingress"}}, time.Now().UTC())
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{
		np,
		podWithLabelsEvidence("web-1", map[string]string{"app": "web"}),
	}, Coverage: []domain.Coverage{{Resource: "networking.k8s.io/v1, Resource=networkpolicies", Namespace: "demo", Status: "complete"}, {Resource: "/v1, Resource=pods", Namespace: "demo", Status: "complete"}}}
	r := Analyze(b)
	for _, f := range r.Findings {
		if f.Analyzer == "networkpolicy.blocks-dns-egress" {
			t.Fatalf("expected no finding for an Ingress-only policy, got %+v", f)
		}
	}
}

func roleBindingEvidence(name, roleRefKind, roleRefName string) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "rbac.authorization.k8s.io/v1", Kind: "RoleBinding", Namespace: "demo", Name: name, UID: "uid-" + name, ResourceVersion: "1"}
	return evidence.New(domain.Observation{Ref: ref, RoleRefKind: roleRefKind, RoleRefName: roleRefName}, time.Now().UTC())
}

func clusterRoleBindingEvidence(name, roleRefName string) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRoleBinding", Name: name, UID: "uid-" + name, ResourceVersion: "1"}
	return evidence.New(domain.Observation{Ref: ref, RoleRefKind: "ClusterRole", RoleRefName: roleRefName}, time.Now().UTC())
}

func roleEvidence(name string) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "rbac.authorization.k8s.io/v1", Kind: "Role", Namespace: "demo", Name: name, UID: "uid-" + name, ResourceVersion: "1"}
	return evidence.New(domain.Observation{Ref: ref}, time.Now().UTC())
}

func clusterRoleEvidence(name string) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRole", Name: name, UID: "uid-" + name, ResourceVersion: "1"}
	return evidence.New(domain.Observation{Ref: ref}, time.Now().UTC())
}

func TestRoleBindingDanglingRoleRef(t *testing.T) {
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{roleBindingEvidence("app-binding", "Role", "missing-role")}, Coverage: []domain.Coverage{{Resource: "rbac.authorization.k8s.io/v1, Resource=roles", Namespace: "demo", Status: "complete"}}}
	r := Analyze(b)
	found := false
	for _, f := range r.Findings {
		if f.Analyzer == "rolebinding.dangling-role-ref" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected rolebinding.dangling-role-ref, got %+v", r.Findings)
	}
}

func TestRoleBindingMatchingRoleProducesNoFinding(t *testing.T) {
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{
		roleBindingEvidence("app-binding", "Role", "reader"),
		roleEvidence("reader"),
	}, Coverage: []domain.Coverage{{Resource: "rbac.authorization.k8s.io/v1, Resource=roles", Namespace: "demo", Status: "complete"}}}
	r := Analyze(b)
	for _, f := range r.Findings {
		if f.Analyzer == "rolebinding.dangling-role-ref" {
			t.Fatalf("expected no finding when the referenced Role exists, got %+v", f)
		}
	}
}

// With ClusterRole collection incomplete (e.g. rbacInsight disabled), an
// unknown ClusterRole must not be reported as dangling.
func TestRoleBindingClusterRoleRefSkippedWhenClusterRolesIncomplete(t *testing.T) {
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{roleBindingEvidence("app-binding", "ClusterRole", "missing-clusterrole")}}
	r := Analyze(b)
	for _, f := range r.Findings {
		if f.Analyzer == "rolebinding.dangling-clusterrole-ref" {
			t.Fatalf("expected no finding when ClusterRole collection is incomplete, got %+v", f)
		}
	}
}

func TestRoleBindingDanglingClusterRoleRef(t *testing.T) {
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{roleBindingEvidence("app-binding", "ClusterRole", "missing-clusterrole")}, Coverage: []domain.Coverage{{Resource: "rbac.authorization.k8s.io/v1, Resource=clusterroles", Status: "complete"}}}
	r := Analyze(b)
	found := false
	for _, f := range r.Findings {
		if f.Analyzer == "rolebinding.dangling-clusterrole-ref" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected rolebinding.dangling-clusterrole-ref, got %+v", r.Findings)
	}
}

func TestRoleBindingMatchingClusterRoleProducesNoFinding(t *testing.T) {
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{
		roleBindingEvidence("app-binding", "ClusterRole", "view"),
		clusterRoleEvidence("view"),
	}, Coverage: []domain.Coverage{{Resource: "rbac.authorization.k8s.io/v1, Resource=clusterroles", Status: "complete"}}}
	r := Analyze(b)
	for _, f := range r.Findings {
		if f.Analyzer == "rolebinding.dangling-clusterrole-ref" {
			t.Fatalf("expected no finding when the referenced ClusterRole exists, got %+v", f)
		}
	}
}

func TestClusterRoleBindingDanglingRoleRef(t *testing.T) {
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{clusterRoleBindingEvidence("app-binding", "missing-clusterrole")}, Coverage: []domain.Coverage{{Resource: "rbac.authorization.k8s.io/v1, Resource=clusterroles", Status: "complete"}}}
	r := Analyze(b)
	found := false
	for _, f := range r.Findings {
		if f.Analyzer == "clusterrolebinding.dangling-role-ref" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected clusterrolebinding.dangling-role-ref, got %+v", r.Findings)
	}
}

func TestClusterRoleBindingMatchingClusterRoleProducesNoFinding(t *testing.T) {
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{
		clusterRoleBindingEvidence("app-binding", "cluster-admin"),
		clusterRoleEvidence("cluster-admin"),
	}, Coverage: []domain.Coverage{{Resource: "rbac.authorization.k8s.io/v1, Resource=clusterroles", Status: "complete"}}}
	r := Analyze(b)
	for _, f := range r.Findings {
		if f.Analyzer == "clusterrolebinding.dangling-role-ref" {
			t.Fatalf("expected no finding when the referenced ClusterRole exists, got %+v", f)
		}
	}
}

func plainPodEvidence(name string) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "v1", Kind: "Pod", Namespace: "demo", Name: name, UID: "uid-" + name, ResourceVersion: "1"}
	return evidence.New(domain.Observation{Ref: ref, Phase: "Pending"}, time.Now().UTC())
}

func eventEvidence(reason string, regarding domain.ResourceRef) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "v1", Kind: "Event", Namespace: regarding.Namespace, Name: "evt-" + reason, UID: "uid-evt-" + reason, ResourceVersion: "1"}
	return evidence.New(domain.Observation{Ref: ref, EventReason: reason, EventCategory: "unclassified", Regarding: &regarding}, time.Now().UTC())
}

func TestVolumeFailedMountAndAttachCorrelateToTheirPod(t *testing.T) {
	pod := plainPodEvidence("writer")
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{
		pod,
		eventEvidence("FailedMount", pod.Observation.Ref),
		eventEvidence("FailedAttachVolume", pod.Observation.Ref),
	}}
	r := Analyze(b)
	rules := map[string]int{}
	for _, f := range r.Findings {
		rules[f.Analyzer]++
		if f.Analyzer == "volume.failed-mount" || f.Analyzer == "volume.failed-attach" {
			if f.Resource.Name != "writer" {
				t.Fatalf("expected finding %s to be on the Pod, got resource %+v", f.Analyzer, f.Resource)
			}
		}
		if f.Analyzer == "event.warning" {
			t.Fatalf("FailedMount/FailedAttachVolume must not also fall into the generic event.warning bucket, got %+v", f)
		}
	}
	if rules["volume.failed-mount"] != 1 {
		t.Errorf("volume.failed-mount count=%d", rules["volume.failed-mount"])
	}
	if rules["volume.failed-attach"] != 1 {
		t.Errorf("volume.failed-attach count=%d", rules["volume.failed-attach"])
	}
}

func TestStorageProvisioningFailedCorrelatesToThePVC(t *testing.T) {
	pvc := pvcEvidence("data", "slow-class", "Pending")
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{
		pvc,
		eventEvidence("ProvisioningFailed", pvc.Observation.Ref),
	}}
	r := Analyze(b)
	found := false
	for _, f := range r.Findings {
		if f.Analyzer == "storage.provisioning-failed" {
			found = true
			if f.Resource.Name != "data" {
				t.Fatalf("expected storage.provisioning-failed to be on the PVC, got resource %+v", f.Resource)
			}
		}
		if f.Analyzer == "event.warning" {
			t.Fatalf("ProvisioningFailed must not also fall into the generic event.warning bucket, got %+v", f)
		}
	}
	if !found {
		t.Fatalf("expected storage.provisioning-failed, got %+v", r.Findings)
	}
}

func TestEventWarningStillCoversUncorrelatedReasons(t *testing.T) {
	// FailedBinding has no dedicated analyzer, so it uses the generic
	// fallback.
	pod := plainPodEvidence("scheduler-starved")
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{
		pod,
		eventEvidence("FailedBinding", pod.Observation.Ref),
	}}
	r := Analyze(b)
	found := false
	for _, f := range r.Findings {
		if f.Analyzer == "event.warning" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected event.warning for a reason with no dedicated analyzer, got %+v", r.Findings)
	}
}

func TestPodDNSResolutionFailureCorrelatesToItsPod(t *testing.T) {
	pod := plainPodEvidence("dns-caller")
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{
		pod,
		eventEvidenceCategory("Failed", "dns", pod.Observation.Ref),
	}}
	r := Analyze(b)
	var found *domain.Finding
	for i := range r.Findings {
		if r.Findings[i].Analyzer == "pod.dns-resolution-failure" {
			found = &r.Findings[i]
		}
	}
	if found == nil {
		t.Fatalf("expected pod.dns-resolution-failure for a non-image-pull DNS lookup failure event, got %+v", r.Findings)
	}
	if found.Severity != "warning" {
		t.Fatalf("expected warning severity, got %q", found.Severity)
	}
}

func TestPodDNSResolutionFailureNotDoubleFiredWithGenericEventWarning(t *testing.T) {
	pod := plainPodEvidence("dns-caller-2")
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{
		pod,
		eventEvidenceCategory("FailedCreate", "dns", pod.Observation.Ref),
	}}
	r := Analyze(b)
	var sawDNSFinding, sawEventWarning bool
	for _, f := range r.Findings {
		if f.Analyzer == "pod.dns-resolution-failure" {
			sawDNSFinding = true
		}
		if f.Analyzer == "event.warning" {
			sawEventWarning = true
		}
	}
	if sawDNSFinding {
		t.Fatalf("expected FailedCreate to stay in the generic event.warning bucket, not also fire pod.dns-resolution-failure, got %+v", r.Findings)
	}
	if !sawEventWarning {
		t.Fatalf("expected the generic event.warning bucket to still cover FailedCreate, got %+v", r.Findings)
	}
}

func TestCrashLoopMessageDistinguishesInitContainer(t *testing.T) {
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{
		runningPodEvidence("web", []domain.Container{{Name: "setup", Waiting: "CrashLoopBackOff", Restarts: 5, IsInit: true}}),
	}}
	r := Analyze(b)
	found := false
	for _, f := range r.Findings {
		if f.Analyzer == "pod.crash-loop" {
			found = true
			if !strings.Contains(f.Explanation, "Init container setup") {
				t.Fatalf("expected explanation to call out an init container, got %q", f.Explanation)
			}
			if !strings.Contains(f.NextSteps[0], "regular containers will never start") {
				t.Fatalf("expected next steps to explain the Pod-startup impact, got %q", f.NextSteps[0])
			}
		}
	}
	if !found {
		t.Fatalf("expected pod.crash-loop, got %+v", r.Findings)
	}
}

func TestCrashLoopMessageForRegularContainerDoesNotMentionInit(t *testing.T) {
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{
		runningPodEvidence("web", []domain.Container{{Name: "app", Waiting: "CrashLoopBackOff", Restarts: 5}}),
	}}
	r := Analyze(b)
	found := false
	for _, f := range r.Findings {
		if f.Analyzer == "pod.crash-loop" {
			found = true
			if !strings.HasPrefix(f.Explanation, "Container app") {
				t.Fatalf("expected a regular-container explanation, got %q", f.Explanation)
			}
		}
	}
	if !found {
		t.Fatalf("expected pod.crash-loop, got %+v", r.Findings)
	}
}

func TestOOMKilledMessageDistinguishesInitContainer(t *testing.T) {
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{
		runningPodEvidence("web", []domain.Container{{Name: "migrate", Terminated: "OOMKilled", MemoryLimit: "128Mi", IsInit: true}}),
	}}
	r := Analyze(b)
	found := false
	for _, f := range r.Findings {
		if f.Analyzer == "pod.oom-killed" {
			found = true
			if !strings.Contains(f.Explanation, "Init container migrate") {
				t.Fatalf("expected explanation to call out an init container, got %q", f.Explanation)
			}
		}
	}
	if !found {
		t.Fatalf("expected pod.oom-killed, got %+v", r.Findings)
	}
}

func TestUnhealthyEventCorrelatesToProbeFailingFindingWithProbeConfig(t *testing.T) {
	pod := runningPodEvidence("api", []domain.Container{{Name: "app", LivenessProbeFailureThreshold: 3, LivenessProbePeriodSeconds: 10, LivenessProbeInitialDelaySeconds: 5}})
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{
		pod,
		eventEvidence("Unhealthy", pod.Observation.Ref),
	}}
	r := Analyze(b)
	found := false
	for _, f := range r.Findings {
		if f.Analyzer == "pod.probe-failing" {
			found = true
			if f.Resource.Name != "api" {
				t.Fatalf("expected pod.probe-failing to be on the Pod, got resource %+v", f.Resource)
			}
			if !strings.Contains(f.Explanation, "failureThreshold=3") || !strings.Contains(f.Explanation, "periodSeconds=10") || !strings.Contains(f.Explanation, "initialDelaySeconds=5") {
				t.Fatalf("expected explanation to cite the configured probe values, got %q", f.Explanation)
			}
		}
		if f.Analyzer == "event.warning" {
			t.Fatalf("Unhealthy must not also fall into the generic event.warning bucket, got %+v", f)
		}
	}
	if !found {
		t.Fatalf("expected pod.probe-failing, got %+v", r.Findings)
	}
}

func TestMissingResourceRequestsFlagsEachAbsentKind(t *testing.T) {
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{
		runningPodEvidence("web", []domain.Container{
			{Name: "no-requests-at-all"},
			{Name: "cpu-only", MemoryRequest: "128Mi"},
			{Name: "fully-configured", CPURequest: "100m", MemoryRequest: "128Mi"},
		}),
	}}
	r := Analyze(b)
	byContainer := map[string]string{}
	for _, f := range r.Findings {
		if f.Analyzer == "pod.missing-resource-requests" {
			byContainer[f.Explanation] = f.Explanation
		}
	}
	foundBoth, foundCPUOnly := false, false
	for _, exp := range byContainer {
		if strings.Contains(exp, "no-requests-at-all") && strings.Contains(exp, "CPU/memory") {
			foundBoth = true
		}
		if strings.Contains(exp, "cpu-only") && strings.Contains(exp, "CPU request(s)") {
			foundCPUOnly = true
		}
		if strings.Contains(exp, "fully-configured") {
			t.Fatalf("expected no finding for a container with both requests set, got %q", exp)
		}
	}
	if !foundBoth {
		t.Fatalf("expected a finding naming both CPU and memory missing for no-requests-at-all, got %+v", r.Findings)
	}
	if !foundCPUOnly {
		t.Fatalf("expected a finding naming only CPU missing for cpu-only, got %+v", r.Findings)
	}
}

func TestFindingsSortBySeverityBeforeID(t *testing.T) {
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{
		runningPodEvidence("web", []domain.Container{{Name: "app", Waiting: "CrashLoopBackOff", Restarts: 5}}),
	}}
	r := Analyze(b)
	var crashLoopIdx, missingReqIdx = -1, -1
	for i, f := range r.Findings {
		if f.Analyzer == "pod.crash-loop" {
			crashLoopIdx = i
		}
		if f.Analyzer == "pod.missing-resource-requests" {
			missingReqIdx = i
		}
	}
	if crashLoopIdx == -1 || missingReqIdx == -1 {
		t.Fatalf("expected both pod.crash-loop and pod.missing-resource-requests, got %+v", r.Findings)
	}
	if crashLoopIdx > missingReqIdx {
		t.Fatalf("expected the warning pod.crash-loop finding to sort before the info pod.missing-resource-requests finding regardless of hash, got order %+v", r.Findings)
	}
}

func TestMissingResourceRequestsNotCheckedForSucceededPod(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "v1", Kind: "Pod", Namespace: "demo", Name: "job-pod", UID: "uid-job-pod", ResourceVersion: "1"}
	e := evidence.New(domain.Observation{Ref: ref, Phase: "Succeeded", Containers: []domain.Container{{Name: "app"}}}, time.Now().UTC())
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{e}}
	r := Analyze(b)
	for _, f := range r.Findings {
		if f.Analyzer == "pod.missing-resource-requests" {
			t.Fatalf("expected no pod.missing-resource-requests finding for a Succeeded Pod, got %+v", f)
		}
	}
}

func eventEvidenceCategory(reason, category string, regarding domain.ResourceRef) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "v1", Kind: "Event", Namespace: regarding.Namespace, Name: "evt-" + reason + "-" + category, UID: "uid-evt-" + reason + "-" + category, ResourceVersion: "1"}
	return evidence.New(domain.Observation{Ref: ref, EventReason: reason, EventCategory: category, Regarding: &regarding}, time.Now().UTC())
}

func TestUnschedulableCategorizesSchedulerReason(t *testing.T) {
	for _, tc := range []struct {
		category string
		want     string
	}{
		{"node-affinity", "node affinity/selector"},
		{"pod-affinity", "pod affinity rules"},
		{"pod-anti-affinity", "pod anti-affinity rule"},
		{"topology-spread", "topology spread constraints"},
		{"taint", "does not tolerate"},
		{"autoscaler-limit", "node pool is at its configured limit"},
	} {
		t.Run(tc.category, func(t *testing.T) {
			pod := plainPodEvidence("starved-" + tc.category)
			b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{
				pod,
				eventEvidenceCategory("FailedScheduling", tc.category, pod.Observation.Ref),
			}}
			r := Analyze(b)
			var found *domain.Finding
			for i, f := range r.Findings {
				if f.Analyzer == "pod.unschedulable" {
					found = &r.Findings[i]
				}
				if f.Analyzer == "event.warning" {
					t.Fatalf("FailedScheduling must not also fall into the generic event.warning bucket, got %+v", f)
				}
			}
			if found == nil {
				t.Fatalf("expected pod.unschedulable, got %+v", r.Findings)
			}
			if !strings.Contains(found.Explanation, tc.want) {
				t.Fatalf("expected explanation to mention %q, got %q", tc.want, found.Explanation)
			}
		})
	}
}

func TestPodDisruptionBudgetBlockingDisruptions(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "policy/v1", Kind: "PodDisruptionBudget", Namespace: "demo", Name: "pdb", UID: "uid-pdb", ResourceVersion: "1"}
	e := evidence.New(domain.Observation{Ref: ref, PDBExpectedPods: 3, PDBCurrentHealthy: 2, PDBDesiredHealthy: 3, PDBDisruptionsAllowed: 0}, time.Now().UTC())
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{e}}
	r := Analyze(b)
	found := false
	for _, f := range r.Findings {
		if f.Analyzer == "poddisruptionbudget.blocking-disruptions" {
			found = true
			if !strings.Contains(f.Explanation, "2/3 Pods healthy") {
				t.Fatalf("expected explanation to cite healthy/desired counts, got %q", f.Explanation)
			}
		}
	}
	if !found {
		t.Fatalf("expected poddisruptionbudget.blocking-disruptions, got %+v", r.Findings)
	}
}

func TestPodDisruptionBudgetNotBlockingWhenNoPodsMatchYet(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "policy/v1", Kind: "PodDisruptionBudget", Namespace: "demo", Name: "pdb-empty", UID: "uid-pdb-empty", ResourceVersion: "1"}
	e := evidence.New(domain.Observation{Ref: ref, PDBExpectedPods: 0, PDBDisruptionsAllowed: 0}, time.Now().UTC())
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{e}}
	r := Analyze(b)
	for _, f := range r.Findings {
		if f.Analyzer == "poddisruptionbudget.blocking-disruptions" {
			t.Fatalf("expected no finding when the PDB matches no Pods yet, got %+v", f)
		}
	}
}

func TestPodDisruptionBudgetNotBlockingWhenStatusStale(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "policy/v1", Kind: "PodDisruptionBudget", Namespace: "demo", Name: "pdb-stale", UID: "uid-pdb-stale", ResourceVersion: "1"}
	e := evidence.New(domain.Observation{Ref: ref, Generation: 2, ObservedGeneration: 1, PDBExpectedPods: 3, PDBDisruptionsAllowed: 0}, time.Now().UTC())
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{e}}
	r := Analyze(b)
	for _, f := range r.Findings {
		if f.Analyzer == "poddisruptionbudget.blocking-disruptions" {
			t.Fatalf("expected no finding while the controller has not observed the current generation, got %+v", f)
		}
	}
}

func TestCoreDNSUnavailableGetsANamedFinding(t *testing.T) {
	for _, name := range []string{"coredns", "kube-dns"} {
		t.Run(name, func(t *testing.T) {
			ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "apps/v1", Kind: "Deployment", Namespace: "kube-system", Name: name, UID: "uid-" + name, ResourceVersion: "1"}
			e := evidence.New(domain.Observation{Ref: ref, Desired: 2, Available: 0, CreatedReplicas: 2}, time.Now().UTC())
			b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "kube-system", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{e}}
			r := Analyze(b)
			var found bool
			for _, f := range r.Findings {
				if f.Analyzer == "coredns.unavailable" {
					found = true
				}
			}
			if !found {
				t.Fatalf("expected coredns.unavailable for Deployment %q, got %+v", name, r.Findings)
			}
		})
	}
}

func TestCoreDNSAvailableProducesNoDedicatedFinding(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "apps/v1", Kind: "Deployment", Namespace: "kube-system", Name: "coredns", UID: "uid-coredns-ok", ResourceVersion: "1"}
	e := evidence.New(domain.Observation{Ref: ref, Desired: 2, Available: 2, CreatedReplicas: 2}, time.Now().UTC())
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "kube-system", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{e}}
	r := Analyze(b)
	for _, f := range r.Findings {
		if f.Analyzer == "coredns.unavailable" {
			t.Fatalf("expected no finding when CoreDNS is fully available, got %+v", f)
		}
	}
}

func TestOtherDeploymentUnavailableDoesNotGetCoreDNSFinding(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "apps/v1", Kind: "Deployment", Namespace: "demo", Name: "unrelated-app", UID: "uid-unrelated", ResourceVersion: "1"}
	e := evidence.New(domain.Observation{Ref: ref, Desired: 2, Available: 0, CreatedReplicas: 2}, time.Now().UTC())
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{e}}
	r := Analyze(b)
	for _, f := range r.Findings {
		if f.Analyzer == "coredns.unavailable" {
			t.Fatalf("expected coredns.unavailable to never fire for an unrelated Deployment name, got %+v", f)
		}
	}
}

func coreDNSConfigMapEvidence(ns string, forwardTargets []string) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "v1", Kind: "ConfigMap", Namespace: ns, Name: "coredns", UID: "uid-coredns-cm", ResourceVersion: "1"}
	return evidence.New(domain.Observation{Ref: ref, CoreDNSForwardTargets: forwardTargets}, time.Now().UTC())
}

func kubeDNSServiceEvidence(ns, clusterIP string) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "v1", Kind: "Service", Namespace: ns, Name: "kube-dns", UID: "uid-kube-dns-svc", ResourceVersion: "1"}
	return evidence.New(domain.Observation{Ref: ref, ServiceClusterIP: clusterIP}, time.Now().UTC())
}

func TestCoreDNSForwardLoopDetectsSelfClusterIP(t *testing.T) {
	svc := kubeDNSServiceEvidence("kube-system", "10.96.0.10")
	cm := coreDNSConfigMapEvidence("kube-system", []string{"10.96.0.10"})
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "kube-system", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{svc, cm}}
	r := Analyze(b)
	var found bool
	for _, f := range r.Findings {
		if f.Analyzer == "coredns.corefile-forward-loop" {
			found = true
			if f.Severity != "critical" {
				t.Fatalf("expected critical severity, got %q", f.Severity)
			}
		}
	}
	if !found {
		t.Fatalf("expected coredns.corefile-forward-loop when forwarding back to its own Service ClusterIP, got %+v", r.Findings)
	}
}

func TestCoreDNSForwardLoopDetectsSelfDNSName(t *testing.T) {
	svc := kubeDNSServiceEvidence("kube-system", "10.96.0.10")
	cm := coreDNSConfigMapEvidence("kube-system", []string{"kube-dns.kube-system.svc.cluster.local"})
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "kube-system", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{svc, cm}}
	r := Analyze(b)
	var found bool
	for _, f := range r.Findings {
		if f.Analyzer == "coredns.corefile-forward-loop" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected coredns.corefile-forward-loop when forwarding back to its own cluster-DNS name, got %+v", r.Findings)
	}
}

func TestCoreDNSForwardLoopDetectsLoopback(t *testing.T) {
	cm := coreDNSConfigMapEvidence("kube-system", []string{"127.0.0.1:53"})
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "kube-system", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{cm}}
	r := Analyze(b)
	var found bool
	for _, f := range r.Findings {
		if f.Analyzer == "coredns.corefile-forward-loop" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected coredns.corefile-forward-loop for a loopback forward target, got %+v", r.Findings)
	}
}

func TestCoreDNSForwardLoopNoFalsePositiveForExternalTarget(t *testing.T) {
	svc := kubeDNSServiceEvidence("kube-system", "10.96.0.10")
	cm := coreDNSConfigMapEvidence("kube-system", []string{"/etc/resolv.conf"})
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "kube-system", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{svc, cm}}
	r := Analyze(b)
	for _, f := range r.Findings {
		if f.Analyzer == "coredns.corefile-forward-loop" {
			t.Fatalf("expected no finding for a legitimately external forward target, got %+v", f)
		}
	}
}

func TestCoreDNSForwardLoopNoFalsePositiveForDifferentNamespaceService(t *testing.T) {
	svc := kubeDNSServiceEvidence("other-ns", "10.96.0.10")
	cm := coreDNSConfigMapEvidence("kube-system", []string{"10.96.0.10"})
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "kube-system", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{svc, cm}}
	r := Analyze(b)
	for _, f := range r.Findings {
		if f.Analyzer == "coredns.corefile-forward-loop" {
			t.Fatalf("expected no finding when the matching ClusterIP belongs to a different namespace's Service, got %+v", f)
		}
	}
}

func dataplaneInsightEvidence(name, mtlsCertExpiration, disconnectedAt string) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "kuma.io/v1alpha1", Kind: "DataplaneInsight", Namespace: "demo", Name: name, UID: "uid-" + name, ResourceVersion: "1"}
	return evidence.New(domain.Observation{Ref: ref, KumaMTLSCertExpiration: mtlsCertExpiration, KumaDataplaneDisconnectedAt: disconnectedAt}, time.Now().UTC())
}

func TestKumaDataplaneInsightFindings(t *testing.T) {
	now := time.Now().UTC()
	cases := []struct {
		name           string
		certExpiration string
		disconnectedAt string
		want           []string
	}{
		{"healthy", now.Add(90 * 24 * time.Hour).Format(time.RFC3339), "", nil},
		{"cert-expiring-soon", now.Add(10 * 24 * time.Hour).Format(time.RFC3339), "", []string{"kuma.mtls-cert-expiring-soon"}},
		{"cert-expired", now.Add(-24 * time.Hour).Format(time.RFC3339), "", []string{"kuma.mtls-cert-expired"}},
		{"no-cert-expiration-not-flagged", "", "", nil},
		{"disconnected", now.Add(90 * 24 * time.Hour).Format(time.RFC3339), now.Add(-time.Hour).Format(time.RFC3339), []string{"kuma.dataplane-disconnected"}},
		{"expired-and-disconnected", now.Add(-24 * time.Hour).Format(time.RFC3339), now.Add(-time.Hour).Format(time.RFC3339), []string{"kuma.mtls-cert-expired", "kuma.dataplane-disconnected"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: now, Evidence: []domain.Evidence{dataplaneInsightEvidence(c.name, c.certExpiration, c.disconnectedAt)}, Coverage: []domain.Coverage{{Resource: "dataplaneinsights", Namespace: "demo", Status: "complete"}}}
			r := Analyze(b)
			var got []string
			for _, f := range r.Findings {
				got = append(got, f.Analyzer)
			}
			if len(c.want) == 0 {
				if len(got) != 0 {
					t.Fatalf("expected no findings, got %v", got)
				}
				return
			}
			for _, w := range c.want {
				found := false
				for _, a := range got {
					if a == w {
						found = true
					}
				}
				if !found {
					t.Fatalf("expected %q among findings, got %v", w, got)
				}
			}
		})
	}
}

// TestKumaShortLivedCertificateRotation: Kuma's default 24h certificates
// always expire within a day, so only one past 90% of its lifetime
// (rotation overdue) is reported.
func TestKumaShortLivedCertificateRotation(t *testing.T) {
	now := time.Now().UTC()
	cases := []struct {
		name         string
		issued, exp  time.Time
		wantExpiring bool
	}{
		{"freshly-rotated-24h", now.Add(-2 * time.Hour), now.Add(22 * time.Hour), false},
		{"rotation-overdue-24h", now.Add(-22*time.Hour - 30*time.Minute), now.Add(90 * time.Minute), true},
		{"long-lived-90d-healthy", now.Add(-30 * 24 * time.Hour), now.Add(60 * 24 * time.Hour), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := dataplaneInsightEvidence(c.name, c.exp.Format(time.RFC3339), "")
			e.Observation.KumaMTLSCertRegeneratedAt = c.issued.Format(time.RFC3339)
			e.ID = evidence.Digest(e)
			b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: now, Evidence: []domain.Evidence{e}, Coverage: []domain.Coverage{{Resource: "dataplaneinsights", Namespace: "demo", Status: "complete"}}}
			got := false
			for _, f := range Analyze(b).Findings {
				if f.Analyzer == "kuma.mtls-cert-expiring-soon" {
					got = true
				}
			}
			if got != c.wantExpiring {
				t.Fatalf("expiring-soon = %v, want %v", got, c.wantExpiring)
			}
		})
	}
}

// TestPVCPendingWaitForFirstConsumer: an unused PVC on a
// WaitForFirstConsumer StorageClass is Pending by design; one a Pod uses,
// or one under Immediate binding, is reported.
func TestPVCPendingWaitForFirstConsumer(t *testing.T) {
	now := time.Now().UTC()
	ref := func(kind, ns, name string) domain.ResourceRef {
		return domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: kind, Namespace: ns, Name: name, UID: kind + name}
	}
	pvc := evidence.New(domain.Observation{Ref: ref("PersistentVolumeClaim", "demo", "data"), Phase: "Pending", StorageClassName: "auto-ebs-sc"}, now)
	consumer := evidence.New(domain.Observation{Ref: ref("Pod", "demo", "db-0"), PVCNames: []string{"data"}}, now)
	complete := []domain.Coverage{}
	for _, r := range []string{"pods", "storageclasses", "persistentvolumeclaims"} {
		for _, g := range append(append([]schema.GroupVersionResource{}, collector.Resources...), collector.ClusterScopedResources...) {
			if g.Resource == r {
				complete = append(complete, domain.Coverage{Resource: g.String(), Namespace: "demo", Status: "complete"})
			}
		}
	}
	pending := func(mode string, extra []domain.Evidence, coverage []domain.Coverage) bool {
		sc := evidence.New(domain.Observation{Ref: ref("StorageClass", "", "auto-ebs-sc"), VolumeBindingMode: mode}, now)
		b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "c", Namespace: "demo", CollectedAt: now, Evidence: append([]domain.Evidence{pvc, sc}, extra...), Coverage: coverage}
		for _, f := range Analyze(b).Findings {
			if f.Analyzer == "storage.pvc-pending" {
				return true
			}
		}
		return false
	}
	if pending("WaitForFirstConsumer", nil, complete) {
		t.Fatal("an unused WaitForFirstConsumer PVC is Pending by design")
	}
	if !pending("WaitForFirstConsumer", []domain.Evidence{consumer}, complete) {
		t.Fatal("a Pending PVC that a Pod already uses must be reported")
	}
	if !pending("Immediate", nil, complete) {
		t.Fatal("a Pending PVC under Immediate binding must be reported")
	}
	if !pending("WaitForFirstConsumer", nil, nil) {
		t.Fatal("without complete Pod/StorageClass coverage the PVC must still be reported")
	}
}

// TestCrashLoopWithoutBackOffWaitingReason: newer kubelets (Kubernetes 1.37)
// keep a crash-looping container in state.terminated during backoff instead
// of reporting waiting=CrashLoopBackOff.
func TestCrashLoopWithoutBackOffWaitingReason(t *testing.T) {
	cases := []struct {
		name string
		c    domain.Container
		want bool
	}{
		{"classic-waiting-reason", domain.Container{Name: "app", Waiting: "CrashLoopBackOff", Restarts: 1}, true},
		{"terminated-during-backoff", domain.Container{Name: "app", Terminated: "Error", PreviousTermination: "Error", Restarts: 4}, true},
		{"terminated-first-failures", domain.Container{Name: "app", Terminated: "Error", Restarts: 1}, false},
		{"running-after-restarts", domain.Container{Name: "app", Ready: "True", Restarts: 9}, false},
		{"waiting-other-reason", domain.Container{Name: "app", Waiting: "ContainerCreating", Restarts: 5}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{runningPodEvidence("web", []domain.Container{c.c})}, Coverage: []domain.Coverage{{Resource: "pods", Namespace: "demo", Status: "complete"}}}
			got := false
			for _, f := range Analyze(b).Findings {
				if f.Analyzer == "pod.crash-loop" {
					got = true
				}
			}
			if got != c.want {
				t.Fatalf("pod.crash-loop = %v, want %v", got, c.want)
			}
		})
	}
}

// TestClusterPolicyReportResultsRespectReportScope: cluster-scoped targets
// always surface; namespaced targets from a ClusterPolicyReport surface only
// in their own namespace or in an all-namespaces report.
func TestClusterPolicyReportResultsRespectReportScope(t *testing.T) {
	ref := domain.ResourceRef{Cluster: "c", APIVersion: "wgpolicyk8s.io/v1alpha2", Kind: "ClusterPolicyReport", Name: "cpol"}
	nsTarget := domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Namespace", Name: "demo"}
	other := domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Pod", Namespace: "other", Name: "p"}
	mk := func(scope string) []string {
		b := domain.Bundle{Cluster: "c", Namespace: scope, CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{{
			ID: "cpol-evidence",
			Observation: domain.Observation{Ref: ref, PolicyResults: []domain.PolicyResult{
				{Resource: nsTarget, Policy: "require-ns-labels", Result: "fail"},
				{Resource: other, Policy: "no-latest", Result: "fail"},
			}},
		}}}
		var names []string
		for _, f := range Analyze(b).Findings {
			if f.Analyzer == "policy.violation" {
				names = append(names, f.Resource.Kind+"/"+f.Resource.Name)
			}
		}
		sort.Strings(names)
		return names
	}
	if got := mk("demo"); len(got) != 1 || got[0] != "Namespace/demo" {
		t.Fatalf("namespace-scoped report: %v", got)
	}
	if got := mk("*"); len(got) != 2 {
		t.Fatalf("all-namespaces report: %v", got)
	}
	if got := mk("default"); len(got) != 0 {
		t.Fatalf("a result about Namespace/demo leaked into another namespace: %v", got)
	}
}

func TestNodeDisruptionAndInterruptionFindings(t *testing.T) {
	node := func(name string, taints []string, cordoned bool) domain.Evidence {
		return domain.Evidence{ID: "node-" + name, Observation: domain.Observation{Ref: domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Node", Name: name}, NodeTaints: taints, NodeUnschedulable: cordoned}}
	}
	pod := func(name, nodeName, phase string) domain.Evidence {
		return domain.Evidence{ID: "pod-" + name, Observation: domain.Observation{Ref: domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Pod", Namespace: "demo", Name: name}, Node: nodeName, Phase: phase}}
	}
	claim := domain.ResourceRef{Cluster: "c", APIVersion: "karpenter.sh/v1", Kind: "NodeClaim", Name: "spot-abc"}
	b := domain.Bundle{Cluster: "c", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{
		node("leaving", []string{"karpenter.sh/disrupted"}, false),
		node("cordoned", nil, true),
		node("healthy", []string{"node-role.kubernetes.io/worker"}, false),
		pod("on-leaving", "leaving", "Running"),
		pod("on-cordoned", "cordoned", "Running"),
		pod("on-healthy", "healthy", "Running"),
		pod("finished", "leaving", "Succeeded"),
		{ID: "ev-spot", Observation: domain.Observation{Ref: domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Event", Namespace: "demo", Name: "spot.1"}, EventReason: "SpotInterrupted", EventTime: "2026-01-01T00:00:00Z", Regarding: &claim}},
	}}
	got := map[string]domain.Finding{}
	for _, f := range Analyze(b).Findings {
		if f.Analyzer == "pod.node-disrupting" || f.Analyzer == "node.interruption" {
			got[f.Analyzer+"/"+f.Resource.Name] = f
		}
	}
	if len(got) != 2 {
		t.Fatalf("want 1 pod.node-disrupting and 1 node.interruption, got %v", got)
	}
	f, ok := got["pod.node-disrupting/on-leaving"]
	if !ok || !strings.Contains(f.Explanation, "Karpenter disruption") || len(f.EvidenceRefs) != 2 {
		t.Fatalf("pod on a disrupted node: %+v", f)
	}
	if _, ok := got["pod.node-disrupting/on-cordoned"]; ok {
		t.Fatal("a plain cordon does not evict Pods and must not be reported as a disruption")
	}
	if f := got["node.interruption/spot-abc"]; f.Resource.Kind != "NodeClaim" || !strings.Contains(f.Explanation, "Spot capacity interruption") {
		t.Fatalf("interruption finding: %+v", f)
	}
}

func TestNetworkPolicyNotEnforcedFinding(t *testing.T) {
	np := func(ns, name string) domain.Evidence {
		return domain.Evidence{ID: ns + "-" + name, Observation: domain.Observation{Ref: domain.ResourceRef{Cluster: "c", APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy", Namespace: ns, Name: name}}}
	}
	b := domain.Bundle{Cluster: "c", Namespace: "*", Evidence: []domain.Evidence{np("shop", "b-deny"), np("shop", "a-allow"), np("ops", "x")}}
	count := func(b domain.Bundle) []domain.Finding {
		var out []domain.Finding
		for _, f := range Analyze(b).Findings {
			if f.Analyzer == "networkpolicy.not-enforced" {
				out = append(out, f)
			}
		}
		return out
	}
	if got := count(b); len(got) != 0 {
		t.Fatalf("no enforcement information must not produce findings: %+v", got)
	}
	b.NetworkPolicyEnforcement = &domain.NetworkPolicyEnforcement{Status: "enforced", Source: "kube-system/cilium"}
	if got := count(b); len(got) != 0 {
		t.Fatalf("enforced: %+v", got)
	}
	b.NetworkPolicyEnforcement = &domain.NetworkPolicyEnforcement{Status: "not-enforced", Source: "kube-system/aws-node network policy agent is disabled"}
	got := count(b)
	if len(got) != 2 {
		t.Fatalf("want one finding per namespace, got %+v", got)
	}
	for _, f := range got {
		if f.Resource.Namespace == "shop" && (f.Resource.Name != "a-allow" || len(f.EvidenceRefs) != 2 || !strings.Contains(f.Explanation, "2 network policies in namespace shop have no effect")) {
			t.Fatalf("shop finding: %+v", f)
		}
		if f.Severity != "warning" || !strings.Contains(f.NextSteps[0], "enableNetworkPolicy") {
			t.Fatalf("%+v", f)
		}
	}
	b.NetworkPolicyEnforcement.Status = "unknown"
	if got := count(b); len(got) != 0 {
		t.Fatalf("unknown must not produce findings: %+v", got)
	}
}

// TestCrashLoopNotReportedWhenNothingWillRestartTheContainer: a Job Pod that
// needed retries and then Succeeded (or gave up and Failed), and an init
// container that finally completed, show terminated containers with
// restarts but are not crash-looping.
func TestCrashLoopNotReportedWhenNothingWillRestartTheContainer(t *testing.T) {
	cases := []struct {
		name  string
		phase string
		c     domain.Container
	}{
		{"succeeded-job-pod", "Succeeded", domain.Container{Name: "job", Terminated: "Completed", PreviousTermination: "Error", Restarts: 4}},
		{"failed-job-pod", "Failed", domain.Container{Name: "job", Terminated: "Error", PreviousTermination: "Error", Restarts: 6}},
		{"completed-init-container", "Running", domain.Container{Name: "migrate", IsInit: true, Terminated: "Completed", PreviousTermination: "Error", Restarts: 3}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "v1", Kind: "Pod", Namespace: "demo", Name: "job-abc", UID: "uid-job-abc", ResourceVersion: "1"}
			e := evidence.New(domain.Observation{Ref: ref, Phase: c.phase, Containers: []domain.Container{c.c}}, time.Now().UTC())
			b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{e}, Coverage: []domain.Coverage{{Resource: "pods", Namespace: "demo", Status: "complete"}}}
			for _, f := range Analyze(b).Findings {
				if f.Analyzer == "pod.crash-loop" {
					t.Fatalf("expected no pod.crash-loop finding, got %+v", f)
				}
			}
		})
	}
}

// TestUnschedulableOncePerPodPrefersScheduler: the scheduler and a node
// autoscaler both record FailedScheduling; the Pod gets one finding that
// takes the scheduler's category, mentions a pool limit, and references
// every event.
func TestUnschedulableOncePerPodPrefersScheduler(t *testing.T) {
	pod := plainPodEvidence("waiting")
	events := []domain.Evidence{
		eventEvidenceCategory("FailedScheduling", "node-affinity", pod.Observation.Ref),
		eventEvidenceCategory("FailedScheduling", "autoscaler-no-compatible-pool", pod.Observation.Ref),
		eventEvidenceCategory("FailedScheduling", "autoscaler-limit", pod.Observation.Ref),
		eventEvidenceCategory("FailedScheduling", "unclassified", pod.Observation.Ref),
	}
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: append([]domain.Evidence{pod}, events...)}
	var got []domain.Finding
	for _, f := range Analyze(b).Findings {
		if f.Analyzer == "pod.unschedulable" {
			got = append(got, f)
		}
	}
	if len(got) != 1 {
		t.Fatalf("want one pod.unschedulable, got %d: %+v", len(got), got)
	}
	if !strings.Contains(got[0].Explanation, "node affinity/selector") || !strings.Contains(got[0].Explanation, "at its configured limit") {
		t.Fatalf("explanation %q", got[0].Explanation)
	}
	if len(got[0].EvidenceRefs) != 5 {
		t.Fatalf("want the Pod and all 4 events referenced, got %v", got[0].EvidenceRefs)
	}

	// Only the autoscaler spoke: its no-compatible-pool category is used.
	b.Evidence = []domain.Evidence{pod, events[1]}
	for _, f := range Analyze(b).Findings {
		if f.Analyzer == "pod.unschedulable" && !strings.Contains(f.Explanation, "no node pool compatible") {
			t.Fatalf("explanation %q", f.Explanation)
		}
	}
}

// TestRepeatedFindingMergesEvidence: two Unhealthy events (liveness and
// readiness) on one Pod give one pod.probe-failing finding, never two with
// the same ID.
func TestRepeatedFindingMergesEvidence(t *testing.T) {
	pod := plainPodEvidence("flaky")
	a := eventEvidenceCategory("Unhealthy", "probe-failure", pod.Observation.Ref)
	c := eventEvidenceCategory("Unhealthy", "unclassified", pod.Observation.Ref)
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{pod, a, c}}
	r := Analyze(b)
	ids := map[string]bool{}
	probe := 0
	for _, f := range r.Findings {
		if ids[f.ID] {
			t.Fatalf("duplicate finding ID %s (%s)", f.ID, f.Analyzer)
		}
		ids[f.ID] = true
		if f.Analyzer == "pod.probe-failing" {
			probe++
			if len(f.EvidenceRefs) != 3 {
				t.Fatalf("want Pod and both events referenced, got %v", f.EvidenceRefs)
			}
		}
	}
	if probe != 1 {
		t.Fatalf("want one pod.probe-failing, got %d", probe)
	}
}

// TestUnschedulableIgnoresPodsScheduledSince: FailedScheduling events stay
// after the Pod is placed (a new Node's not-ready taint at boot); a Pod
// scheduled now gets no pod.unschedulable, one still Pending does.
func TestUnschedulableIgnoresPodsScheduledSince(t *testing.T) {
	cases := []struct {
		name  string
		phase string
		cond  string // PodScheduled status, "" for no condition
		want  bool
	}{
		{"running and scheduled", "Running", "True", false},
		{"running without conditions", "Running", "", false},
		{"pending and unscheduled", "Pending", "False", true},
		{"pending without conditions", "Pending", "", true},
		{"pending but already bound", "Pending", "True", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pod := plainPodEvidence("boot")
			pod.Observation.Phase = tc.phase
			if tc.cond != "" {
				pod.Observation.Conditions = []domain.Condition{{Type: "PodScheduled", Status: tc.cond}}
			}
			ev := eventEvidenceCategory("FailedScheduling", "taint", pod.Observation.Ref)
			b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{pod, ev}}
			got := false
			for _, f := range Analyze(b).Findings {
				if f.Analyzer == "pod.unschedulable" {
					got = true
				}
			}
			if got != tc.want {
				t.Fatalf("pod.unschedulable = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestRegistryLookupFailureIsNotPodDNS: an image pull that cannot resolve
// the registry is reported by pod.image-pull, not as the Pod's DNS failing.
func TestRegistryLookupFailureIsNotPodDNS(t *testing.T) {
	pod := plainPodEvidence("puller")
	pod.Observation.Containers = []domain.Container{{Name: "app", Waiting: "ImagePullBackOff"}}
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "fixture-cluster", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{
		pod, eventEvidenceCategory("Failed", "dns", pod.Observation.Ref),
	}}
	rules := map[string]bool{}
	for _, f := range Analyze(b).Findings {
		rules[f.Analyzer] = true
	}
	if rules["pod.dns-resolution-failure"] {
		t.Fatal("a registry lookup failure was reported as the Pod's DNS failing")
	}
	if !rules["pod.image-pull"] {
		t.Fatalf("pod.image-pull missing: %v", rules)
	}
}

// TestOOMFindingCarriesTheProfileQuery checks the one cross-reference
// between a finding and continuous profiling: an OOM kill says a container
// reached its memory limit, and the allocation profile of that Pod is what
// names the allocation sites.
func TestOOMFindingCarriesTheProfileQuery(t *testing.T) {
	for _, c := range []struct {
		rule    string
		ref     domain.ResourceRef
		queries int
	}{
		{rule: "pod.oom-killed", ref: domain.ResourceRef{Kind: "Pod", Namespace: "shop", Name: "checkout-1"}, queries: 1},
		{rule: "pod.crash-loop", ref: domain.ResourceRef{Kind: "Pod", Namespace: "shop", Name: "checkout-1"}},
		{rule: "pod.oom-killed", ref: domain.ResourceRef{Kind: "Deployment", Namespace: "shop", Name: "checkout"}},
		{rule: "pod.oom-killed", ref: domain.ResourceRef{Kind: "Pod", Name: "checkout-1"}},
	} {
		got := profileQueriesFor(c.rule, c.ref)
		if len(got) != c.queries {
			t.Errorf("%s on %s/%s: expected %d profile query, got %+v", c.rule, c.ref.Kind, c.ref.Name, c.queries, got)
			continue
		}
		if c.queries == 0 {
			continue
		}
		if got[0].Type != "profileql" {
			t.Errorf("expected a profileql query, got %q", got[0].Type)
		}
		if !strings.Contains(got[0].Query, `namespace="shop"`) || !strings.Contains(got[0].Query, `pod="checkout-1"`) {
			t.Errorf("the query must be scoped to the Pod, got %q", got[0].Query)
		}
	}
}
