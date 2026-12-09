package analyzers

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"strings"
	"testing"
	"time"

	collector "github.com/luiscorreiaOps/K8G/internal/collect/kubernetes"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/graph"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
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
func cronJobEvidence(name string, suspend bool, schedule, lastScheduleTime, lastSuccessfulTime string) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "batch/v1", Kind: "CronJob", Namespace: "demo", Name: name, UID: "uid-" + name, ResourceVersion: "1"}
	o := domain.Observation{Ref: ref, Schedule: schedule, Suspend: suspend, LastScheduleTime: lastScheduleTime, LastSuccessfulTime: lastSuccessfulTime}
	return evidence.New(o, time.Now().UTC())
}

// TestCronJobLastRunNotSuccessful covers CronJob staleness detection
// without parsing cron expressions: lastScheduleTime and
// lastSuccessfulTime are both real CronJobStatus fields the API server
// itself maintains, so a mismatch between them is a direct, already-correct
// signal that the most recent scheduled run has not (yet) recorded success.
func TestCronJobLastRunNotSuccessful(t *testing.T) {
	cases := []struct {
		name                                           string
		suspend                                        bool
		schedule, lastScheduleTime, lastSuccessfulTime string
		wantFinding                                    bool
	}{
		{"never-scheduled", false, "*/5 * * * *", "", "", false},
		// Realistic success: lastSuccessfulTime is a few seconds AFTER
		// lastScheduleTime (creation always precedes completion) --
		// reproduces a real false positive found live against
		// kind-k8g-lab, where an earlier version of this check compared
		// the two timestamps for exact equality and flagged every
		// successful run.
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

func nodeEvidence(name string, conditions []domain.Condition) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "v1", Kind: "Node", Name: name, UID: "uid-" + name, ResourceVersion: "1"}
	return evidence.New(domain.Observation{Ref: ref, Conditions: conditions}, time.Now().UTC())
}

// TestNodePressureConditions covers node memory/disk/PID pressure
// detection: MemoryPressure/DiskPressure/PIDPressure are inverted
// from the usual Ready-style convention (True means a problem here), and
// Ready itself is only a problem when NOT True.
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

func quotaEvidence(name string, hard, used map[string]string) domain.Evidence {
	ref := domain.ResourceRef{Cluster: "fixture-cluster", APIVersion: "v1", Kind: "ResourceQuota", Namespace: "demo", Name: name, UID: "uid-" + name, ResourceVersion: "1"}
	return evidence.New(domain.Observation{Ref: ref, QuotaHard: hard, QuotaUsed: used}, time.Now().UTC())
}

// TestResourceQuotaThresholds covers ResourceQuota threshold detection:
// status.hard/status.used are real API-server-maintained fields, compared
// via resource.Quantity's own exact arithmetic (never floating point) so
// textual forms like "100m" and "0.1" compare correctly.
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

// TestCertificateExpiry covers cert-manager Certificate expiry detection:
// status.notAfter is read directly, no Secret access involved.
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

// TestIngressNoAddressAndMissingBackend covers Ingress detection:
// no-address uses only the Ingress's own
// status (no cross-reference needed); missing-backend-service requires
// Service collection to be complete first, mirroring how Service's own
// no-endpoints check already requires EndpointSlice/Pod completeness.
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
