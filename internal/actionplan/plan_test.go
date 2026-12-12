package actionplan

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

var update = flag.Bool("update", false, "Update the reviewed draft contract fixture")

func TestContractFixture(t *testing.T) {
	p, now := valid(t)
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	path := "../../testdata/plan.json"
	if *update {
		if err := os.WriteFile(path, raw, 0644); err != nil {
			t.Fatal(err)
		}
	}
	expected, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, expected) {
		t.Fatal("draft fixture drift")
	}
	if _, err := Decode(bytes.NewReader(expected), now); err != nil {
		t.Fatal(err)
	}
}

func fixture(t *testing.T) (domain.Bundle, time.Time) {
	t.Helper()
	b, err := evidence.Load("../../testdata/replay.json")
	if err != nil {
		t.Fatal(err)
	}
	return b, b.CollectedAt.Add(time.Minute)
}

// withSyntheticWorkload appends a synthetic StatefulSet or DaemonSet
// Evidence (plus matching Coverage) to a copy of the shared fixture
// bundle, entirely in Go -- the shared testdata/replay.json golden
// fixture is deliberately never touched for this, since
// TestKnownFaultsAndReplay/TestContractFixture elsewhere depend on its
// exact byte content.
func withSyntheticWorkload(t *testing.T, b domain.Bundle, kind, name string, desired int64) domain.Bundle {
	t.Helper()
	ref := domain.ResourceRef{Cluster: b.Cluster, APIVersion: "apps/v1", Kind: kind, Namespace: b.Namespace, Name: name, UID: "synthetic-" + name, ResourceVersion: "1"}
	e := domain.Evidence{SchemaVersion: domain.Version, Source: "kubernetes-api", Collector: "k8g/minimized-v1", ObservedAt: b.CollectedAt, IngestedAt: b.CollectedAt, Redaction: "allowlisted-status; labels/selectors hashed; free-text omitted", Observation: domain.Observation{Ref: ref, Desired: desired}}
	e.ID = evidence.Digest(e)
	b.Evidence = append(b.Evidence, e)
	resource := coverageResourceNames[kind]
	b.Coverage = append(b.Coverage, domain.Coverage{Resource: resource, Namespace: b.Namespace, Status: "complete", Pages: 1})
	return b
}

// withSyntheticWorkloadAndContainers is withSyntheticWorkload plus a
// real Observation.Containers slice -- used only by the "fix-probe"
// tests, which need a baseline liveness-probe reading to build and
// validate against (every other operation ignores Containers entirely).
func withSyntheticWorkloadAndContainers(t *testing.T, b domain.Bundle, kind, name string, desired int64, containers []domain.Container) domain.Bundle {
	t.Helper()
	ref := domain.ResourceRef{Cluster: b.Cluster, APIVersion: "apps/v1", Kind: kind, Namespace: b.Namespace, Name: name, UID: "synthetic-" + name, ResourceVersion: "1"}
	e := domain.Evidence{SchemaVersion: domain.Version, Source: "kubernetes-api", Collector: "k8g/minimized-v1", ObservedAt: b.CollectedAt, IngestedAt: b.CollectedAt, Redaction: "allowlisted-status; labels/selectors hashed; free-text omitted", Observation: domain.Observation{Ref: ref, Desired: desired, Containers: containers}}
	e.ID = evidence.Digest(e)
	b.Evidence = append(b.Evidence, e)
	b.Coverage = append(b.Coverage, domain.Coverage{Resource: coverageResourceNames[kind], Namespace: b.Namespace, Status: "complete", Pages: 1})
	return b
}

func TestBuildProbeFixIncreasesFailureThresholdByABoundedAmount(t *testing.T) {
	b, now := fixture(t)
	b = withSyntheticWorkloadAndContainers(t, b, "Deployment", "probe-target", 1, []domain.Container{{Name: "app", LivenessProbeFailureThreshold: 3, LivenessProbePeriodSeconds: 10}})
	p, err := BuildProbeFix(b, "Deployment", "probe-target", "app", now)
	if err != nil {
		t.Fatal(err)
	}
	if p.Operation != "fix-probe" || p.ContainerName != "app" || p.ContainerIndex != 0 || p.BeforeFailureThreshold != 3 || p.AfterFailureThreshold != 5 {
		t.Fatalf("unexpected plan: %+v", p)
	}
	if err := Validate(p, now); err != nil {
		t.Fatal(err)
	}
}

func TestBuildProbeFixRejectsContainerWithNoProbeConfigured(t *testing.T) {
	b, now := fixture(t)
	b = withSyntheticWorkloadAndContainers(t, b, "Deployment", "probe-target", 1, []domain.Container{{Name: "app"}})
	if _, err := BuildProbeFix(b, "Deployment", "probe-target", "app", now); err == nil {
		t.Fatal("expected a container with no liveness probe to be rejected")
	}
}

func TestBuildProbeFixRejectsUnknownContainerName(t *testing.T) {
	b, now := fixture(t)
	b = withSyntheticWorkloadAndContainers(t, b, "Deployment", "probe-target", 1, []domain.Container{{Name: "app", LivenessProbeFailureThreshold: 3}})
	if _, err := BuildProbeFix(b, "Deployment", "probe-target", "sidecar", now); err == nil {
		t.Fatal("expected an unobserved container name to be rejected")
	}
}

func TestBuildProbeFixRejectsAtOrAboveCeiling(t *testing.T) {
	b, now := fixture(t)
	b = withSyntheticWorkloadAndContainers(t, b, "Deployment", "probe-target", 1, []domain.Container{{Name: "app", LivenessProbeFailureThreshold: 9}})
	if _, err := BuildProbeFix(b, "Deployment", "probe-target", "app", now); err == nil {
		t.Fatal("expected a failureThreshold already past the safe ceiling to be rejected")
	}
}

func TestBuildProbeFixForStatefulSetAndDaemonSet(t *testing.T) {
	for _, kind := range []string{"StatefulSet", "DaemonSet"} {
		t.Run(kind, func(t *testing.T) {
			b, now := fixture(t)
			b = withSyntheticWorkloadAndContainers(t, b, kind, "probe-target", 1, []domain.Container{{Name: "app", LivenessProbeFailureThreshold: 3}})
			p, err := BuildProbeFix(b, kind, "probe-target", "app", now)
			if err != nil {
				t.Fatal(err)
			}
			if err := Validate(p, now); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestValidateRejectsTamperedProbeFixPlan(t *testing.T) {
	b, now := fixture(t)
	b = withSyntheticWorkloadAndContainers(t, b, "Deployment", "probe-target", 1, []domain.Container{{Name: "app", LivenessProbeFailureThreshold: 3}})
	p, err := BuildProbeFix(b, "Deployment", "probe-target", "app", now)
	if err != nil {
		t.Fatal(err)
	}
	tampered := p
	tampered.AfterFailureThreshold = 9 // far past +probeFixFailureThresholdDelta
	if Validate(tampered, now) == nil {
		t.Fatal("expected a tampered AfterFailureThreshold to be rejected")
	}
}

func TestBuildBumpMemoryLimitIncreasesByABoundedRatio(t *testing.T) {
	b, now := fixture(t)
	b = withSyntheticWorkloadAndContainers(t, b, "Deployment", "mem-target", 1, []domain.Container{{Name: "app", MemoryLimit: "512Mi"}})
	p, err := BuildBumpMemoryLimit(b, "Deployment", "mem-target", "app", now)
	if err != nil {
		t.Fatal(err)
	}
	if p.Operation != "bump-memory-limit" || p.ContainerName != "app" || p.ContainerIndex != 0 || p.BeforeMemoryLimit != "512Mi" || p.AfterMemoryLimit != "768Mi" {
		t.Fatalf("unexpected plan: %+v", p)
	}
	if err := Validate(p, now); err != nil {
		t.Fatal(err)
	}
}

func TestBuildBumpMemoryLimitRejectsContainerWithNoLimitConfigured(t *testing.T) {
	b, now := fixture(t)
	b = withSyntheticWorkloadAndContainers(t, b, "Deployment", "mem-target", 1, []domain.Container{{Name: "app"}})
	if _, err := BuildBumpMemoryLimit(b, "Deployment", "mem-target", "app", now); err == nil {
		t.Fatal("expected a container with no memory limit to be rejected")
	}
}

func TestBuildBumpMemoryLimitRejectsUnknownContainerName(t *testing.T) {
	b, now := fixture(t)
	b = withSyntheticWorkloadAndContainers(t, b, "Deployment", "mem-target", 1, []domain.Container{{Name: "app", MemoryLimit: "512Mi"}})
	if _, err := BuildBumpMemoryLimit(b, "Deployment", "mem-target", "sidecar", now); err == nil {
		t.Fatal("expected an unobserved container name to be rejected")
	}
}

func TestBuildBumpMemoryLimitRejectsAtOrAboveCeiling(t *testing.T) {
	b, now := fixture(t)
	b = withSyntheticWorkloadAndContainers(t, b, "Deployment", "mem-target", 1, []domain.Container{{Name: "app", MemoryLimit: "4Gi"}})
	if _, err := BuildBumpMemoryLimit(b, "Deployment", "mem-target", "app", now); err == nil {
		t.Fatal("expected a memory limit already past the safe ceiling to be rejected")
	}
}

func TestBuildBumpMemoryLimitRejectsTooSmallToBump(t *testing.T) {
	b, now := fixture(t)
	b = withSyntheticWorkloadAndContainers(t, b, "Deployment", "mem-target", 1, []domain.Container{{Name: "app", MemoryLimit: "1"}})
	if _, err := BuildBumpMemoryLimit(b, "Deployment", "mem-target", "app", now); err == nil {
		t.Fatal("expected a memory limit too small to bump by a meaningful amount to be rejected")
	}
}

func TestBuildBumpMemoryLimitForStatefulSetAndDaemonSet(t *testing.T) {
	for _, kind := range []string{"StatefulSet", "DaemonSet"} {
		t.Run(kind, func(t *testing.T) {
			b, now := fixture(t)
			b = withSyntheticWorkloadAndContainers(t, b, kind, "mem-target", 1, []domain.Container{{Name: "app", MemoryLimit: "512Mi"}})
			p, err := BuildBumpMemoryLimit(b, kind, "mem-target", "app", now)
			if err != nil {
				t.Fatal(err)
			}
			if err := Validate(p, now); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestValidateRejectsTamperedBumpMemoryLimitPlan(t *testing.T) {
	b, now := fixture(t)
	b = withSyntheticWorkloadAndContainers(t, b, "Deployment", "mem-target", 1, []domain.Container{{Name: "app", MemoryLimit: "512Mi"}})
	p, err := BuildBumpMemoryLimit(b, "Deployment", "mem-target", "app", now)
	if err != nil {
		t.Fatal(err)
	}
	tampered := p
	tampered.AfterMemoryLimit = "4Gi" // far past the fixed memoryBumpNumerator/memoryBumpDenominator ratio
	if Validate(tampered, now) == nil {
		t.Fatal("expected a tampered AfterMemoryLimit to be rejected")
	}
}

func TestBuildBumpCPURequestIncreasesByABoundedRatio(t *testing.T) {
	b, now := fixture(t)
	b = withSyntheticWorkloadAndContainers(t, b, "Deployment", "cpu-target", 1, []domain.Container{{Name: "app", CPURequest: "1"}})
	p, err := BuildBumpCPURequest(b, "Deployment", "cpu-target", "app", now)
	if err != nil {
		t.Fatal(err)
	}
	if p.Operation != "bump-cpu-request" || p.ContainerName != "app" || p.ContainerIndex != 0 || p.BeforeCPURequest != "1" || p.AfterCPURequest != "1500m" {
		t.Fatalf("unexpected plan: %+v", p)
	}
	if err := Validate(p, now); err != nil {
		t.Fatal(err)
	}
}

func TestBuildBumpCPURequestRejectsContainerWithNoRequestConfigured(t *testing.T) {
	b, now := fixture(t)
	b = withSyntheticWorkloadAndContainers(t, b, "Deployment", "cpu-target", 1, []domain.Container{{Name: "app"}})
	if _, err := BuildBumpCPURequest(b, "Deployment", "cpu-target", "app", now); err == nil {
		t.Fatal("expected a container with no CPU request to be rejected")
	}
}

func TestBuildBumpCPURequestRejectsUnknownContainerName(t *testing.T) {
	b, now := fixture(t)
	b = withSyntheticWorkloadAndContainers(t, b, "Deployment", "cpu-target", 1, []domain.Container{{Name: "app", CPURequest: "1"}})
	if _, err := BuildBumpCPURequest(b, "Deployment", "cpu-target", "sidecar", now); err == nil {
		t.Fatal("expected an unobserved container name to be rejected")
	}
}

func TestBuildBumpCPURequestRejectsAtOrAboveCeiling(t *testing.T) {
	b, now := fixture(t)
	b = withSyntheticWorkloadAndContainers(t, b, "Deployment", "cpu-target", 1, []domain.Container{{Name: "app", CPURequest: "8"}})
	if _, err := BuildBumpCPURequest(b, "Deployment", "cpu-target", "app", now); err == nil {
		t.Fatal("expected a CPU request already past the safe ceiling to be rejected")
	}
}

func TestBuildBumpCPURequestRejectsTooSmallToBump(t *testing.T) {
	b, now := fixture(t)
	b = withSyntheticWorkloadAndContainers(t, b, "Deployment", "cpu-target", 1, []domain.Container{{Name: "app", CPURequest: "1m"}})
	if _, err := BuildBumpCPURequest(b, "Deployment", "cpu-target", "app", now); err == nil {
		t.Fatal("expected a CPU request too small to bump by a meaningful amount to be rejected")
	}
}

func TestBuildBumpCPURequestForStatefulSetAndDaemonSet(t *testing.T) {
	for _, kind := range []string{"StatefulSet", "DaemonSet"} {
		t.Run(kind, func(t *testing.T) {
			b, now := fixture(t)
			b = withSyntheticWorkloadAndContainers(t, b, kind, "cpu-target", 1, []domain.Container{{Name: "app", CPURequest: "1"}})
			p, err := BuildBumpCPURequest(b, kind, "cpu-target", "app", now)
			if err != nil {
				t.Fatal(err)
			}
			if err := Validate(p, now); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestValidateRejectsTamperedBumpCPURequestPlan(t *testing.T) {
	b, now := fixture(t)
	b = withSyntheticWorkloadAndContainers(t, b, "Deployment", "cpu-target", 1, []domain.Container{{Name: "app", CPURequest: "1"}})
	p, err := BuildBumpCPURequest(b, "Deployment", "cpu-target", "app", now)
	if err != nil {
		t.Fatal(err)
	}
	tampered := p
	tampered.AfterCPURequest = "8" // far past the fixed cpuRequestBumpNumerator/cpuRequestBumpDenominator ratio
	if Validate(tampered, now) == nil {
		t.Fatal("expected a tampered AfterCPURequest to be rejected")
	}
}

func valid(t *testing.T) (Plan, time.Time) {
	t.Helper()
	b, now := fixture(t)
	p, err := Build(b, "Deployment", "checkout", 3, now)
	if err != nil {
		t.Fatal(err)
	}
	return p, now
}
func TestDraftRoundTrip(t *testing.T) {
	p, now := valid(t)
	raw, _ := json.Marshal(p)
	got, err := Decode(bytes.NewReader(raw), now)
	if err != nil || got.ID != p.ID || got.Execution != "not-authorized" || len(got.Patch) != 4 {
		t.Fatal(got, err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "plan.json")
	if err := Save(path, p, now); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0600 {
		t.Fatal(info.Mode())
	}
	if _, err := Load(path, now); err != nil {
		t.Fatal(err)
	}
	if err := Save(path, p, now); err == nil {
		t.Fatal("overwritten")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(link, now); err == nil {
		t.Fatal("symlink accepted")
	}
}
func TestWithIncidentIDRecomputesDigestAndRoundTrips(t *testing.T) {
	p, now := valid(t)
	incidentID := domain.Hash("some-incident")
	withID := WithIncidentID(p, incidentID)
	if withID.IncidentID != incidentID {
		t.Fatalf("expected IncidentID to be set, got %q", withID.IncidentID)
	}
	if withID.ID == p.ID {
		t.Fatal("expected ID to change once IncidentID is covered by the digest")
	}
	if withID.ID != Digest(withID) {
		t.Fatal("expected ID to match Digest(withID)")
	}
	if err := Validate(withID, now); err != nil {
		t.Fatalf("expected a plan carrying a well-formed IncidentID to validate: %v", err)
	}
	raw, err := json.Marshal(withID)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(bytes.NewReader(raw), now)
	if err != nil || got.ID != withID.ID || got.IncidentID != incidentID {
		t.Fatal(got, err)
	}
}

func TestValidateRejectsMalformedIncidentID(t *testing.T) {
	p, now := valid(t)
	p.IncidentID = "not-a-hex-digest"
	p.ID = Digest(p)
	if err := Validate(p, now); err == nil {
		t.Fatal("expected Validate to reject a malformed IncidentID")
	}
}

func TestBuildDeniesGitOpsManagedTarget(t *testing.T) {
	b, now := fixture(t)
	for i := range b.Evidence {
		if b.Evidence[i].Observation.Ref.Kind == "Deployment" && b.Evidence[i].Observation.Ref.Name == "checkout" {
			if b.Evidence[i].Observation.Labels == nil {
				b.Evidence[i].Observation.Labels = map[string]string{}
			}
			b.Evidence[i].Observation.Labels[domain.Hash("app.kubernetes.io/managed-by")] = domain.Hash("Helm")
			b.Evidence[i].ID = evidence.Digest(b.Evidence[i])
		}
	}
	if _, err := Build(b, "Deployment", "checkout", 3, now); err == nil {
		t.Fatal("expected Build to deny a GitOps-managed target, not just warn")
	}
	if _, err := BuildRestart(b, "Deployment", "checkout", now); err == nil {
		t.Fatal("expected BuildRestart to deny a GitOps-managed target too")
	}
}

func TestBuildDoesNotFlagOrdinaryTarget(t *testing.T) {
	p, _ := valid(t)
	if p.GitOpsManaged {
		t.Fatal("expected the plain fixture target to not be flagged GitOpsManaged")
	}
}

func TestBuildRejectsScaleForDaemonSet(t *testing.T) {
	b, now := fixture(t)
	b = withSyntheticWorkload(t, b, "DaemonSet", "agent", 1)
	if _, err := Build(b, "DaemonSet", "agent", 2, now); err == nil {
		t.Fatal("expected scale-up to be rejected for a DaemonSet (no spec.replicas)")
	}
}

func TestBuildScaleForStatefulSet(t *testing.T) {
	b, now := fixture(t)
	b = withSyntheticWorkload(t, b, "StatefulSet", "cache", 1)
	p, err := Build(b, "StatefulSet", "cache", 2, now)
	if err != nil {
		t.Fatal(err)
	}
	if p.Target.Kind != "StatefulSet" || p.Operation != "scale-up" || p.BeforeReplicas != 1 || p.AfterReplicas != 2 {
		t.Fatalf("unexpected plan: %+v", p)
	}
	if err := Validate(p, now); err != nil {
		t.Fatal(err)
	}
}

func TestBuildRestartForDeploymentStatefulSetAndDaemonSet(t *testing.T) {
	for _, kind := range []string{"Deployment", "StatefulSet", "DaemonSet"} {
		t.Run(kind, func(t *testing.T) {
			b, now := fixture(t)
			name := "checkout"
			if kind != "Deployment" {
				name = "synthetic-target"
				b = withSyntheticWorkload(t, b, kind, name, 1)
			}
			p, err := BuildRestart(b, kind, name, now)
			if err != nil {
				t.Fatal(err)
			}
			if p.Operation != "restart" || p.BeforeReplicas != 0 || p.AfterReplicas != 0 || p.RestartedAt == "" {
				t.Fatalf("unexpected restart plan: %+v", p)
			}
			if len(p.Patch) != 3 || p.Patch[2].Op != "add" || p.Patch[2].Path != "/spec/template/metadata/annotations/kubectl.kubernetes.io~1restartedAt" {
				t.Fatalf("unexpected restart patch: %+v", p.Patch)
			}
			if err := Validate(p, now); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestResignedUnsafePlansStillDenied(t *testing.T) {
	mutations := map[string]func(*Plan){
		"operation": func(p *Plan) { p.Operation = "delete" }, "policy": func(p *Plan) { p.PolicyVersion = "unknown" },
		"zero": func(p *Plan) { p.AfterReplicas = 0 }, "downscale": func(p *Plan) { p.AfterReplicas = 1 }, "large-delta": func(p *Plan) { p.AfterReplicas = 5 },
		"before-mismatch": func(p *Plan) { p.BeforeReplicas = 1 }, "uid": func(p *Plan) { p.Target.UID = "other" }, "version": func(p *Plan) { p.Target.ResourceVersion = "2" },
		"namespace": func(p *Plan) { p.Target.Namespace = "kube-system" }, "default": func(p *Plan) { p.Target.Namespace = "default" }, "kind": func(p *Plan) { p.Target.Kind = "Secret" },
		"patch-op": func(p *Plan) { p.Patch[3].Op = "remove" }, "patch-path": func(p *Plan) { p.Patch[3].Path = "/spec/template" }, "patch-value": func(p *Plan) { p.Patch[3].Value = json.RawMessage(`0`) },
		"missing-precondition": func(p *Plan) { p.Patch = p.Patch[1:] }, "expired": func(p *Plan) { p.CreatedAt = p.CreatedAt.Add(-time.Hour); p.ExpiresAt = p.CreatedAt.Add(Lifetime) },
		"future": func(p *Plan) { p.CreatedAt = p.CreatedAt.Add(time.Hour); p.ExpiresAt = p.CreatedAt.Add(Lifetime) }, "ttl": func(p *Plan) { p.ExpiresAt = p.ExpiresAt.Add(time.Second) },
		"approved": func(p *Plan) { p.Execution = "approved" }, "dryrun": func(p *Plan) { p.DryRun = "passed" }, "checks": func(p *Plan) { p.RequiredChecks = nil }, "low-risk": func(p *Plan) { p.Risk = "safe" }, "gitops-managed": func(p *Plan) { p.GitOpsManaged = true },
		"baseline-tamper": func(p *Plan) { p.Baseline.Observation.Desired = 6 }, "digest": func(p *Plan) { p.SourceBundleDigest = "not-a-hash" },
		"restart-timestamp-on-scale": func(p *Plan) { p.RestartedAt = time.Now().UTC().Format(time.RFC3339) },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			p, now := valid(t)
			mutate(&p)
			p.ID = Digest(p)
			if Validate(p, now) == nil {
				t.Fatal("unsafe recomputed draft accepted")
			}
		})
	}
}

func TestResignedUnsafeRestartPlansStillDenied(t *testing.T) {
	validRestart := func(t *testing.T) (Plan, time.Time) {
		t.Helper()
		b, now := fixture(t)
		p, err := BuildRestart(b, "Deployment", "checkout", now)
		if err != nil {
			t.Fatal(err)
		}
		return p, now
	}
	mutations := map[string]func(*Plan){
		"replicas-set":         func(p *Plan) { p.BeforeReplicas = 1 },
		"stale-timestamp":      func(p *Plan) { p.RestartedAt = p.CreatedAt.Add(-time.Hour).Format(time.RFC3339) },
		"missing-timestamp":    func(p *Plan) { p.RestartedAt = "" },
		"patch-tamper":         func(p *Plan) { p.Patch[2].Value = json.RawMessage(`"2000-01-01T00:00:00Z"`) },
		"patch-path-tamper":    func(p *Plan) { p.Patch[2].Path = "/spec/template/metadata/labels/x" },
		"missing-precondition": func(p *Plan) { p.Patch = p.Patch[1:] },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			p, now := validRestart(t)
			mutate(&p)
			p.ID = Digest(p)
			if Validate(p, now) == nil {
				t.Fatal("unsafe recomputed restart draft accepted")
			}
		})
	}
}

// TestClusterScopedCoverageGapDoesNotBlockADraft reproduces a real,
// confirmed-live bug: the chart's own default Role never grants read
// access to Node (nodeInsight is opt-in, see collector.go), so a Deployment
// scale plan drafted through any standard installation's own
// ServiceAccount -- A2A, MCP, API mode, the operator -- always had a
// "nodes" Coverage entry sitting at "partial" even though every piece of
// evidence this draft actually depends on (the Deployment itself) was
// collected completely. Before the cluster-scoped exemption in
// validateSource, that alone made Build reject every draft from a
// standard deployment, unconditionally.
func TestClusterScopedCoverageGapDoesNotBlockADraft(t *testing.T) {
	b, now := fixture(t)
	b.Coverage = append(b.Coverage, domain.Coverage{Resource: "/v1, Resource=nodes", Namespace: b.Namespace, Status: "partial", Reason: "access-denied"})
	if _, err := Build(b, "Deployment", "checkout", 3, now); err != nil {
		t.Fatalf("expected a partial, opt-in cluster-scoped coverage gap not to block an otherwise-complete draft, got %v", err)
	}
}

func TestInvalidSourceAndFreshness(t *testing.T) {
	for _, mode := range []string{"partial", "stale", "future", "missing", "wildcard", "replicas", "uid", "rv"} {
		t.Run(mode, func(t *testing.T) {
			b, now := fixture(t)
			name := "checkout"
			replicas := int64(3)
			switch mode {
			case "partial":
				b.Coverage[0].Status = "partial"
			case "stale":
				now = now.Add(10 * time.Minute)
			case "future":
				now = b.CollectedAt.Add(-time.Second)
			case "missing":
				name = "missing"
			case "wildcard":
				b.Namespace = "*"
				for i := range b.Coverage {
					b.Coverage[i].Namespace = "*"
				}
			case "replicas":
				replicas = 0
			case "uid", "rv":
				for i := range b.Evidence {
					if b.Evidence[i].Observation.Ref.Kind == "Deployment" {
						if mode == "uid" {
							b.Evidence[i].Observation.Ref.UID = ""
						} else {
							b.Evidence[i].Observation.Ref.ResourceVersion = ""
						}
						b.Evidence[i].ID = evidence.Digest(b.Evidence[i])
					}
				}
			}
			if _, err := Build(b, "Deployment", name, replicas, now); err == nil {
				t.Fatal("invalid source accepted")
			}
		})
	}
}
func TestStrictDecode(t *testing.T) {
	p, now := valid(t)
	raw, _ := json.Marshal(p)
	for _, bad := range []string{string(raw) + `{}`, strings.Replace(string(raw), `"operation":`, `"shell":"execute","operation":`, 1), strings.Replace(string(raw), `"operation":`, `"id":"duplicate","operation":`, 1), strings.Repeat(" ", MaxBytes+1)} {
		if _, err := Decode(strings.NewReader(bad), now); err == nil {
			t.Fatal("invalid encoding accepted")
		}
	}
	if Validate(p, p.ExpiresAt) == nil {
		t.Fatal("expiry boundary accepted")
	}
	p.AfterReplicas = 4
	if Validate(p, now) == nil {
		t.Fatal("tampered hash accepted")
	}
}
