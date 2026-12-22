package actionplan

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

func int64p(v int64) *int64 { return &v }

// saturatedHPA is an HPA observation pinned at maxReplicas with CPU above
// target, scaling Deployment "web".
func saturatedHPA(b domain.Bundle, max int64) domain.Observation {
	return domain.Observation{
		HPATargetRef:        &domain.ResourceRef{Cluster: b.Cluster, APIVersion: "apps/v1", Kind: "Deployment", Namespace: b.Namespace, Name: "web"},
		HPABoundsObserved:   true,
		HPAMinReplicas:      1,
		HPAMaxReplicas:      max,
		HPAObservedReplicas: true,
		HPACurrentReplicas:  max,
		HPADesiredReplicas:  max,
		HPAResourceMetrics:  []domain.HPAResourceMetric{{Resource: "cpu", TargetType: "Utilization", TargetAverageUtilization: int64p(70), CurrentAverageUtilization: int64p(95)}},
	}
}

func withSyntheticHPA(t *testing.T, b domain.Bundle, name string, o domain.Observation) domain.Bundle {
	t.Helper()
	o.Ref = domain.ResourceRef{Cluster: b.Cluster, APIVersion: "autoscaling/v2", Kind: hpaKind, Namespace: b.Namespace, Name: name, UID: "synthetic-" + name, ResourceVersion: "1"}
	e := evidence.New(o, b.CollectedAt)
	b.Evidence = append(b.Evidence, e)
	b.Coverage = append(b.Coverage, domain.Coverage{Resource: coverageResourceNames[hpaKind], Namespace: b.Namespace, Status: "complete", Pages: 1})
	return b
}

func TestBuildBumpMemoryRequestIsBounded(t *testing.T) {
	cases := []struct {
		name      string
		container domain.Container
		after     string
		wantErr   bool
	}{
		{"no limit", domain.Container{Name: "app", MemoryRequest: "64Mi"}, "96Mi", false},
		{"within limit", domain.Container{Name: "app", MemoryRequest: "64Mi", MemoryLimit: "128Mi"}, "96Mi", false},
		{"exactly the limit", domain.Container{Name: "app", MemoryRequest: "64Mi", MemoryLimit: "96Mi"}, "96Mi", false},
		{"above the limit", domain.Container{Name: "app", MemoryRequest: "64Mi", MemoryLimit: "80Mi"}, "", true},
		{"above the ceiling", domain.Container{Name: "app", MemoryRequest: "3Gi"}, "", true},
		{"no request", domain.Container{Name: "app", MemoryLimit: "128Mi"}, "", true},
		{"too small to bump", domain.Container{Name: "app", MemoryRequest: "1"}, "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b, now := fixture(t)
			b = withSyntheticWorkloadAndContainers(t, b, "Deployment", "mem-target", 1, []domain.Container{c.container})
			p, err := BuildBumpMemoryRequest(b, "Deployment", "mem-target", "app", now)
			if c.wantErr {
				if err == nil {
					t.Fatalf("expected rejection, got %+v", p)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if p.Operation != "bump-memory-request" || p.BeforeMemoryRequest != "64Mi" || p.AfterMemoryRequest != c.after || p.Patch[3].Path != "/spec/template/spec/containers/0/resources/requests/memory" {
				t.Fatalf("unexpected plan: %+v", p)
			}
			if err := Validate(p, now); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestValidateRejectsTamperedMemoryRequestPlan(t *testing.T) {
	b, now := fixture(t)
	b = withSyntheticWorkloadAndContainers(t, b, "Deployment", "mem-target", 1, []domain.Container{{Name: "app", MemoryRequest: "64Mi", MemoryLimit: "100Mi"}})
	p, err := BuildBumpMemoryRequest(b, "Deployment", "mem-target", "app", now)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Plan){
		"larger ratio": func(p *Plan) {
			p.AfterMemoryRequest = "128Mi"
			p.Patch = memoryRequestPatch(p.Target, 0, p.BeforeMemoryRequest, p.AfterMemoryRequest)
		},
		"stale before":         func(p *Plan) { p.BeforeMemoryRequest = "32Mi" },
		"extra limit change":   func(p *Plan) { p.AfterMemoryLimit = "1Gi" },
		"extra hpa change":     func(p *Plan) { p.AfterMaxReplicas = 9 },
		"patch other path":     func(p *Plan) { p.Patch[3].Path = "/spec/template/spec/containers/0/resources/limits/memory" },
		"wrong operation kind": func(p *Plan) { p.Target.Kind = hpaKind },
	} {
		t.Run(name, func(t *testing.T) {
			tampered := p
			tampered.Patch = append([]PatchOperation{}, p.Patch...)
			mutate(&tampered)
			tampered.ID = Digest(tampered)
			if Validate(tampered, now) == nil {
				t.Fatal("tampered plan accepted")
			}
		})
	}
}

func TestBuildBumpMemoryRequestForStatefulSetAndDaemonSet(t *testing.T) {
	for _, kind := range []string{"StatefulSet", "DaemonSet"} {
		t.Run(kind, func(t *testing.T) {
			b, now := fixture(t)
			b = withSyntheticWorkloadAndContainers(t, b, kind, "mem-target", 1, []domain.Container{{Name: "app", MemoryRequest: "64Mi"}})
			if _, err := BuildBumpMemoryRequest(b, kind, "mem-target", "app", now); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRaisedHPAMaxStep(t *testing.T) {
	for before, want := range map[int64]int64{1: 2, 3: 4, 4: 5, 5: 7, 8: 10, 10: 13, 40: 50} {
		if got := RaisedHPAMax(before); got != want {
			t.Fatalf("RaisedHPAMax(%d) = %d, want %d", before, got, want)
		}
	}
}

func TestBuildRaiseHPAMax(t *testing.T) {
	b, now := fixture(t)
	b = withSyntheticHPA(t, b, "web", saturatedHPA(b, 8))
	p, err := BuildRaiseHPAMax(b, "web", now)
	if err != nil {
		t.Fatal(err)
	}
	if p.Operation != "raise-hpa-max" || p.BeforeMaxReplicas != 8 || p.AfterMaxReplicas != 10 || p.Target.Kind != hpaKind || p.Target.APIVersion != "autoscaling/v2" {
		t.Fatalf("unexpected plan: %+v", p)
	}
	n := len(p.Patch)
	if p.Patch[n-2].Path != "/spec/maxReplicas" || string(p.Patch[n-2].Value) != "8" || p.Patch[n-1].Op != "replace" || string(p.Patch[n-1].Value) != "10" {
		t.Fatalf("unexpected patch: %+v", p.Patch)
	}
	for _, op := range p.Patch {
		if op.Path == "/metadata/resourceVersion" || op.Path == "/metadata/generation" {
			t.Fatalf("HPA patch must not pin %s: the controller rewrites status every sync", op.Path)
		}
	}
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode(bytes.NewReader(raw), now)
	if err != nil || decoded.ID != p.ID {
		t.Fatal("round trip failed", err)
	}
}

func TestBuildRaiseHPAMaxRequiresSaturationAndBounds(t *testing.T) {
	cases := map[string]func(*domain.Observation){
		"not pinned":            func(o *domain.Observation) { o.HPACurrentReplicas = o.HPAMaxReplicas - 1 },
		"desired below max":     func(o *domain.Observation) { o.HPADesiredReplicas = o.HPAMaxReplicas - 1 },
		"utilization at target": func(o *domain.Observation) { o.HPAResourceMetrics[0].CurrentAverageUtilization = int64p(70) },
		"bounds unobserved":     func(o *domain.Observation) { o.HPABoundsObserved = false },
		"daemonset target":      func(o *domain.Observation) { o.HPATargetRef.Kind = "DaemonSet" },
		"no scale target":       func(o *domain.Observation) { o.HPATargetRef = nil },
		"near the ceiling":      func(o *domain.Observation) { o.HPAMaxReplicas, o.HPACurrentReplicas, o.HPADesiredReplicas = 41, 41, 41 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			b, now := fixture(t)
			o := saturatedHPA(b, 6)
			mutate(&o)
			b = withSyntheticHPA(t, b, "web", o)
			if p, err := BuildRaiseHPAMax(b, "web", now); err == nil {
				t.Fatalf("expected rejection, got %+v", p)
			}
		})
	}
	t.Run("scaling limited at max", func(t *testing.T) {
		b, now := fixture(t)
		o := saturatedHPA(b, 6)
		o.HPAResourceMetrics = nil
		o.Conditions = []domain.Condition{{Type: "ScalingLimited", Status: "True", Reason: "TooManyReplicas"}}
		b = withSyntheticHPA(t, b, "web", o)
		if _, err := BuildRaiseHPAMax(b, "web", now); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("at the ceiling boundary", func(t *testing.T) {
		b, now := fixture(t)
		b = withSyntheticHPA(t, b, "web", saturatedHPA(b, 40))
		p, err := BuildRaiseHPAMax(b, "web", now)
		if err != nil || p.AfterMaxReplicas != 50 {
			t.Fatal(p, err)
		}
	})
}

func TestValidateRejectsTamperedHPAPlan(t *testing.T) {
	b, now := fixture(t)
	b = withSyntheticHPA(t, b, "web", saturatedHPA(b, 4))
	p, err := BuildRaiseHPAMax(b, "web", now)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Plan){
		"larger step": func(p *Plan) {
			p.AfterMaxReplicas = 8
			p.Patch = hpaMaxPatch(p.Target, p.Baseline.Observation, 4, 8)
		},
		"stale before": func(p *Plan) {
			p.BeforeMaxReplicas = 3
			p.AfterMaxReplicas = 4
			p.Patch = hpaMaxPatch(p.Target, p.Baseline.Observation, 3, 4)
		},
		"replica change":       func(p *Plan) { p.AfterReplicas = 2 },
		"container change":     func(p *Plan) { p.ContainerName = "app" },
		"apps api version":     func(p *Plan) { p.Target.APIVersion = "apps/v1" },
		"workload target kind": func(p *Plan) { p.Target.Kind = "Deployment" },
		"patch other path":     func(p *Plan) { p.Patch[3].Path = "/spec/minReplicas" },
	} {
		t.Run(name, func(t *testing.T) {
			tampered := p
			tampered.Patch = append([]PatchOperation{}, p.Patch...)
			mutate(&tampered)
			tampered.ID = Digest(tampered)
			if Validate(tampered, now) == nil {
				t.Fatal("tampered plan accepted")
			}
		})
	}
}

func TestValidateRejectsNewFieldsOnOtherOperations(t *testing.T) {
	p, now := valid(t)
	for name, mutate := range map[string]func(*Plan){
		"max replicas":   func(p *Plan) { p.BeforeMaxReplicas, p.AfterMaxReplicas = 4, 5 },
		"memory request": func(p *Plan) { p.BeforeMemoryRequest, p.AfterMemoryRequest = "64Mi", "96Mi" },
	} {
		t.Run(name, func(t *testing.T) {
			tampered := p
			mutate(&tampered)
			tampered.ID = Digest(tampered)
			if Validate(tampered, now) == nil {
				t.Fatal("scale-up plan carrying another operation's fields accepted")
			}
		})
	}
}

// oomBundle adds Deployment "api" (one template container), its ReplicaSet
// and a Pod whose "app" container was OOMKilled.
func oomBundle(t *testing.T, template domain.Container) (domain.Bundle, domain.Finding, time.Time) {
	t.Helper()
	b, now := fixture(t)
	ref := func(kind, name string) domain.ResourceRef {
		api := "apps/v1"
		if kind == "Pod" {
			api = "v1"
		}
		return domain.ResourceRef{Cluster: b.Cluster, APIVersion: api, Kind: kind, Namespace: b.Namespace, Name: name, UID: "uid-" + name, ResourceVersion: "1"}
	}
	deploy := domain.Observation{Ref: ref("Deployment", "api"), Desired: 1, Containers: []domain.Container{template}}
	rs := domain.Observation{Ref: ref("ReplicaSet", "api-7d9"), Owners: []domain.ResourceRef{ref("Deployment", "api")}}
	pod := domain.Observation{Ref: ref("Pod", "api-7d9-x"), Owners: []domain.ResourceRef{ref("ReplicaSet", "api-7d9")}, Containers: []domain.Container{
		{Name: "app", PreviousTermination: "OOMKilled", Restarts: 3},
		{Name: "init", IsInit: true, Terminated: "OOMKilled"},
	}}
	for _, o := range []domain.Observation{deploy, rs, pod} {
		b.Evidence = append(b.Evidence, evidence.New(o, b.CollectedAt))
	}
	return b, domain.Finding{ID: "f-oom", Analyzer: "pod.oom-killed", Resource: pod.Ref}, now
}

func TestSuggestMapsOOMKilledToMemoryOperation(t *testing.T) {
	cases := map[string]struct {
		template domain.Container
		want     string
	}{
		"limit set":    {domain.Container{Name: "app", MemoryLimit: "128Mi", MemoryRequest: "64Mi"}, "bump-memory-limit"},
		"request only": {domain.Container{Name: "app", MemoryRequest: "64Mi"}, "bump-memory-request"},
		"neither":      {domain.Container{Name: "app"}, ""},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			b, f, _ := oomBundle(t, c.template)
			got := Suggest(b, []domain.Finding{f, f})
			if c.want == "" {
				if len(got) != 0 {
					t.Fatalf("expected no suggestion, got %+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].Operation != c.want || got[0].Kind != "Deployment" || got[0].Name != "api" || got[0].ContainerName != "app" || len(got[0].FindingIDs) != 1 {
				t.Fatalf("unexpected suggestions: %+v", got)
			}
		})
	}
}

func TestSuggestDraftsTheSuggestedMemoryRequestPlan(t *testing.T) {
	b, f, now := oomBundle(t, domain.Container{Name: "app", MemoryRequest: "64Mi"})
	got := Suggest(b, []domain.Finding{f})
	if len(got) != 1 {
		t.Fatalf("unexpected suggestions: %+v", got)
	}
	if _, err := BuildBumpMemoryRequest(b, got[0].Kind, got[0].Name, got[0].ContainerName, now); err != nil {
		t.Fatal(err)
	}
}

func TestSuggestMapsHPAFindingsToRaiseHPAMax(t *testing.T) {
	b, now := fixture(t)
	b = withSyntheticHPA(t, b, "web", saturatedHPA(b, 4))
	hpa := b.Evidence[len(b.Evidence)-1].Observation.Ref
	findings := []domain.Finding{
		{ID: "f2", Analyzer: "hpa.scaling-limited", Resource: hpa},
		{ID: "f1", Analyzer: "hpa.at-ceiling-above-target", Resource: hpa},
		{ID: "f3", Analyzer: "pod.crash-loop", Resource: hpa},
	}
	got := Suggest(b, findings)
	if len(got) != 1 || got[0].Operation != "raise-hpa-max" || got[0].Kind != hpaKind || got[0].Name != "web" || len(got[0].FindingIDs) != 2 || got[0].FindingIDs[0] != "f1" {
		t.Fatalf("unexpected suggestions: %+v", got)
	}
	if _, err := BuildRaiseHPAMax(b, got[0].Name, now); err != nil {
		t.Fatal(err)
	}
}

func TestSuggestSkipsHPALimitedAtMinReplicas(t *testing.T) {
	b, _ := fixture(t)
	o := saturatedHPA(b, 4)
	o.HPACurrentReplicas, o.HPADesiredReplicas = 1, 1
	o.Conditions = []domain.Condition{{Type: "ScalingLimited", Status: "True", Reason: "TooFewReplicas"}}
	b = withSyntheticHPA(t, b, "web", o)
	hpa := b.Evidence[len(b.Evidence)-1].Observation.Ref
	if got := Suggest(b, []domain.Finding{{ID: "f", Analyzer: "hpa.scaling-limited", Resource: hpa}}); len(got) != 0 {
		t.Fatalf("expected no suggestion, got %+v", got)
	}
}
