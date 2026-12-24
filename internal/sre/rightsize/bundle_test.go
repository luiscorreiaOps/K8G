package rightsize

import (
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

func TestWorkloadsFromBundle(t *testing.T) {
	ref := func(kind, name string) domain.ResourceRef {
		return domain.ResourceRef{Kind: kind, Namespace: "shop", Name: name}
	}
	util := int64(70)
	ev := func(o domain.Observation) domain.Evidence { return domain.Evidence{Observation: o} }
	b := domain.Bundle{Cluster: "c1", Evidence: []domain.Evidence{
		ev(domain.Observation{Ref: ref("Deployment", "web"), Desired: 3, Labels: map[string]string{domain.Hash("app"): domain.Hash("web")},
			Containers: []domain.Container{{Name: "app", CPURequest: "250m", MemoryRequest: "256Mi", MemoryLimit: "512Mi"}, {Name: "init", IsInit: true}, {Name: "bad", CPURequest: "lots"}}}),
		ev(domain.Observation{Ref: ref("ReplicaSet", "web-6d4cf56db6"), Owners: []domain.ResourceRef{ref("Deployment", "web")}}),
		ev(domain.Observation{Ref: ref("Pod", "web-6d4cf56db6-abcde"), Owners: []domain.ResourceRef{ref("ReplicaSet", "web-6d4cf56db6")},
			Containers: []domain.Container{{Name: "app", Restarts: 4, PreviousTermination: "OOMKilled"}}}),
		ev(domain.Observation{Ref: ref("StatefulSet", "db"), Desired: 1}),
		ev(domain.Observation{Ref: ref("HorizontalPodAutoscaler", "web"), HPATargetRef: &domain.ResourceRef{Kind: "Deployment", Name: "web"}, HPAMinReplicas: 2, HPAMaxReplicas: 10,
			HPAResourceMetrics: []domain.HPAResourceMetric{{Resource: "cpu", TargetAverageUtilization: &util}}}),
	}}
	ws := WorkloadsFromBundle(b)
	if len(ws) != 2 || ws[0].Kind != KindDeployment || ws[1].Kind != KindStatefulSet {
		t.Fatalf("workloads %+v", ws)
	}
	web := ws[0]
	if len(web.Containers) != 2 || *web.Containers[0].Requests.CPU != 0.25 || *web.Containers[0].Limits.Memory != 512*mib || web.Containers[1].Requests.CPU != nil {
		t.Fatalf("containers %+v", web.Containers)
	}
	if web.HPA == nil || web.HPA.MaxReplicas != 10 || *web.HPA.TargetCPUUtilization != 70 || *web.Replicas != 3 {
		t.Fatalf("hpa %+v", web.HPA)
	}
	if len(web.Pods) != 1 || web.Pods[0].Containers[0].LastTermination != "OOMKilled" {
		t.Fatalf("pods %+v", web.Pods)
	}
	r := Analyze(web, nil, scope())
	if c := r.Containers[0]; c.OOM.Kills != 1 || c.OOM.Source != "snapshot" || c.Restarts != 4 || r.Risk.Level != High {
		t.Fatalf("snapshot facts %+v risk %+v", c.OOM, r.Risk)
	}
	sel, _ := ParseSelector("app=web")
	if !sel.Matches(web.Labels) || sel.Matches(ws[1].Labels) {
		t.Fatal("selector")
	}
}
