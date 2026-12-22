package analyzers

import (
	"sort"
	"strings"
	"testing"
	"time"

	collector "github.com/luiscorreiaOps/K8G/internal/collect/kubernetes"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func lifecycleNode(name, providerID string, labels map[string]any, taints []string, conditions ...map[string]any) map[string]any {
	ts := make([]any, 0, len(taints))
	for _, t := range taints {
		key, value, _ := strings.Cut(t, "=")
		ts = append(ts, map[string]any{"key": key, "value": value, "effect": "NoSchedule"})
	}
	conds := []any{map[string]any{"type": "Ready", "status": "True", "reason": "KubeletReady", "lastTransitionTime": "2026-12-01T00:00:00Z"}}
	for _, c := range conditions {
		conds = append(conds, c)
	}
	return map[string]any{
		"apiVersion": "v1", "kind": "Node",
		"metadata": map[string]any{"name": name, "uid": "uid-" + name, "labels": labels},
		"spec":     map[string]any{"providerID": providerID, "taints": ts},
		"status":   map[string]any{"conditions": conds},
	}
}

func lifecyclePod(name, nodeName string, status map[string]any) map[string]any {
	return map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": name, "namespace": "shop", "uid": "uid-" + name, "ownerReferences": []any{map[string]any{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "checkout-7d9f", "uid": "rs-uid"}}},
		"spec":     map[string]any{"nodeName": nodeName, "containers": []any{map[string]any{"name": "app", "image": "registry.example/checkout:1"}}},
		"status":   status,
	}
}

func lifecycleNodeEvent(reason, eventType, component, nodeName, message string) map[string]any {
	return map[string]any{
		"apiVersion": "v1", "kind": "Event",
		"metadata":       map[string]any{"name": nodeName + "." + strings.ToLower(reason), "namespace": "default"},
		"involvedObject": map[string]any{"kind": "Node", "name": nodeName, "uid": "uid-" + nodeName},
		"reason":         reason, "type": eventType, "message": message, "count": int64(1),
		"source":        map[string]any{"component": component},
		"lastTimestamp": "2026-12-20T10:00:00Z",
	}
}

func lifecycleBundle(objects ...map[string]any) domain.Bundle {
	b := domain.Bundle{Cluster: "c", Namespace: "*", CollectedAt: time.Now().UTC()}
	for _, obj := range objects {
		o := collector.Normalize(unstructured.Unstructured{Object: obj}, "c")
		b.Evidence = append(b.Evidence, domain.Evidence{ID: "ev-" + o.Ref.Kind + "-" + o.Ref.Name, Observation: o})
	}
	return b
}

type lifecycleWant struct {
	key, severity string
	explanation   []string
	next          string
}

func lifecycleFindings(b domain.Bundle) map[string]domain.Finding {
	got := map[string]domain.Finding{}
	for _, f := range Analyze(b).Findings {
		if f.Analyzer == "pod.node-disrupting" || f.Analyzer == "node.interruption" {
			got[f.Analyzer+"/"+f.Resource.Kind+"/"+f.Resource.Name] = f
		}
	}
	return got
}

func TestNodeLifecycleSignalsGKEAndAKS(t *testing.T) {
	gkeSpot := map[string]any{"cloud.google.com/gke-spot": "true", "cloud.google.com/gke-provisioning": "spot", "cloud.google.com/gke-nodepool": "spot-pool"}
	aksSpot := map[string]any{"kubernetes.azure.com/scalesetpriority": "spot", "kubernetes.azure.com/agentpool": "spotpool"}
	const gceID = "gce://shop-prod/europe-west1-b/gke-shop-spot-pool-1a2b3c4d-x7k2"
	const azureID = "azure:///subscriptions/0000/resourceGroups/mc_shop/providers/Microsoft.Compute/virtualMachineScaleSets/aks-spotpool-12345678-vmss/virtualMachines/0"
	running := map[string]any{"phase": "Running"}

	for _, tc := range []struct {
		name    string
		objects []map[string]any
		want    []lifecycleWant
	}{
		{
			name: "GKE Spot preemption taints the Node",
			objects: []map[string]any{
				lifecycleNode("gke-shop-spot-pool-1a2b3c4d-x7k2", gceID, gkeSpot, []string{"cloud.google.com/gke-spot=true", "cloud.google.com/impending-node-termination"}),
				lifecyclePod("checkout-1", "gke-shop-spot-pool-1a2b3c4d-x7k2", running),
			},
			want: []lifecycleWant{{key: "pod.node-disrupting/Pod/checkout-1", severity: "warning", explanation: []string{"GKE impending node termination, taint cloud.google.com/impending-node-termination"}, next: "maintenance windows"}},
		},
		{
			name: "GKE graceful node shutdown leaves a Failed Pod",
			objects: []map[string]any{
				lifecyclePod("checkout-2", "gke-shop-spot-pool-1a2b3c4d-x7k2", map[string]any{"phase": "Failed", "reason": "Terminated", "message": "Pod was terminated in response to imminent node shutdown."}),
			},
			want: []lifecycleWant{{key: "pod.node-disrupting/Pod/checkout-2", severity: "warning", explanation: []string{"graceful node shutdown on Node gke-shop-spot-pool-1a2b3c4d-x7k2", "Spot or preemptible"}, next: "shutdown grace period"}},
		},
		{
			name: "GKE host maintenance in progress",
			objects: []map[string]any{
				lifecycleNode("gke-shop-gpu-pool-9f8e-abcd", gceID, map[string]any{"cloud.google.com/active-node-maintenance": "ONGOING"}, nil),
				lifecyclePod("trainer-0", "gke-shop-gpu-pool-9f8e-abcd", running),
			},
			want: []lifecycleWant{{key: "pod.node-disrupting/Pod/trainer-0", severity: "warning", explanation: []string{"GKE host maintenance, label cloud.google.com/active-node-maintenance=ONGOING"}, next: "maintenance windows"}},
		},
		{
			name: "GKE host maintenance scheduled",
			objects: []map[string]any{
				lifecycleNode("gke-shop-gpu-pool-9f8e-efgh", gceID, map[string]any{"cloud.google.com/scheduled-maintenance-time": "1766656800"}, nil),
				lifecyclePod("trainer-1", "gke-shop-gpu-pool-9f8e-efgh", running),
			},
			want: []lifecycleWant{{key: "node.interruption/Node/gke-shop-gpu-pool-9f8e-efgh", severity: "info", explanation: []string{"pending GKE host maintenance"}, next: "maintenance windows"}},
		},
		{
			name: "AKS Spot preemption scheduled event",
			objects: []map[string]any{
				lifecycleNode("aks-spotpool-12345678-vmss000000", azureID, aksSpot, []string{"kubernetes.azure.com/scalesetpriority=spot"}),
				lifecycleNodeEvent("PreemptScheduled", "Warning", "custom-plugin-monitor", "aks-spotpool-12345678-vmss000000", "VM is scheduled for Preempt"),
			},
			want: []lifecycleWant{{key: "node.interruption/Node/aks-spotpool-12345678-vmss000000", severity: "warning", explanation: []string{"Azure Spot eviction scheduled", "event PreemptScheduled at 2026-12-20T10:00:00Z", "AKS node auto-drain cordons and drains it"}, next: "kubernetes.azure.com/scalesetpriority=spot"}},
		},
		{
			name: "AKS node auto-drain taints the Node",
			objects: []map[string]any{
				lifecycleNode("aks-spotpool-12345678-vmss000001", azureID, aksSpot, []string{"kubernetes.azure.com/scalesetpriority=spot", "remediator.kubernetes.azure.com/unschedulable"}),
				lifecyclePod("checkout-3", "aks-spotpool-12345678-vmss000001", running),
			},
			want: []lifecycleWant{{key: "pod.node-disrupting/Pod/checkout-3", severity: "warning", explanation: []string{"AKS node auto-drain for an Azure scheduled event, taint remediator.kubernetes.azure.com/unschedulable"}, next: "planned maintenance"}},
		},
		{
			name:    "AKS redeploy scheduled event",
			objects: []map[string]any{lifecycleNodeEvent("RedeployScheduled", "Warning", "custom-plugin-monitor", "aks-nodepool1-12345678-vmss000002", "VM is scheduled for Redeploy")},
			want:    []lifecycleWant{{key: "node.interruption/Node/aks-nodepool1-12345678-vmss000002", severity: "warning", explanation: []string{"Redeploy scheduled event", "evicted and rescheduled"}, next: "planned maintenance"}},
		},
		{
			name:    "AKS terminate scheduled event",
			objects: []map[string]any{lifecycleNodeEvent("TerminateScheduled", "Warning", "custom-plugin-monitor", "aks-nodepool1-12345678-vmss000003", "VM is scheduled for Terminate")},
			want:    []lifecycleWant{{key: "node.interruption/Node/aks-nodepool1-12345678-vmss000003", severity: "warning", explanation: []string{"scheduled VM deletion", "terminate notifications"}, next: "planned maintenance"}},
		},
		{
			name:    "AKS reboot scheduled event is not drained",
			objects: []map[string]any{lifecycleNodeEvent("RebootScheduled", "Warning", "custom-plugin-monitor", "aks-nodepool1-12345678-vmss000004", "VM is scheduled for Reboot")},
			want:    []lifecycleWant{{key: "node.interruption/Node/aks-nodepool1-12345678-vmss000004", severity: "warning", explanation: []string{"scheduled VM reboot", "AKS does not drain it"}, next: "planned maintenance"}},
		},
		{
			name:    "AKS freeze scheduled event is informational",
			objects: []map[string]any{lifecycleNodeEvent("FreezeScheduled", "Warning", "custom-plugin-monitor", "aks-nodepool1-12345678-vmss000005", "VM is scheduled for Freeze")},
			want:    []lifecycleWant{{key: "node.interruption/Node/aks-nodepool1-12345678-vmss000005", severity: "info", explanation: []string{"freeze of a few seconds", "not evicted"}, next: "planned maintenance"}},
		},
		{
			name: "AKS VMEventScheduled node condition",
			objects: []map[string]any{
				lifecycleNode("aks-nodepool1-12345678-vmss000006", azureID, nil, nil, map[string]any{"type": "VMEventScheduled", "status": "True", "reason": "VMEventScheduled", "lastTransitionTime": "2026-12-20T09:58:00Z"}),
			},
			want: []lifecycleWant{{key: "node.interruption/Node/aks-nodepool1-12345678-vmss000006", severity: "warning", explanation: []string{"VMEventScheduled=True since 2026-12-20T09:58:00Z"}, next: "planned maintenance"}},
		},
		{
			name:    "AKS node auto-repair",
			objects: []map[string]any{lifecycleNodeEvent("NodeRebootStart", "Normal", "aks-auto-repair", "aks-nodepool1-12345678-vmss000007", "Node auto-repair is initiating a reboot action due to NotReady status persisting for more than five minutes.")},
			want:    []lifecycleWant{{key: "node.interruption/Node/aks-nodepool1-12345678-vmss000007", severity: "warning", explanation: []string{"AKS node auto-repair reboot"}, next: "NotReady"}},
		},
		{
			name:    "AKS node auto-repair failure",
			objects: []map[string]any{lifecycleNodeEvent("NodeReimageError", "Warning", "aks-auto-repair", "aks-nodepool1-12345678-vmss000008", "Node auto-repair reimage action failed due to an operation failure. See error details here: OperationNotAllowed")},
			want:    []lifecycleWant{{key: "node.interruption/Node/aks-nodepool1-12345678-vmss000008", severity: "warning", explanation: []string{"reimage failed"}, next: "NotReady"}},
		},
		{
			name:    "AKS node pool upgrade drain",
			objects: []map[string]any{lifecycleNodeEvent("Drain", "Normal", "aks-node-upgrade", "aks-nodepool1-12345678-vmss000009", "Draining node: [aks-nodepool1-12345678-vmss000009]")},
			want:    []lifecycleWant{{key: "node.interruption/Node/aks-nodepool1-12345678-vmss000009", severity: "warning", explanation: []string{"node drain (AKS node pool upgrade)"}, next: "max surge"}},
		},
		{
			name:    "Cluster Autoscaler scale-down on GKE or AKS",
			objects: []map[string]any{lifecycleNodeEvent("ScaleDown", "Normal", "cluster-autoscaler", "gke-shop-default-pool-5e6f-zz9q", "marking the node as toBeDeleted/unschedulable")},
			want:    []lifecycleWant{{key: "node.interruption/Node/gke-shop-default-pool-5e6f-zz9q", severity: "warning", explanation: []string{"Cluster Autoscaler scale-down"}, next: "safe-to-evict"}},
		},
		{
			name: "quiet signals produce no finding",
			objects: []map[string]any{
				lifecycleNode("aks-spotpool-12345678-vmss00000a", azureID, aksSpot, []string{"kubernetes.azure.com/scalesetpriority=spot"}, map[string]any{"type": "VMEventScheduled", "status": "False", "reason": "NoVMEventScheduled"}),
				lifecycleNode("gke-shop-spot-pool-1a2b3c4d-y8m3", gceID, map[string]any{"cloud.google.com/gke-spot": "true", "cloud.google.com/active-node-maintenance": "DONE"}, []string{"cloud.google.com/gke-spot=true"}),
				lifecyclePod("checkout-4", "aks-spotpool-12345678-vmss00000a", running),
				lifecyclePod("checkout-5", "gke-shop-spot-pool-1a2b3c4d-y8m3", running),
				lifecyclePod("evicted", "aks-spotpool-12345678-vmss00000a", map[string]any{"phase": "Failed", "reason": "Evicted", "message": "The node was low on resource: memory."}),
				lifecycleNodeEvent("Surge", "Normal", "aks-node-upgrade", "aks-nodepool1-12345678-vmss00000b", "Created a surge node [aks-nodepool1-12345678-vmss00000b nodepool1] for agentpool nodepool1"),
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := lifecycleFindings(lifecycleBundle(tc.objects...))
			if len(got) != len(tc.want) {
				keys := make([]string, 0, len(got))
				for k := range got {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				t.Fatalf("want %d findings, got %v", len(tc.want), keys)
			}
			for _, w := range tc.want {
				f, ok := got[w.key]
				if !ok {
					t.Fatalf("missing %s in %v", w.key, got)
				}
				if f.Severity != w.severity {
					t.Errorf("%s severity = %s, want %s", w.key, f.Severity, w.severity)
				}
				for _, s := range w.explanation {
					if !strings.Contains(f.Explanation, s) {
						t.Errorf("%s explanation %q lacks %q", w.key, f.Explanation, s)
					}
				}
				if len(f.NextSteps) != 1 || !strings.Contains(f.NextSteps[0], w.next) {
					t.Errorf("%s next steps %q lack %q", w.key, f.NextSteps, w.next)
				}
				if len(f.EvidenceRefs) == 0 || f.Confidence != "high" {
					t.Errorf("%s lacks evidence: %+v", w.key, f)
				}
			}
		})
	}
}

func TestNodeLifecyclePodOnDisruptingNodeLinksNodeEvidence(t *testing.T) {
	got := lifecycleFindings(lifecycleBundle(
		lifecycleNode("aks-spotpool-12345678-vmss000001", "azure:///x", nil, []string{"remediator.kubernetes.azure.com/unschedulable"}),
		lifecyclePod("checkout-3", "aks-spotpool-12345678-vmss000001", map[string]any{"phase": "Running"}),
		lifecyclePod("checkout-6", "aks-spotpool-12345678-vmss000001", map[string]any{"phase": "Failed", "reason": "Terminated", "message": "Pod was terminated in response to imminent node shutdown."}),
	))
	for _, name := range []string{"checkout-3", "checkout-6"} {
		f := got["pod.node-disrupting/Pod/"+name]
		if len(f.EvidenceRefs) != 2 || f.EvidenceRefs[0] != "ev-Node-aks-spotpool-12345678-vmss000001" {
			t.Fatalf("%s should cite the Pod and its Node: %+v", name, f.EvidenceRefs)
		}
	}
}

// The AWS signals predate GKE and AKS support; their wording, and with it the
// finding IDs, must not change.
func TestNodeLifecycleEKSWordingUnchanged(t *testing.T) {
	claim := domain.ResourceRef{Cluster: "c", APIVersion: "karpenter.sh/v1", Kind: "NodeClaim", Name: "spot-abc"}
	b := domain.Bundle{Cluster: "c", Namespace: "demo", CollectedAt: time.Now().UTC(), Evidence: []domain.Evidence{
		{ID: "node-a", Observation: domain.Observation{Ref: domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Node", Name: "ip-10-0-1-1"}, NodeTaints: []string{"aws-node-termination-handler/spot-itn"}}},
		{ID: "pod-a", Observation: domain.Observation{Ref: domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Pod", Namespace: "demo", Name: "api-1"}, Node: "ip-10-0-1-1", Phase: "Running"}},
		{ID: "ev-a", Observation: domain.Observation{Ref: domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Event", Namespace: "demo", Name: "spot.1"}, EventReason: "SpotInterrupted", EventTime: "2026-01-01T00:00:00Z", Regarding: &claim}},
		{ID: "ev-b", Observation: domain.Observation{Ref: domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Event", Namespace: "demo", Name: "asg.1"}, EventReason: "ASGLifecycle", EventTime: "2026-01-01T00:01:00Z", Regarding: &domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Node", Name: "ip-10-0-1-2"}}},
	}}
	got := lifecycleFindings(b)
	want := map[string][2]string{
		"pod.node-disrupting/Pod/api-1": {"Pod runs on Node ip-10-0-1-1, which is being removed or drained (Spot interruption notice, taint aws-node-termination-handler/spot-itn); the Pod will be evicted and rescheduled.",
			"Make sure the owning workload has spare replicas and a PodDisruptionBudget that allows the eviction, and check the autoscaler or interruption handler for why the Node is leaving."},
		"node.interruption/NodeClaim/spot-abc": {"NodeClaim spot-abc: Spot capacity interruption notice (event SpotInterrupted at 2026-01-01T00:00:00Z). Pods on it are evicted and rescheduled.",
			"Correlate the event time with Pod restarts and failed requests; for Spot capacity, spread replicas across capacity types and zones and keep PodDisruptionBudgets realistic."},
		"node.interruption/Node/ip-10-0-1-2": {"Node ip-10-0-1-2: an Auto Scaling group termination lifecycle hook (event ASGLifecycle at 2026-01-01T00:01:00Z). Pods on it are evicted and rescheduled.",
			"Correlate the event time with Pod restarts and failed requests; for Spot capacity, spread replicas across capacity types and zones and keep PodDisruptionBudgets realistic."},
	}
	if len(got) != len(want) {
		t.Fatalf("want %d findings, got %v", len(want), got)
	}
	for key, w := range want {
		f := got[key]
		if f.Severity != "warning" || f.Explanation != w[0] || len(f.NextSteps) != 1 || f.NextSteps[0] != w[1] {
			t.Errorf("%s changed: %q / %q (%s)", key, f.Explanation, f.NextSteps, f.Severity)
		}
	}
}
