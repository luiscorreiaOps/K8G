package kubernetes

import (
	"encoding/json"
	"math"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func pod(spec map[string]any) unstructured.Unstructured {
	return unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": "p", "namespace": "ns"},
		"spec":     spec,
		"status":   map[string]any{},
	}}
}

func TestNormalizeHPACollectsScaleTargetBoundsAndReplicaCounts(t *testing.T) {
	hpa := unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "autoscaling/v2", "kind": "HorizontalPodAutoscaler",
		"metadata": map[string]any{"name": "web", "namespace": "demo"},
		"spec": map[string]any{
			"scaleTargetRef": map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "name": "web"},
			"minReplicas":    int64(2), "maxReplicas": int64(8),
		},
		"status": map[string]any{"currentReplicas": int64(3), "desiredReplicas": int64(5)},
	}}

	got := Normalize(hpa, "cluster-a")
	if got.HPATargetRef == nil {
		t.Fatal("expected HPA target reference")
	}
	wantTarget := domain.ResourceRef{Cluster: "cluster-a", APIVersion: "apps/v1", Kind: "Deployment", Namespace: "demo", Name: "web"}
	if *got.HPATargetRef != wantTarget {
		t.Fatalf("unexpected HPA target: %+v", *got.HPATargetRef)
	}
	if !got.HPABoundsObserved || got.HPAMinReplicas != 2 || got.HPAMaxReplicas != 8 {
		t.Fatalf("unexpected HPA bounds: %+v", got)
	}
	if !got.HPAObservedReplicas || got.HPACurrentReplicas != 3 || got.HPADesiredReplicas != 5 {
		t.Fatalf("unexpected HPA replica observations: %+v", got)
	}
}

func TestNormalizeHPACollectsResourceMetricsPairingTargetAndCurrentByResourceName(t *testing.T) {
	hpa := unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "autoscaling/v2", "kind": "HorizontalPodAutoscaler",
		"metadata": map[string]any{"name": "web", "namespace": "demo"},
		"spec": map[string]any{
			"scaleTargetRef": map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "name": "web"},
			"minReplicas":    int64(2), "maxReplicas": int64(8),
			"metrics": []any{
				map[string]any{
					"type": "Resource",
					"resource": map[string]any{
						"name":   "cpu",
						"target": map[string]any{"type": "Utilization", "averageUtilization": int64(80)},
					},
				},
				// memory has no current value yet; it must still
				// appear, target only.
				map[string]any{
					"type": "Resource",
					"resource": map[string]any{
						"name":   "memory",
						"target": map[string]any{"type": "AverageValue", "averageValue": "512Mi"},
					},
				},
				// Pods-type metrics are out of scope and dropped.
				map[string]any{
					"type": "Pods",
					"pods": map[string]any{"metric": map[string]any{"name": "requests-per-second"}},
				},
			},
		},
		"status": map[string]any{
			"currentReplicas": int64(3), "desiredReplicas": int64(5),
			"currentMetrics": []any{
				map[string]any{
					"type":     "Resource",
					"resource": map[string]any{"name": "cpu", "current": map[string]any{"averageUtilization": int64(95)}},
				},
				// disk has no spec.metrics[] entry: current only.
				map[string]any{
					"type":     "Resource",
					"resource": map[string]any{"name": "disk", "current": map[string]any{"averageValue": "1Gi"}},
				},
			},
		},
	}}

	got := Normalize(hpa, "cluster-a")
	byResource := map[string]domain.HPAResourceMetric{}
	for _, hrm := range got.HPAResourceMetrics {
		byResource[hrm.Resource] = hrm
	}
	if len(byResource) != 3 {
		t.Fatalf("expected 3 resource metrics (cpu, memory, disk), got %+v", got.HPAResourceMetrics)
	}
	cpu := byResource["cpu"]
	if cpu.TargetType != "Utilization" || cpu.TargetAverageUtilization == nil || *cpu.TargetAverageUtilization != 80 {
		t.Fatalf("unexpected cpu target: %+v", cpu)
	}
	if cpu.CurrentAverageUtilization == nil || *cpu.CurrentAverageUtilization != 95 {
		t.Fatalf("unexpected cpu current: %+v", cpu)
	}
	mem := byResource["memory"]
	if mem.TargetAverageValue != "512Mi" || mem.CurrentAverageUtilization != nil || mem.CurrentAverageValue != "" {
		t.Fatalf("expected memory to be target-only: %+v", mem)
	}
	disk := byResource["disk"]
	if disk.CurrentAverageValue != "1Gi" || disk.TargetAverageUtilization != nil || disk.TargetAverageValue != "" {
		t.Fatalf("expected disk to be current-only: %+v", disk)
	}
}

func TestNormalizeHPAWithoutResourceMetricsLeavesSliceEmpty(t *testing.T) {
	hpa := unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "autoscaling/v2", "kind": "HorizontalPodAutoscaler",
		"metadata": map[string]any{"name": "web", "namespace": "demo"},
		"spec": map[string]any{
			"scaleTargetRef": map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "name": "web"},
		},
		"status": map[string]any{},
	}}

	got := Normalize(hpa, "cluster-a")
	if len(got.HPAResourceMetrics) != 0 {
		t.Fatalf("expected no resource metrics, got %+v", got.HPAResourceMetrics)
	}
}

// deployment builds a minimal Deployment whose pod template spec is podSpec.
func deployment(podSpec map[string]any) unstructured.Unstructured {
	return unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "apps/v1", "kind": "Deployment",
		"metadata": map[string]any{"name": "d", "namespace": "ns"},
		"spec":     map[string]any{"template": map[string]any{"spec": podSpec}},
		"status":   map[string]any{},
	}}
}

func TestEventCategory(t *testing.T) {
	cases := []struct{ message, want string }{
		{"Unauthorized to pull image", "registry-auth"},
		{"pull access denied for repo/image", "registry-auth"},
		{"manifest unknown", "image-not-found"},
		{"secret \"x\" not found", "not-found"},
		{`Failed to pull image "123.dkr.ecr.us-east-1.amazonaws.com/app:v9": rpc error: code = NotFound desc = failed to pull and unpack image "123.dkr.ecr.us-east-1.amazonaws.com/app:v9": failed to resolve reference "123.dkr.ecr.us-east-1.amazonaws.com/app:v9": 123.dkr.ecr.us-east-1.amazonaws.com/app:v9: not found`, "image-not-found"},
		{`Error: configmap "settings" not found`, "not-found"},
		{`Failed to schedule pod, incompatible with nodepool "ci", daemonset overhead={"cpu":"150m"}, did not tolerate taint (role=ci:NoSchedule); incompatible with nodepool "apps", incompatible requirements, label "teste/x" does not have known values`, "autoscaler-no-compatible-pool"},
		{`Failed to schedule pod, all available instance types exceed limits for nodepool: "ci"`, "autoscaler-limit"},
		{"dial tcp: i/o timeout", "transport-timeout"},
		{"dial tcp: lookup registry.example.com: no such host", "dns"},
		{"0/3 nodes are available: insufficient cpu", "insufficient-cpu"},
		{"0/1 nodes are available: 1 Too many pods. preemption: 0/1 nodes are available: 1 No preemption victims found for incoming pod.", "node-pod-capacity"},
		{"0/3 nodes are available: insufficient memory", "insufficient-memory"},
		{"waiting for first consumer to be created before binding, 1 unbound immediate PersistentVolumeClaims", "unbound-pvc"},
		{"untolerated taint {node.kubernetes.io/not-ready}", "taint"},
		{"MountVolume.SetUp failed for volume \"x\" : FailedMount", "mount"},
		{"Liveness probe failed: HTTP probe failed with statuscode: 500", "probe-failure"},
		{"Readiness probe failed: dial tcp 10.0.0.1:8080: connect: connection refused", "probe-failure"},
		{"Failed to schedule pod, all available instance types exceed limits for nodepool (NodePool=apps)", "autoscaler-limit"},
		{"pod didn't trigger scale-up: 1 max node group size reached", "autoscaler-limit"},
		{"something entirely unrelated happened", "unclassified"},
	}
	for _, c := range cases {
		if got := EventCategory(c.message); got != c.want {
			t.Errorf("EventCategory(%q) = %q, want %q", c.message, got, c.want)
		}
	}
}

func TestNormalizeRoleBindingExtractsRoleRef(t *testing.T) {
	rb := unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
		"metadata": map[string]any{"name": "rb", "namespace": "ns"},
		"roleRef":  map[string]any{"kind": "Role", "name": "reader", "apiGroup": "rbac.authorization.k8s.io"},
		"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "app", "namespace": "ns"}},
	}}
	o := Normalize(rb, "c1")
	if o.RoleRefKind != "Role" || o.RoleRefName != "reader" {
		t.Fatalf("expected RoleRefKind=Role RoleRefName=reader, got %q/%q", o.RoleRefKind, o.RoleRefName)
	}
	if len(o.Subjects) != 1 || o.Subjects[0] != (domain.Subject{Kind: "ServiceAccount", Name: "app", Namespace: "ns"}) {
		t.Fatalf("expected one ServiceAccount subject app/ns, got %+v", o.Subjects)
	}
}

func TestNormalizeRoleExtractsRules(t *testing.T) {
	r := unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
		"metadata": map[string]any{"name": "reader", "namespace": "ns"},
		"rules": []any{map[string]any{
			"apiGroups": []any{""}, "resources": []any{"pods"}, "verbs": []any{"get", "list"},
		}},
	}}
	o := Normalize(r, "c1")
	if len(o.Rules) != 1 {
		t.Fatalf("expected one rule, got %+v", o.Rules)
	}
	rule := o.Rules[0]
	if len(rule.APIGroups) != 1 || rule.APIGroups[0] != "" || len(rule.Resources) != 1 || rule.Resources[0] != "pods" || len(rule.Verbs) != 2 {
		t.Fatalf("unexpected rule contents: %+v", rule)
	}
}

func TestNormalizeClusterRoleBindingExtractsRoleRef(t *testing.T) {
	crb := unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
		"metadata": map[string]any{"name": "crb"},
		"roleRef":  map[string]any{"kind": "ClusterRole", "name": "view", "apiGroup": "rbac.authorization.k8s.io"},
	}}
	o := Normalize(crb, "c1")
	if o.RoleRefKind != "ClusterRole" || o.RoleRefName != "view" {
		t.Fatalf("expected RoleRefKind=ClusterRole RoleRefName=view, got %q/%q", o.RoleRefKind, o.RoleRefName)
	}
}

func TestNormalizePodExtractsServiceAccountName(t *testing.T) {
	o := Normalize(pod(map[string]any{"serviceAccountName": "app"}), "c1")
	if o.ServiceAccountName != "app" {
		t.Fatalf("expected ServiceAccountName=app, got %q", o.ServiceAccountName)
	}
}

func TestNormalizePodFlagsGracefulNodeShutdownWithoutKeepingTheMessage(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status map[string]any
		want   bool
	}{
		{"graceful node shutdown", map[string]any{"phase": "Failed", "reason": "Terminated", "message": "Pod was terminated in response to imminent node shutdown."}, true},
		{"other Terminated reason", map[string]any{"phase": "Failed", "reason": "Terminated", "message": "token=s3cr3t"}, false},
		{"eviction", map[string]any{"phase": "Failed", "reason": "Evicted", "message": "The node was low on resource: memory."}, false},
		{"running", map[string]any{"phase": "Running"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := pod(map[string]any{"nodeName": "gke-spot-1"})
			u.Object["status"] = tc.status
			o := Normalize(u, "c1")
			if o.TerminatedByNodeShutdown != tc.want {
				t.Fatalf("TerminatedByNodeShutdown = %v, want %v", o.TerminatedByNodeShutdown, tc.want)
			}
			raw, _ := json.Marshal(o)
			if strings.Contains(string(raw), "imminent") || strings.Contains(string(raw), "s3cr3t") {
				t.Fatalf("Pod status message leaked into the observation: %s", raw)
			}
		})
	}
}

func TestNormalizeFlagsHostNamespaceAccess(t *testing.T) {
	o := Normalize(pod(map[string]any{"hostNetwork": true}), "c1")
	if !o.RiskySecurityContext {
		t.Fatal("expected hostNetwork:true to set RiskySecurityContext")
	}
}

func TestNormalizeFlagsHostPathVolume(t *testing.T) {
	o := Normalize(pod(map[string]any{"volumes": []any{map[string]any{"name": "v", "hostPath": map[string]any{"path": "/"}}}}), "c1")
	if !o.RiskySecurityContext {
		t.Fatal("expected a hostPath volume to set RiskySecurityContext")
	}
}

func TestNormalizeFlagsPrivilegedContainer(t *testing.T) {
	o := Normalize(pod(map[string]any{"containers": []any{map[string]any{"name": "c", "securityContext": map[string]any{"privileged": true}}}}), "c1")
	if !o.RiskySecurityContext {
		t.Fatal("expected a privileged container to set RiskySecurityContext")
	}
}

func TestNormalizeFlagsDangerousCapability(t *testing.T) {
	o := Normalize(pod(map[string]any{"containers": []any{map[string]any{"name": "c", "securityContext": map[string]any{"capabilities": map[string]any{"add": []any{"NET_ADMIN"}}}}}}), "c1")
	if !o.RiskySecurityContext {
		t.Fatal("expected an added NET_ADMIN capability to set RiskySecurityContext")
	}
}

func TestNormalizeCollectsLivenessProbeSettingsByContainerName(t *testing.T) {
	u := unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": "p", "namespace": "ns"},
		"spec": map[string]any{
			"containers": []any{
				map[string]any{"name": "app", "livenessProbe": map[string]any{"failureThreshold": int64(1), "periodSeconds": int64(2), "initialDelaySeconds": int64(0)}},
				map[string]any{"name": "sidecar"},
			},
		},
		"status": map[string]any{
			"containerStatuses": []any{
				map[string]any{"name": "app", "restartCount": int64(9)},
				map[string]any{"name": "sidecar", "restartCount": int64(0)},
			},
		},
	}}
	o := Normalize(u, "c1")
	if len(o.Containers) != 2 {
		t.Fatalf("expected 2 containers, got %+v", o.Containers)
	}
	var app, sidecar *domain.Container
	for i := range o.Containers {
		switch o.Containers[i].Name {
		case "app":
			app = &o.Containers[i]
		case "sidecar":
			sidecar = &o.Containers[i]
		}
	}
	if app == nil || app.LivenessProbeFailureThreshold != 1 || app.LivenessProbePeriodSeconds != 2 {
		t.Fatalf("expected app's real liveness probe settings collected, got %+v", app)
	}
	if sidecar == nil || sidecar.LivenessProbeFailureThreshold != 0 || sidecar.LivenessProbePeriodSeconds != 0 {
		t.Fatalf("expected no probe settings for a container with no liveness probe configured, got %+v", sidecar)
	}
}

func TestNormalizeMarksInitContainerStatusesDistinctlyFromRegular(t *testing.T) {
	u := unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": "p", "namespace": "ns"},
		"spec": map[string]any{
			"initContainers": []any{map[string]any{"name": "setup"}},
			"containers":     []any{map[string]any{"name": "app"}},
		},
		"status": map[string]any{
			"initContainerStatuses": []any{map[string]any{"name": "setup", "restartCount": int64(2)}},
			"containerStatuses":     []any{map[string]any{"name": "app", "restartCount": int64(0)}},
		},
	}}
	o := Normalize(u, "c1")
	if len(o.Containers) != 2 {
		t.Fatalf("expected 2 containers, got %+v", o.Containers)
	}
	var setup, app *domain.Container
	for i := range o.Containers {
		switch o.Containers[i].Name {
		case "setup":
			setup = &o.Containers[i]
		case "app":
			app = &o.Containers[i]
		}
	}
	if setup == nil || !setup.IsInit {
		t.Fatalf("expected the init container status to be marked IsInit, got %+v", setup)
	}
	if app == nil || app.IsInit {
		t.Fatalf("expected the regular container status to NOT be marked IsInit, got %+v", app)
	}
}

func TestNormalizeCollectsPodPVCNamesAndPVCVolumeName(t *testing.T) {
	pod := unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": "p", "namespace": "ns"},
		"spec": map[string]any{
			"volumes": []any{
				map[string]any{"name": "data", "persistentVolumeClaim": map[string]any{"claimName": "data-pvc"}},
				map[string]any{"name": "cfg", "configMap": map[string]any{"name": "cfg"}},
			},
		},
	}}
	o := Normalize(pod, "c1")
	if len(o.PVCNames) != 1 || o.PVCNames[0] != "data-pvc" {
		t.Fatalf("expected PVCNames=[data-pvc], got %+v", o.PVCNames)
	}

	pvc := unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1", "kind": "PersistentVolumeClaim",
		"metadata": map[string]any{"name": "data-pvc", "namespace": "ns"},
		"spec":     map[string]any{"volumeName": "pv-1"},
	}}
	op := Normalize(pvc, "c1")
	if op.VolumeName != "pv-1" {
		t.Fatalf("expected VolumeName=pv-1, got %q", op.VolumeName)
	}
}

func TestNormalizeCollectsContainerResourceRequestsByName(t *testing.T) {
	u := unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": "p", "namespace": "ns"},
		"spec": map[string]any{
			"containers": []any{
				map[string]any{"name": "app", "resources": map[string]any{"requests": map[string]any{"cpu": "100m", "memory": "128Mi"}}},
				map[string]any{"name": "sidecar"},
			},
		},
		"status": map[string]any{
			"containerStatuses": []any{
				map[string]any{"name": "app", "restartCount": int64(0)},
				map[string]any{"name": "sidecar", "restartCount": int64(0)},
			},
		},
	}}
	o := Normalize(u, "c1")
	var app, sidecar *domain.Container
	for i := range o.Containers {
		switch o.Containers[i].Name {
		case "app":
			app = &o.Containers[i]
		case "sidecar":
			sidecar = &o.Containers[i]
		}
	}
	if app == nil || app.CPURequest != "100m" || app.MemoryRequest != "128Mi" {
		t.Fatalf("expected app's real resource requests collected, got %+v", app)
	}
	if sidecar == nil || sidecar.CPURequest != "" || sidecar.MemoryRequest != "" {
		t.Fatalf("expected no requests for a container with none configured, got %+v", sidecar)
	}
}

func TestNormalizeDoesNotFlagOrdinaryPod(t *testing.T) {
	o := Normalize(pod(map[string]any{"containers": []any{map[string]any{"name": "c"}}}), "c1")
	if o.RiskySecurityContext {
		t.Fatal("expected an ordinary Pod to not be flagged")
	}
}

// TestNormalizeFlagsRiskyDeploymentTemplate: a risky workload pod template
// must be flagged even before any Pod rolls out from it (for example, with 0
// replicas or a paused rollout).
func TestNormalizeFlagsRiskyDeploymentTemplate(t *testing.T) {
	cases := []struct {
		name string
		spec map[string]any
	}{
		{"hostNetwork", map[string]any{"hostNetwork": true}},
		{"hostPath volume", map[string]any{"volumes": []any{map[string]any{"name": "v", "hostPath": map[string]any{"path": "/"}}}}},
		{"privileged container", map[string]any{"containers": []any{map[string]any{"name": "c", "securityContext": map[string]any{"privileged": true}}}}},
		{"dangerous capability", map[string]any{"containers": []any{map[string]any{"name": "c", "securityContext": map[string]any{"capabilities": map[string]any{"add": []any{"SYS_ADMIN"}}}}}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := Normalize(deployment(c.spec), "c1")
			if !o.RiskySecurityContext {
				t.Fatalf("expected the Deployment's own template (%s) to set RiskySecurityContext", c.name)
			}
		})
	}
}

func TestNormalizeDoesNotFlagOrdinaryDeploymentTemplate(t *testing.T) {
	o := Normalize(deployment(map[string]any{"containers": []any{map[string]any{"name": "c"}}}), "c1")
	if o.RiskySecurityContext {
		t.Fatal("expected an ordinary Deployment template to not be flagged")
	}
}

func TestNormalizeVulnerabilityReportAttributesToItsOwnTargetViaLabels(t *testing.T) {
	report := unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "aquasecurity.github.io/v1alpha1", "kind": "VulnerabilityReport",
		"metadata": map[string]any{
			"name": "replicaset-checkout-abc123-app", "namespace": "demo",
			"labels": map[string]any{
				"trivy-operator.resource.kind":      "Deployment",
				"trivy-operator.resource.name":      "checkout",
				"trivy-operator.resource.namespace": "demo",
				"trivy-operator.container.name":     "app",
			},
		},
		"report": map[string]any{
			"summary": map[string]any{"criticalCount": int64(2), "highCount": int64(5), "mediumCount": int64(10), "lowCount": int64(20)},
		},
	}}
	o := Normalize(report, "cluster-hash")
	vs := o.VulnerabilitySummary
	if vs == nil {
		t.Fatal("expected a VulnerabilitySummary to be set")
	}
	if vs.Resource.Kind != "Deployment" || vs.Resource.Name != "checkout" || vs.Resource.Namespace != "demo" || vs.Resource.Cluster != "cluster-hash" {
		t.Fatalf("unexpected target resource: %+v", vs.Resource)
	}
	if vs.Container != "app" || vs.CriticalCount != 2 || vs.HighCount != 5 || vs.MediumCount != 10 || vs.LowCount != 20 {
		t.Fatalf("unexpected summary: %+v", vs)
	}
}

func TestNormalizeVulnerabilityReportWithoutTargetLabelsIsNotAttributed(t *testing.T) {
	report := unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "aquasecurity.github.io/v1alpha1", "kind": "VulnerabilityReport",
		"metadata": map[string]any{"name": "orphan-report", "namespace": "demo"},
		"report":   map[string]any{"summary": map[string]any{"criticalCount": int64(1)}},
	}}
	o := Normalize(report, "cluster-hash")
	if o.VulnerabilitySummary != nil {
		t.Fatalf("expected no attribution without trivy-operator.resource.* labels, got %+v", o.VulnerabilitySummary)
	}
}

func TestNormalizeHTTPRouteFlattensPerParentConditions(t *testing.T) {
	route := unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
		"metadata": map[string]any{"name": "checkout-route", "namespace": "demo"},
		"status": map[string]any{
			"parents": []any{
				map[string]any{
					"parentRef": map[string]any{"name": "main-gateway"},
					"conditions": []any{
						map[string]any{"type": "Accepted", "status": "True", "reason": "Accepted"},
						map[string]any{"type": "ResolvedRefs", "status": "False", "reason": "BackendNotFound"},
					},
				},
			},
		},
	}}
	o := Normalize(route, "cluster-hash")
	if len(o.Conditions) != 2 {
		t.Fatalf("expected both parent conditions flattened, got %+v", o.Conditions)
	}
	var sawResolvedRefsFalse bool
	for _, c := range o.Conditions {
		if c.Type == "ResolvedRefs" && c.Status == "False" && c.Reason == "BackendNotFound" {
			sawResolvedRefsFalse = true
		}
	}
	if !sawResolvedRefsFalse {
		t.Fatalf("expected the ResolvedRefs=False condition to be flattened, got %+v", o.Conditions)
	}
}

func TestNormalizeGRPCRouteFlattensPerParentConditions(t *testing.T) {
	route := unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1", "kind": "GRPCRoute",
		"metadata": map[string]any{"name": "checkout-grpc-route", "namespace": "demo"},
		"status": map[string]any{
			"parents": []any{
				map[string]any{
					"parentRef": map[string]any{"name": "main-gateway"},
					"conditions": []any{
						map[string]any{"type": "Accepted", "status": "False", "reason": "NoMatchingParent"},
					},
				},
			},
		},
	}}
	o := Normalize(route, "cluster-hash")
	var sawAcceptedFalse bool
	for _, c := range o.Conditions {
		if c.Type == "Accepted" && c.Status == "False" && c.Reason == "NoMatchingParent" {
			sawAcceptedFalse = true
		}
	}
	if !sawAcceptedFalse {
		t.Fatalf("expected the Accepted=False parent condition to be flattened, got %+v", o.Conditions)
	}
}

func TestNormalizeHTTPRouteCollectsParentAndBackendRefsDefaultingNamespaceAndKind(t *testing.T) {
	route := unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
		"metadata": map[string]any{"name": "checkout-route", "namespace": "demo"},
		"spec": map[string]any{
			"parentRefs": []any{
				map[string]any{"name": "main-gateway"},
				map[string]any{"name": "infra-gateway", "namespace": "infra"},
				map[string]any{"name": "not-a-gateway", "kind": "Service"},
			},
			"rules": []any{
				map[string]any{"backendRefs": []any{
					map[string]any{"name": "checkout-svc"},
					map[string]any{"name": "shared-svc", "namespace": "shared"},
					map[string]any{"name": "not-a-service", "kind": "ConfigMap"},
				}},
			},
		},
	}}
	o := Normalize(route, "cluster-hash")
	if len(o.RouteParentRefs) != 2 {
		t.Fatalf("expected exactly 2 Gateway parentRefs (non-Gateway kind skipped), got %+v", o.RouteParentRefs)
	}
	if o.RouteParentRefs[0] != (domain.ResourceRef{Cluster: "cluster-hash", Kind: "Gateway", Namespace: "demo", Name: "main-gateway"}) {
		t.Fatalf("expected first parentRef to default namespace to the Route's own, got %+v", o.RouteParentRefs[0])
	}
	if o.RouteParentRefs[1] != (domain.ResourceRef{Cluster: "cluster-hash", Kind: "Gateway", Namespace: "infra", Name: "infra-gateway"}) {
		t.Fatalf("expected second parentRef to keep its explicit cross-namespace ref, got %+v", o.RouteParentRefs[1])
	}
	if len(o.RouteBackendRefs) != 2 {
		t.Fatalf("expected exactly 2 Service backendRefs (non-Service kind skipped), got %+v", o.RouteBackendRefs)
	}
	if o.RouteBackendRefs[0] != (domain.ResourceRef{Cluster: "cluster-hash", Kind: "Service", Namespace: "demo", Name: "checkout-svc"}) {
		t.Fatalf("expected first backendRef to default namespace to the Route's own, got %+v", o.RouteBackendRefs[0])
	}
	if o.RouteBackendRefs[1] != (domain.ResourceRef{Cluster: "cluster-hash", Kind: "Service", Namespace: "shared", Name: "shared-svc"}) {
		t.Fatalf("expected second backendRef to keep its explicit cross-namespace ref, got %+v", o.RouteBackendRefs[1])
	}
}

func TestNormalizeGatewayClassUsesGenericTopLevelConditions(t *testing.T) {
	// GatewayClass relies on generic top-level status.conditions.
	gc := unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1", "kind": "GatewayClass",
		"metadata": map[string]any{"name": "example-gateway-class"},
		"status": map[string]any{
			"conditions": []any{
				map[string]any{"type": "Accepted", "status": "False", "reason": "InvalidParameters"},
			},
		},
	}}
	o := Normalize(gc, "cluster-hash")
	if len(o.Conditions) != 1 || o.Conditions[0].Type != "Accepted" || o.Conditions[0].Status != "False" {
		t.Fatalf("expected the generic top-level Conditions path to collect this, got %+v", o.Conditions)
	}
}

func TestNormalizePolicyReportFansOutResultsToTheirOwnTargetResources(t *testing.T) {
	report := unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "wgpolicyk8s.io/v1alpha2", "kind": "PolicyReport",
		"metadata": map[string]any{"name": "polr-ns-demo", "namespace": "demo"},
		"results": []any{
			map[string]any{
				"policy": "disallow-latest-tag", "rule": "require-image-tag", "result": "fail",
				"category": "Best Practices", "severity": "medium",
				"resources": []any{
					map[string]any{"apiVersion": "v1", "kind": "Pod", "namespace": "demo", "name": "checkout-abc", "uid": "u1"},
				},
			},
			map[string]any{
				"policy": "require-requests-limits", "rule": "check-resources", "result": "error",
				"resources": []any{
					map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "namespace": "demo", "name": "checkout", "uid": "u2"},
				},
			},
			map[string]any{
				"policy": "some-passing-policy", "rule": "n/a", "result": "pass",
				"resources": []any{
					map[string]any{"apiVersion": "v1", "kind": "Pod", "namespace": "demo", "name": "healthy-pod", "uid": "u3"},
				},
			},
			map[string]any{
				"policy": "cluster-wide-check", "result": "fail",
				"resources": []any{},
			},
		},
	}}
	o := Normalize(report, "cluster-hash")
	if len(o.PolicyResults) != 2 {
		t.Fatalf("expected 2 policy results (pass and resource-less excluded), got %d: %+v", len(o.PolicyResults), o.PolicyResults)
	}
	first := o.PolicyResults[0]
	if first.Policy != "disallow-latest-tag" || first.Rule != "require-image-tag" || first.Result != "fail" || first.Category != "Best Practices" || first.Severity != "medium" {
		t.Fatalf("unexpected first result: %+v", first)
	}
	if first.Resource.Kind != "Pod" || first.Resource.Name != "checkout-abc" || first.Resource.Namespace != "demo" || first.Resource.Cluster != "cluster-hash" {
		t.Fatalf("unexpected first result's target resource: %+v", first.Resource)
	}
	second := o.PolicyResults[1]
	if second.Policy != "require-requests-limits" || second.Result != "error" || second.Resource.Kind != "Deployment" {
		t.Fatalf("unexpected second result: %+v", second)
	}
}

// TestNormalizePolicyReportFallsBackToReportScope uses the Kyverno v1.20
// reports-controller shape: one report per resource, a report-level "scope",
// and results without per-result "resources".
func TestNormalizePolicyReportFallsBackToReportScope(t *testing.T) {
	report := unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "wgpolicyk8s.io/v1alpha2", "kind": "PolicyReport",
		"metadata": map[string]any{"name": "ad030776-bac5-474c-be6c-729a67c667d9", "namespace": "demo"},
		"scope": map[string]any{
			"apiVersion": "v1", "kind": "Pod", "namespace": "demo", "name": "checkout-5f474c8f75-tqhlp", "uid": "ad030776-bac5-474c-be6c-729a67c667d9",
		},
		"results": []any{
			map[string]any{
				"policy": "require-team-label", "rule": "validation", "result": "fail",
				"message": "label 'team' is required",
			},
		},
	}}
	o := Normalize(report, "cluster-hash")
	if len(o.PolicyResults) != 1 {
		t.Fatalf("expected 1 policy result via report-level scope fallback, got %d: %+v", len(o.PolicyResults), o.PolicyResults)
	}
	pr := o.PolicyResults[0]
	if pr.Policy != "require-team-label" || pr.Result != "fail" {
		t.Fatalf("unexpected result: %+v", pr)
	}
	if pr.Resource.Kind != "Pod" || pr.Resource.Name != "checkout-5f474c8f75-tqhlp" || pr.Resource.Namespace != "demo" {
		t.Fatalf("expected the result's target to come from the report-level scope, got %+v", pr.Resource)
	}
}

// TestNormalizeGatekeeperConstraintFansOutViolationsToTheirOwnTargets uses
// the Gatekeeper v3.17.1 audit shape (K8sRequiredLabels, enforcementAction
// "dryrun", 5 unlabeled Pods in "demo"). Constraints are matched by group
// because their Kinds are dynamic.
func TestNormalizeGatekeeperConstraintFansOutViolationsToTheirOwnTargets(t *testing.T) {
	constraint := unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "constraints.gatekeeper.sh/v1beta1", "kind": "K8sRequiredLabels",
		"metadata": map[string]any{"name": "require-team-label"},
		"spec": map[string]any{
			"enforcementAction": "dryrun",
			"match":             map[string]any{"kinds": []any{map[string]any{"apiGroups": []any{""}, "kinds": []any{"Pod"}}}, "namespaces": []any{"demo"}},
			"parameters":        map[string]any{"labels": []any{"team"}},
		},
		"status": map[string]any{
			"totalViolations": int64(5),
			"violations": []any{
				map[string]any{"enforcementAction": "dryrun", "group": "", "kind": "Pod", "message": "you must provide labels: {\"team\"}", "name": "pending", "namespace": "demo", "version": "v1"},
				map[string]any{"enforcementAction": "dryrun", "group": "", "kind": "Pod", "message": "you must provide labels: {\"team\"}", "name": "oom-test", "namespace": "demo", "version": "v1"},
				map[string]any{"enforcementAction": "dryrun", "group": "", "kind": "Pod", "message": "you must provide labels: {\"team\"}", "name": "image-pull", "namespace": "demo", "version": "v1"},
				map[string]any{"enforcementAction": "dryrun", "group": "", "kind": "Pod", "message": "you must provide labels: {\"team\"}", "name": "gk-violator", "namespace": "demo", "version": "v1"},
				map[string]any{"enforcementAction": "dryrun", "group": "", "kind": "Pod", "message": "you must provide labels: {\"team\"}", "name": "checkout-6bfd994b7d-fmhdc", "namespace": "demo", "version": "v1"},
			},
		},
	}}
	o := Normalize(constraint, "cluster-hash")
	if len(o.GatekeeperViolations) != 5 {
		t.Fatalf("expected 5 gatekeeper violations, got %d: %+v", len(o.GatekeeperViolations), o.GatekeeperViolations)
	}
	first := o.GatekeeperViolations[0]
	if first.ConstraintKind != "K8sRequiredLabels" || first.ConstraintName != "require-team-label" || first.EnforcementAction != "dryrun" {
		t.Fatalf("unexpected first violation's constraint identity: %+v", first)
	}
	if first.Resource.Kind != "Pod" || first.Resource.Name != "pending" || first.Resource.Namespace != "demo" || first.Resource.APIVersion != "v1" || first.Resource.Cluster != "cluster-hash" {
		t.Fatalf("unexpected first violation's target resource: %+v", first.Resource)
	}
	last := o.GatekeeperViolations[4]
	if last.Resource.Name != "checkout-6bfd994b7d-fmhdc" {
		t.Fatalf("unexpected last violation's target resource: %+v", last.Resource)
	}
	raw, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "you must provide labels") {
		t.Fatalf("free-form violation message must never be collected, got: %s", raw)
	}
}

// TestNormalizeGatekeeperConstraintViolationWithNonCoreGroupKeepsGroupPrefix:
// a non-core violation gets "group/version" (apps/v1), while core-group
// violations get the bare version without a leading slash.
func TestNormalizeGatekeeperConstraintViolationWithNonCoreGroupKeepsGroupPrefix(t *testing.T) {
	constraint := unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "constraints.gatekeeper.sh/v1beta1", "kind": "K8sRequiredLabels",
		"metadata": map[string]any{"name": "require-team-label"},
		"status": map[string]any{
			"violations": []any{
				map[string]any{"enforcementAction": "deny", "group": "apps", "kind": "Deployment", "name": "checkout", "namespace": "demo", "version": "v1"},
			},
		},
	}}
	o := Normalize(constraint, "cluster-hash")
	if len(o.GatekeeperViolations) != 1 {
		t.Fatalf("expected 1 violation, got %d", len(o.GatekeeperViolations))
	}
	v := o.GatekeeperViolations[0]
	if v.Resource.APIVersion != "apps/v1" || v.EnforcementAction != "deny" {
		t.Fatalf("expected apps/v1 and deny enforcement, got %+v", v)
	}
}

func networkPolicy(spec map[string]any) unstructured.Unstructured {
	return unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
		"metadata": map[string]any{"name": "np", "namespace": "ns"},
		"spec":     spec,
	}}
}

func TestNormalizeNetworkPolicyNoEgressRulesMeansDenyAll(t *testing.T) {
	o := Normalize(networkPolicy(map[string]any{"policyTypes": []any{"Egress"}}), "c1")
	if o.NetPolEgressRuleCount != 0 {
		t.Fatalf("expected 0 egress rules, got %d", o.NetPolEgressRuleCount)
	}
	if o.NetPolEgressMayAllowDNS {
		t.Fatalf("expected MayAllowDNS false with zero egress rules")
	}
	if len(o.NetPolPolicyTypes) != 1 || o.NetPolPolicyTypes[0] != "Egress" {
		t.Fatalf("expected policyTypes=[Egress], got %+v", o.NetPolPolicyTypes)
	}
}

func TestNormalizeNetworkPolicyRuleWithNoPortsAllowsDNS(t *testing.T) {
	o := Normalize(networkPolicy(map[string]any{
		"policyTypes": []any{"Egress"},
		"egress":      []any{map[string]any{"to": []any{map[string]any{"ipBlock": map[string]any{"cidr": "10.0.0.0/8"}}}}},
	}), "c1")
	if o.NetPolEgressRuleCount != 1 {
		t.Fatalf("expected 1 egress rule, got %d", o.NetPolEgressRuleCount)
	}
	if !o.NetPolEgressMayAllowDNS {
		t.Fatalf("expected MayAllowDNS true for a rule with no ports restriction")
	}
}

func TestNormalizeNetworkPolicyRuleWithOnlyHTTPSPortDoesNotAllowDNS(t *testing.T) {
	o := Normalize(networkPolicy(map[string]any{
		"policyTypes": []any{"Egress"},
		"egress":      []any{map[string]any{"ports": []any{map[string]any{"protocol": "TCP", "port": int64(443)}}}},
	}), "c1")
	if o.NetPolEgressRuleCount != 1 {
		t.Fatalf("expected 1 egress rule, got %d", o.NetPolEgressRuleCount)
	}
	if o.NetPolEgressMayAllowDNS {
		t.Fatalf("expected MayAllowDNS false when the only port allowed is 443")
	}
}

func TestNormalizeNetworkPolicyRuleWithPort53AllowsDNS(t *testing.T) {
	o := Normalize(networkPolicy(map[string]any{
		"policyTypes": []any{"Egress"},
		"egress": []any{map[string]any{"ports": []any{
			map[string]any{"protocol": "TCP", "port": int64(443)},
			map[string]any{"protocol": "UDP", "port": int64(53)},
		}}},
	}), "c1")
	if !o.NetPolEgressMayAllowDNS {
		t.Fatalf("expected MayAllowDNS true when one rule's ports include UDP 53")
	}
}

func coreDNSConfigMap(corefile string) unstructured.Unstructured {
	return unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1", "kind": "ConfigMap",
		"metadata": map[string]any{"name": "coredns", "namespace": "kube-system"},
		"data":     map[string]any{"Corefile": corefile},
	}}
}

func TestNormalizeConfigMapIgnoresNonCoreDNSConfigMaps(t *testing.T) {
	cm := unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1", "kind": "ConfigMap",
		"metadata": map[string]any{"name": "app-config", "namespace": "ns"},
		"data":     map[string]any{"Corefile": ".:53 {\n  forward . 127.0.0.1\n}"},
	}}
	o := Normalize(cm, "c1")
	if o.CoreDNSForwardTargets != nil {
		t.Fatalf("expected no CoreDNSForwardTargets for a non-coredns ConfigMap, got %v", o.CoreDNSForwardTargets)
	}
}

func TestNormalizeCoreDNSForwardTargetsExtractsUpstream(t *testing.T) {
	o := Normalize(coreDNSConfigMap(".:53 {\n  forward . /etc/resolv.conf\n  cache 30\n}"), "c1")
	want := []string{"/etc/resolv.conf"}
	if len(o.CoreDNSForwardTargets) != 1 || o.CoreDNSForwardTargets[0] != want[0] {
		t.Fatalf("unexpected forward targets: %v", o.CoreDNSForwardTargets)
	}
}

func TestNormalizeCoreDNSForwardTargetsCollectsMultipleTargetsAndStopsAtFlagBlock(t *testing.T) {
	o := Normalize(coreDNSConfigMap(".:53 {\n  forward . 10.0.0.1 10.0.0.2 {\n    max_fails 3\n  }\n}"), "c1")
	want := []string{"10.0.0.1", "10.0.0.2"}
	if len(o.CoreDNSForwardTargets) != 2 || o.CoreDNSForwardTargets[0] != want[0] || o.CoreDNSForwardTargets[1] != want[1] {
		t.Fatalf("unexpected forward targets: %v", o.CoreDNSForwardTargets)
	}
}

func TestNormalizeCoreDNSForwardTargetsDedupesAndSorts(t *testing.T) {
	o := Normalize(coreDNSConfigMap(".:53 {\n  forward . 10.0.0.2 10.0.0.1 10.0.0.2\n}"), "c1")
	want := []string{"10.0.0.1", "10.0.0.2"}
	if len(o.CoreDNSForwardTargets) != 2 || o.CoreDNSForwardTargets[0] != want[0] || o.CoreDNSForwardTargets[1] != want[1] {
		t.Fatalf("unexpected forward targets: %v", o.CoreDNSForwardTargets)
	}
}

func TestNormalizeCoreDNSForwardTargetsHandlesRepeatedForwardDirective(t *testing.T) {
	o := Normalize(coreDNSConfigMap(".:53 {\n  forward example.com 10.0.0.1\n  forward . 10.0.0.2\n}"), "c1")
	want := []string{"10.0.0.1", "10.0.0.2"}
	if len(o.CoreDNSForwardTargets) != 2 || o.CoreDNSForwardTargets[0] != want[0] || o.CoreDNSForwardTargets[1] != want[1] {
		t.Fatalf("unexpected forward targets for repeated directive: %v", o.CoreDNSForwardTargets)
	}
}

func TestNormalizeCoreDNSForwardTargetsEmptyCorefileYieldsNil(t *testing.T) {
	o := Normalize(coreDNSConfigMap(""), "c1")
	if o.CoreDNSForwardTargets != nil {
		t.Fatalf("expected nil forward targets for empty Corefile, got %v", o.CoreDNSForwardTargets)
	}
}

func TestNormalizeCoreDNSForwardTargetsMalformedCorefileYieldsNil(t *testing.T) {
	o := Normalize(coreDNSConfigMap(".:53 {\n  forward . 10.0.0.1\n"), "c1")
	if o.CoreDNSForwardTargets != nil {
		t.Fatalf("expected nil forward targets for malformed (unclosed brace) Corefile, got %v", o.CoreDNSForwardTargets)
	}
}

func TestNormalizeServiceCollectsClusterIP(t *testing.T) {
	svc := unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1", "kind": "Service",
		"metadata": map[string]any{"name": "kube-dns", "namespace": "kube-system"},
		"spec":     map[string]any{"clusterIP": "10.96.0.10"},
	}}
	o := Normalize(svc, "c1")
	if o.ServiceClusterIP != "10.96.0.10" {
		t.Fatalf("expected ServiceClusterIP 10.96.0.10, got %q", o.ServiceClusterIP)
	}
}

func dataplaneInsight(status map[string]any) unstructured.Unstructured {
	return unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kuma.io/v1alpha1", "kind": "DataplaneInsight",
		"metadata": map[string]any{"name": "web-1", "namespace": "demo"},
		"status":   status,
	}}
}

// TestNormalizeDataplaneInsightCollectsMTLSCertExpiration covers Kuma's
// status.mTLS.certificateExpirationTime (kumahq/kuma
// api/mesh/v1alpha1/dataplane_insight.proto).
func TestNormalizeDataplaneInsightCollectsMTLSCertExpiration(t *testing.T) {
	di := dataplaneInsight(map[string]any{
		"mTLS": map[string]any{"certificateExpirationTime": "2027-01-01T00:00:00Z", "lastCertificateRegeneration": "2026-12-31T00:00:00Z"},
	})
	o := Normalize(di, "c1")
	if o.KumaMTLSCertExpiration != "2027-01-01T00:00:00Z" {
		t.Fatalf("expected KumaMTLSCertExpiration 2027-01-01T00:00:00Z, got %q", o.KumaMTLSCertExpiration)
	}
	if o.KumaMTLSCertRegeneratedAt != "2026-12-31T00:00:00Z" {
		t.Fatalf("expected KumaMTLSCertRegeneratedAt 2026-12-31T00:00:00Z, got %q", o.KumaMTLSCertRegeneratedAt)
	}
}

// TestNormalizeDataplaneInsightCollectsLastSubscriptionDisconnectTime: only
// the last status.subscriptions[] entry, the current or most recent xDS
// connection, is read.
func TestNormalizeDataplaneInsightCollectsLastSubscriptionDisconnectTime(t *testing.T) {
	di := dataplaneInsight(map[string]any{
		"subscriptions": []any{
			map[string]any{"id": "sub-1", "connectTime": "2026-01-01T00:00:00Z", "disconnectTime": "2026-01-01T01:00:00Z"},
			map[string]any{"id": "sub-2", "connectTime": "2026-01-01T02:00:00Z", "disconnectTime": "2026-01-01T03:00:00Z"},
		},
	})
	o := Normalize(di, "c1")
	if o.KumaDataplaneDisconnectedAt != "2026-01-01T03:00:00Z" {
		t.Fatalf("expected KumaDataplaneDisconnectedAt from the last subscription only, got %q", o.KumaDataplaneDisconnectedAt)
	}
}

func TestNormalizeDataplaneInsightStillConnectedLeavesDisconnectedAtEmpty(t *testing.T) {
	di := dataplaneInsight(map[string]any{
		"subscriptions": []any{
			map[string]any{"id": "sub-1", "connectTime": "2026-01-01T00:00:00Z"},
		},
	})
	o := Normalize(di, "c1")
	if o.KumaDataplaneDisconnectedAt != "" {
		t.Fatalf("expected empty KumaDataplaneDisconnectedAt for a still-connected subscription, got %q", o.KumaDataplaneDisconnectedAt)
	}
}

// TestIngressALBActionBackendIsNotAService: an AWS Load Balancer Controller
// action backend (service.port.name "use-annotation" naming an
// alb.ingress.kubernetes.io/actions.<name> annotation) is not a Service.
func TestIngressALBActionBackendIsNotAService(t *testing.T) {
	u := unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "networking.k8s.io/v1", "kind": "Ingress",
		"metadata": map[string]any{"name": "vault", "namespace": "vault", "uid": "u1",
			"annotations": map[string]any{"alb.ingress.kubernetes.io/actions.block-metrics": `{"type":"fixed-response"}`}},
		"spec": map[string]any{
			"defaultBackend": map[string]any{"service": map[string]any{"name": "block-metrics", "port": map[string]any{"name": "use-annotation"}}},
			"rules": []any{map[string]any{"http": map[string]any{"paths": []any{
				map[string]any{"backend": map[string]any{"service": map[string]any{"name": "block-metrics", "port": map[string]any{"name": "use-annotation"}}}},
				map[string]any{"backend": map[string]any{"service": map[string]any{"name": "vault-active", "port": map[string]any{"number": int64(8200)}}}},
				// use-annotation without a matching annotation is still a
				// Service reference, so a misnamed backend is reported.
				map[string]any{"backend": map[string]any{"service": map[string]any{"name": "typo-action", "port": map[string]any{"name": "use-annotation"}}}},
			}}}},
		},
	}}
	o := Normalize(u, "c")
	want := []string{"typo-action", "vault-active"}
	if strings.Join(o.IngressBackendServices, ",") != strings.Join(want, ",") {
		t.Fatalf("IngressBackendServices = %v, want %v", o.IngressBackendServices, want)
	}
}

func TestNormalizeStorageClassBindingMode(t *testing.T) {
	sc := unstructured.Unstructured{Object: map[string]any{"apiVersion": "storage.k8s.io/v1", "kind": "StorageClass", "metadata": map[string]any{"name": "auto-ebs-sc"}, "volumeBindingMode": "WaitForFirstConsumer"}}
	if got := Normalize(sc, "c").VolumeBindingMode; got != "WaitForFirstConsumer" {
		t.Fatalf("VolumeBindingMode = %q", got)
	}
}

func TestNormalizeClusterPolicyReport(t *testing.T) {
	report := unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "wgpolicyk8s.io/v1alpha2", "kind": "ClusterPolicyReport",
		"metadata": map[string]any{"name": "cpol-ns-demo"},
		"scope":    map[string]any{"apiVersion": "v1", "kind": "Namespace", "name": "demo", "uid": "ns-uid"},
		"results": []any{
			map[string]any{"policy": "require-ns-labels", "rule": "owner", "result": "fail", "severity": "medium"},
			map[string]any{"policy": "other", "rule": "x", "result": "pass"},
		},
	}}
	o := Normalize(report, "c")
	if len(o.PolicyResults) != 1 {
		t.Fatalf("want one failing result, got %+v", o.PolicyResults)
	}
	if r := o.PolicyResults[0]; r.Resource.Kind != "Namespace" || r.Resource.Name != "demo" || r.Resource.Namespace != "" || r.Policy != "require-ns-labels" {
		t.Fatalf("unexpected result %+v", r)
	}
}

func TestNormalizeNetworkPolicyRules(t *testing.T) {
	np := unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
		"metadata": map[string]any{"name": "api", "namespace": "shop"},
		"spec": map[string]any{
			"podSelector": map[string]any{"matchLabels": map[string]any{"app": "api"}},
			"policyTypes": []any{"Ingress", "Egress"},
			"ingress": []any{map[string]any{
				"from": []any{
					map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "web"}}},
					map[string]any{"namespaceSelector": map[string]any{}, "podSelector": map[string]any{"matchExpressions": []any{map[string]any{"key": "tier", "operator": "Exists"}}}},
					map[string]any{"ipBlock": map[string]any{"cidr": "10.0.0.0/8"}},
				},
				"ports": []any{map[string]any{"port": int64(8000), "endPort": int64(8100)}, map[string]any{"protocol": "UDP", "port": "dns"}},
			}},
			"egress": []any{map[string]any{}},
		},
	}}
	o := Normalize(np, "c")
	if len(o.NetPolIngress) != 1 || len(o.NetPolEgress) != 1 || o.NetPolSelectorUnsupported {
		t.Fatalf("%+v", o)
	}
	rule := o.NetPolIngress[0]
	if len(rule.Peers) != 3 || !rule.Peers[0].HasPodSelector || rule.Peers[0].PodSelector[domain.Hash("app")] != domain.Hash("web") || rule.Peers[0].HasNamespaceSelector {
		t.Fatalf("peer 0: %+v", rule.Peers[0])
	}
	if p := rule.Peers[1]; !p.HasNamespaceSelector || len(p.NamespaceSelector) != 0 || !p.Unsupported {
		t.Fatalf("peer 1: %+v", p)
	}
	if !rule.Peers[2].IPBlock {
		t.Fatalf("peer 2: %+v", rule.Peers[2])
	}
	if p := rule.Ports; len(p) != 2 || p[0].Protocol != "TCP" || p[0].Port != "8000" || p[0].EndPort != 8100 || p[1].Protocol != "UDP" || p[1].Port != "dns" {
		t.Fatalf("ports: %+v", p)
	}
	if r := o.NetPolEgress[0]; len(r.Peers) != 0 || len(r.Ports) != 0 {
		t.Fatalf("allow-all egress rule: %+v", r)
	}
}

func TestClassifyEnforcement(t *testing.T) {
	cases := []struct {
		present  map[string][]string
		readable bool
		want     string
	}{
		{nil, false, "unknown"},
		{map[string][]string{"aws-node": {"--enable-network-policy=false"}}, true, "not-enforced"},
		{map[string][]string{"aws-node": {"--enable-network-policy=true"}}, true, "enforced"},
		{map[string][]string{"aws-node": {"--enable-network-policy=false"}, "calico-node": nil}, true, "enforced"},
		{map[string][]string{"cilium": nil}, true, "enforced"},
		{map[string][]string{}, true, "unknown"},
		{map[string][]string{"kindnet": {"image=docker.io/kindest/kindnetd:v20260820-69b56db7"}}, true, "enforced"},
		{map[string][]string{"kindnet": {"image=docker.io/kindest/kindnetd:v20230511-dc714da8"}}, true, "not-enforced"},
		{map[string][]string{"kindnet": {"image=registry.local/kindnet:latest"}}, true, "unknown"},
	}
	for _, c := range cases {
		if got := ClassifyEnforcement(c.present, c.readable); got.Status != c.want {
			t.Fatalf("%v: got %+v, want %s", c.present, got, c.want)
		}
	}
}

func TestNormalizeCiliumPolicies(t *testing.T) {
	cnp := unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy",
		"metadata": map[string]any{"name": "api", "namespace": "shop"},
		"spec": map[string]any{
			"endpointSelector": map[string]any{"matchLabels": map[string]any{"k8s:app": "api"}},
			"ingress": []any{
				map[string]any{
					"fromEndpoints": []any{
						map[string]any{"matchLabels": map[string]any{"app": "web"}},
						map[string]any{"matchLabels": map[string]any{"k8s:io.kubernetes.pod.namespace": "ops", "app": "probe"}},
					},
					"toPorts": []any{map[string]any{"ports": []any{map[string]any{"port": "8080", "protocol": "TCP"}}, "rules": map[string]any{"http": []any{}}}},
				},
				map[string]any{"fromEntities": []any{"world"}},
				map[string]any{},
				map[string]any{"fromCIDR": []any{"10.0.0.0/8"}},
			},
			"egressDeny":        []any{map[string]any{"toEntities": []any{"cluster"}, "toPorts": []any{map[string]any{"ports": []any{map[string]any{"port": "22"}}}}}},
			"enableDefaultDeny": map[string]any{"egress": false},
		},
	}}
	o := Normalize(cnp, "c")
	if o.NetPolSelectorUnsupported || o.Selector[domain.Hash("app")] != domain.Hash("api") {
		t.Fatalf("selector: %+v", o.Selector)
	}
	if len(o.NetPolPolicyTypes) != 2 || len(o.NetPolNoDefaultDeny) != 1 || o.NetPolNoDefaultDeny[0] != "Egress" {
		t.Fatalf("types %v noDefaultDeny %v", o.NetPolPolicyTypes, o.NetPolNoDefaultDeny)
	}
	// world-only and empty rules never match Pods; the CIDR rule is kept as
	// unevaluable.
	if len(o.NetPolIngress) != 2 || !o.NetPolIngress[1].Peers[0].IPBlock {
		t.Fatalf("ingress rules: %+v", o.NetPolIngress)
	}
	peers := o.NetPolIngress[0].Peers
	if peers[0].HasNamespaceSelector || !peers[1].HasNamespaceSelector || peers[1].PodSelector[domain.Hash(CiliumNamespaceLabel)] != domain.Hash("ops") {
		t.Fatalf("peers: %+v", peers)
	}
	if p := o.NetPolIngress[0].Ports; len(p) != 1 || p[0].Port != "8080" || p[0].Protocol != "TCP" {
		t.Fatalf("ports: %+v", p)
	}
	if d := o.NetPolEgressDeny; len(d) != 1 || !d[0].Peers[0].HasNamespaceSelector || d[0].Ports[0].Protocol != "ANY" {
		t.Fatalf("egressDeny: %+v", d)
	}
	host := unstructured.Unstructured{Object: map[string]any{"apiVersion": "cilium.io/v2", "kind": "CiliumClusterwideNetworkPolicy", "metadata": map[string]any{"name": "h"},
		"spec": map[string]any{"nodeSelector": map[string]any{}, "ingress": []any{map[string]any{}}}}}
	if o := Normalize(host, "c"); len(o.NetPolPolicyTypes) != 1 || o.NetPolPolicyTypes[0] != HostOnlyPolicyType {
		t.Fatalf("host policy: %+v", o.NetPolPolicyTypes)
	}
	multi := unstructured.Unstructured{Object: map[string]any{"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy", "metadata": map[string]any{"name": "m", "namespace": "shop"},
		"specs": []any{map[string]any{}, map[string]any{}}}}
	if !Normalize(multi, "c").NetPolSelectorUnsupported {
		t.Fatal("multiple specs must be unsupported")
	}
	svc := unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"name": "api", "namespace": "shop"},
		"spec": map[string]any{"selector": map[string]any{"app": "api"}, "ports": []any{map[string]any{"port": int64(80), "targetPort": "http"}, map[string]any{"port": int64(9000), "targetPort": int64(9001), "protocol": "UDP"}}}}}
	if p := Normalize(svc, "c").ServicePorts; len(p) != 2 || p[0].TargetPort != "http" || p[0].Protocol != "TCP" || p[1].TargetPort != "9001" || p[1].Protocol != "UDP" {
		t.Fatalf("service ports: %+v", p)
	}
	pod := unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "api-0", "namespace": "shop"},
		"spec": map[string]any{"containers": []any{map[string]any{"name": "c", "ports": []any{map[string]any{"name": "http", "containerPort": int64(8080)}}}}}}}
	if p := Normalize(pod, "c").PodPorts; len(p) != 1 || p[0].Name != "http" || p[0].Port != 8080 || p[0].Protocol != "TCP" {
		t.Fatalf("pod ports: %+v", p)
	}
}

func TestToInt32Saturates(t *testing.T) {
	for in, want := range map[int64]int32{5: 5, -3: -3, 1 << 40: math.MaxInt32, -(1 << 40): math.MinInt32} {
		if got := toInt32(in); got != want {
			t.Fatalf("toInt32(%d) = %d, want %d", in, got, want)
		}
	}
}

// TestNormalizeRevisionAndTemplateImageHash: the ReplicaSet/Deployment
// revision annotation is kept only as a positive integer, template images
// only as hashes, and no other annotation or the image text is collected.
func TestNormalizeRevisionAndTemplateImageHash(t *testing.T) {
	rs := func(revision string) unstructured.Unstructured {
		annotations := map[string]any{"kubectl.kubernetes.io/last-applied-configuration": "do-not-export"}
		if revision != "" {
			annotations["deployment.kubernetes.io/revision"] = revision
		}
		return unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "apps/v1", "kind": "ReplicaSet",
			"metadata": map[string]any{"name": "web-7d9", "namespace": "demo", "annotations": annotations},
			"spec": map[string]any{"template": map[string]any{"spec": map[string]any{"containers": []any{
				map[string]any{"name": "app", "image": "registry.example.invalid/private/web:v1.5.0", "env": []any{map[string]any{"name": "TOKEN", "value": "do-not-export"}}},
			}}}},
		}}
	}
	for revision, want := range map[string]string{"7": "7", "": "", "0": "", "07": "", "-1": "", "x": "", "99999999999999999999": ""} {
		if got := Normalize(rs(revision), "c").Revision; got != want {
			t.Errorf("revision %q: got %q, want %q", revision, got, want)
		}
	}
	got := Normalize(rs("7"), "c")
	if len(got.Containers) != 1 || got.Containers[0].ImageHash != domain.Hash("registry.example.invalid/private/web:v1.5.0") {
		t.Fatalf("expected the template image hash, got %+v", got.Containers)
	}
	raw, _ := json.Marshal(got)
	if strings.Contains(string(raw), "registry.example.invalid") || strings.Contains(string(raw), "do-not-export") {
		t.Fatalf("image text or annotations leaked: %s", raw)
	}
	p := Normalize(pod(map[string]any{"containers": []any{map[string]any{"name": "app", "image": "registry.example.invalid/web:v1"}}}), "c")
	if p.Revision != "" {
		t.Fatal("a Pod has no revision")
	}
	for _, c := range p.Containers {
		if c.ImageHash != "" {
			t.Fatal("Pod containers carry no image hash")
		}
	}
}

func TestEventTimeUsesLatestSeriesObservation(t *testing.T) {
	event := func(fields map[string]any) domain.Observation {
		obj := map[string]any{"apiVersion": "v1", "kind": "Event", "metadata": map[string]any{"name": "e", "namespace": "ns", "uid": "e"}, "reason": "FailedScheduling", "involvedObject": map[string]any{"kind": "Pod", "namespace": "ns", "name": "p", "uid": "p"}}
		for k, v := range fields {
			obj[k] = v
		}
		return Normalize(unstructured.Unstructured{Object: obj}, "c")
	}
	if got := event(map[string]any{"eventTime": "2026-12-01T10:00:00.000000Z", "series": map[string]any{"count": int64(9), "lastObservedTime": "2026-12-01T10:30:00.123456Z"}}).EventTime; got != "2026-12-01T10:30:00.123456Z" {
		t.Fatalf("a series Event is as recent as its last observation, got %q", got)
	}
	if got := event(map[string]any{"lastTimestamp": "2026-12-01T11:00:00Z", "series": map[string]any{"lastObservedTime": "2026-12-01T10:30:00Z"}}).EventTime; got != "2026-12-01T11:00:00Z" {
		t.Fatalf("an older series time never replaces a newer lastTimestamp, got %q", got)
	}
	if got := event(map[string]any{"lastTimestamp": "2026-12-01T11:00:00Z"}).EventTime; got != "2026-12-01T11:00:00Z" {
		t.Fatalf("got %q", got)
	}
}

// A Pod's ConfigMap and Secret sources are collected by name only, from
// volumes, projected volumes, envFrom and env valueFrom; no key or value.
func TestNormalizeCollectsPodConfigMapAndSecretNamesOnly(t *testing.T) {
	o := Normalize(pod(map[string]any{
		"volumes": []any{
			map[string]any{"name": "cfg", "configMap": map[string]any{"name": "app-config", "items": []any{map[string]any{"key": "secret-key-name", "path": "p"}}}},
			map[string]any{"name": "tls", "secret": map[string]any{"secretName": "app-tls"}},
			map[string]any{"name": "proj", "projected": map[string]any{"sources": []any{
				map[string]any{"configMap": map[string]any{"name": "shared-config"}},
				map[string]any{"secret": map[string]any{"name": "db-creds"}},
			}}},
		},
		"containers": []any{map[string]any{
			"name":    "app",
			"envFrom": []any{map[string]any{"configMapRef": map[string]any{"name": "app-config"}}, map[string]any{"secretRef": map[string]any{"name": "api-keys"}}},
			"env": []any{
				map[string]any{"name": "PASSWORD", "value": "hunter2"},
				map[string]any{"name": "DB", "valueFrom": map[string]any{"secretKeyRef": map[string]any{"name": "db-creds", "key": "password"}}},
			},
		}},
		"initContainers": []any{map[string]any{"name": "init", "env": []any{map[string]any{"name": "MODE", "valueFrom": map[string]any{"configMapKeyRef": map[string]any{"name": "init-config", "key": "mode"}}}}}},
	}), "c1")
	if strings.Join(o.ConfigMapNames, ",") != "app-config,init-config,shared-config" {
		t.Fatalf("ConfigMapNames = %v", o.ConfigMapNames)
	}
	if strings.Join(o.SecretNames, ",") != "api-keys,app-tls,db-creds" {
		t.Fatalf("SecretNames = %v", o.SecretNames)
	}
	raw, _ := json.Marshal(o)
	for _, leaked := range []string{"hunter2", "password", "secret-key-name", "PASSWORD"} {
		if strings.Contains(string(raw), leaked) {
			t.Fatalf("observation carries %q: %s", leaked, raw)
		}
	}
}

// TestAnUnreadEngineMakesNotEnforcedUnknown pins that "not-enforced" is
// claimed only when every engine DaemonSet was read: a forbidden one may be
// the one enforcing.
func TestAnUnreadEngineMakesNotEnforcedUnknown(t *testing.T) {
	notEnforced := ClassifyEnforcement(map[string][]string{"aws-node": {"--enable-network-policy=false"}}, true)
	if got := withUnread(notEnforced, []string{"kube-system/calico-node"}); got.Status != "unknown" || !strings.Contains(got.Source, "kube-system/calico-node could not be read") {
		t.Fatalf("unread engine: %+v", got)
	}
	if got := withUnread(notEnforced, nil); got.Status != "not-enforced" {
		t.Fatalf("every engine read: %+v", got)
	}
	enforced := ClassifyEnforcement(map[string][]string{"calico-node": nil}, true)
	if got := withUnread(enforced, []string{"kube-system/cilium"}); got.Status != "enforced" {
		t.Fatalf("an engine that was read enforces: %+v", got)
	}
}
