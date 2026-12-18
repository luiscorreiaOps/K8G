package kubernetes

import (
	"encoding/json"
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
				// memory target has no current counterpart yet (controller
				// hasn't reported one) -- must still appear, target-only.
				map[string]any{
					"type": "Resource",
					"resource": map[string]any{
						"name":   "memory",
						"target": map[string]any{"type": "AverageValue", "averageValue": "512Mi"},
					},
				},
				// Pods-type metric: deliberately out of scope, must be dropped.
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
				// disk has no spec.metrics[] counterpart -- current-only.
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

// deployment builds a minimal Deployment whose pod template's own spec
// is podSpec -- used to prove riskySecurityContext is also applied at
// "spec.template.spec", not only a bare Pod's "spec".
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
		{"dial tcp: i/o timeout", "transport-timeout"},
		{"dial tcp: lookup registry.example.com: no such host", "dns"},
		{"0/3 nodes are available: insufficient cpu", "insufficient-cpu"},
		{"0/3 nodes are available: insufficient memory", "insufficient-memory"},
		{"waiting for first consumer to be created before binding, 1 unbound immediate PersistentVolumeClaims", "unbound-pvc"},
		{"untolerated taint {node.kubernetes.io/not-ready}", "taint"},
		{"MountVolume.SetUp failed for volume \"x\" : FailedMount", "mount"},
		{"Liveness probe failed: HTTP probe failed with statuscode: 500", "probe-failure"},
		{"Readiness probe failed: dial tcp 10.0.0.1:8080: connect: connection refused", "probe-failure"},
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

// TestNormalizeFlagsRiskyDeploymentTemplate reproduces a real gap:
// riskySecurityContext was only ever applied to a bare Pod's own
// "spec", never to a Deployment/StatefulSet/DaemonSet's OWN pod
// template ("spec.template.spec") -- so editing a controller's template
// to add hostNetwork/privileged/a dangerous capability was invisible
// until a new, actually-risky Pod eventually rolled out, which might
// never happen at all (0 replicas, a paused or stuck rollout).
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
	// GatewayClass needs no dedicated Normalize case at all: its own
	// top-level status.conditions is already collected generically for
	// every Kind, the same path Node/Job/HPA already rely on.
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

// TestNormalizePolicyReportFallsBackToReportScope mirrors the real shape a
// live Kyverno v1.20 reports-controller actually emits (confirmed against
// kind-k8g-lab): one PolicyReport per scanned resource, a report-level
// top-level "scope" naming that resource, and results[] entries that carry
// no per-result "resources" field at all -- unlike the synthetic,
// spec-only "multi-resource report" shape the sibling test above covers.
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

// TestNormalizeGatekeeperConstraintFansOutViolationsToTheirOwnTargets mirrors
// the real shape a live OPA Gatekeeper v3.17.1 audit controller actually
// emits (confirmed against kind-k8g-lab: a real K8sRequiredLabels Constraint
// with enforcementAction "dryrun" matching Pods in namespace "demo", after a
// real audit run against 5 real unlabeled pods). Constraint Kind names are
// dynamic (one per installed ConstraintTemplate), so this is matched by
// Normalize's own constraints.gatekeeper.sh GROUP case, not a Kind switch.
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

// TestNormalizeGatekeeperConstraintViolationWithNonCoreGroupKeepsGroupPrefix
// confirms a violation against a non-core resource (e.g. "apps/v1"
// Deployment) correctly combines group+version, unlike the real captured
// core-API-group ("") Pod violations above which must NOT get a leading
// slash.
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
// real protojson shape (confirmed against kumahq/kuma's
// api/mesh/v1alpha1/dataplane_insight.proto): status.mTLS.
// certificateExpirationTime, directly analogous to cert-manager's own
// status.notAfter.
func TestNormalizeDataplaneInsightCollectsMTLSCertExpiration(t *testing.T) {
	di := dataplaneInsight(map[string]any{
		"mTLS": map[string]any{"certificateExpirationTime": "2027-01-01T00:00:00Z"},
	})
	o := Normalize(di, "c1")
	if o.KumaMTLSCertExpiration != "2027-01-01T00:00:00Z" {
		t.Fatalf("expected KumaMTLSCertExpiration 2027-01-01T00:00:00Z, got %q", o.KumaMTLSCertExpiration)
	}
}

// TestNormalizeDataplaneInsightCollectsLastSubscriptionDisconnectTime
// covers the append-only status.subscriptions[] list: only the LAST
// entry's own disconnectTime is read (the sidecar's current or most
// recent xDS subscription), never an earlier, already-superseded one.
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
