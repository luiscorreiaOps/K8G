package kubernetes

import (
	"testing"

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

func TestNormalizeDoesNotFlagOrdinaryPod(t *testing.T) {
	o := Normalize(pod(map[string]any{"containers": []any{map[string]any{"name": "c"}}}), "c1")
	if o.RiskySecurityContext {
		t.Fatal("expected an ordinary Pod to not be flagged")
	}
}
