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
