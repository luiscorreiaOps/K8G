package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"

	collector "github.com/luiscorreiaOps/K8G/internal/collect/kubernetes"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

func rbacTestBundle(namespace string) domain.Bundle {
	b := domain.Bundle{Namespace: namespace, Evidence: []domain.Evidence{
		{ID: "role", Observation: domain.Observation{Ref: domain.ResourceRef{Kind: "Role", Namespace: "dev", Name: "reader"}, Rules: []domain.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}}}}},
		{ID: "rb", Observation: domain.Observation{Ref: domain.ResourceRef{Kind: "RoleBinding", Namespace: "dev", Name: "rb"}, RoleRefKind: "Role", RoleRefName: "reader", Subjects: []domain.Subject{{Kind: "ServiceAccount", Name: "app", Namespace: "dev"}}}},
	}}
	for _, gvr := range append(append([]schema.GroupVersionResource{}, collector.Resources...), collector.ClusterScopedResources...) {
		switch gvr.Resource {
		case "roles", "rolebindings", "clusterroles", "clusterrolebindings":
			b.Coverage = append(b.Coverage, domain.Coverage{Resource: gvr.String(), Namespace: namespace, Status: "complete"})
		}
	}
	return b
}

// TestRBACCanIUsesGlobalNamespace: the check must use the global
// -n/--namespace, the same namespace collection was scoped to.
func TestRBACCanIUsesGlobalNamespace(t *testing.T) {
	ns := "dev"
	var collected bool
	collect := func(context.Context) (domain.Bundle, error) { collected = true; return rbacTestBundle(ns), nil }
	output := "table"
	run := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := rbacCommand(&out, &output, &ns, collect)
		cmd.SetArgs(append([]string{"can-i"}, args...))
		if err := cmd.ExecuteContext(context.Background()); err != nil {
			t.Fatalf("can-i %v: %v", args, err)
		}
		return out.String()
	}
	if got := run("get", "secrets", "--as", "app", "--as-namespace", "dev"); !strings.HasPrefix(got, "ALLOWED") {
		t.Fatalf("want ALLOWED in the collected namespace, got %q", got)
	}
	if !collected {
		t.Fatal("expected live collection")
	}
	if got := run("delete", "secrets", "--as", "app", "--as-namespace", "dev"); !strings.HasPrefix(got, "DENIED") {
		t.Fatalf("want DENIED for an ungranted verb, got %q", got)
	}
	if got := run("get", "secrets", "--as", "app", "--as-namespace", "dev", "--cluster-scoped"); !strings.HasPrefix(got, "DENIED") {
		t.Fatalf("a namespaced RoleBinding must never grant a cluster-scoped request, got %q", got)
	}
}
