package rbacauth

import (
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

func allComplete(string) bool { return true }

func ev(id string, o domain.Observation) domain.Evidence {
	return domain.Evidence{ID: id, Observation: o}
}

func TestEffectiveAllowsViaRoleAndRoleBinding(t *testing.T) {
	b := domain.Bundle{Namespace: "demo", Evidence: []domain.Evidence{
		ev("role", domain.Observation{Ref: domain.ResourceRef{Kind: "Role", Namespace: "demo", Name: "reader"}, Rules: []domain.PolicyRule{{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get", "list"}}}}),
		ev("rb", domain.Observation{Ref: domain.ResourceRef{Kind: "RoleBinding", Namespace: "demo", Name: "reader-binding"}, RoleRefKind: "Role", RoleRefName: "reader", Subjects: []domain.Subject{{Kind: "ServiceAccount", Name: "app", Namespace: "demo"}}}),
	}}
	d := Effective(b, allComplete, domain.Subject{Kind: "ServiceAccount", Name: "app", Namespace: "demo"}, "get", "", "pods", "", "demo")
	if !d.Allowed || !d.Known {
		t.Fatalf("expected allowed+known, got %+v", d)
	}
}

func TestEffectiveAllowsViaClusterRoleAndClusterRoleBinding(t *testing.T) {
	b := domain.Bundle{Evidence: []domain.Evidence{
		ev("cr", domain.Observation{Ref: domain.ResourceRef{Kind: "ClusterRole", Name: "node-reader"}, Rules: []domain.PolicyRule{{APIGroups: []string{""}, Resources: []string{"nodes"}, Verbs: []string{"*"}}}}),
		ev("crb", domain.Observation{Ref: domain.ResourceRef{Kind: "ClusterRoleBinding", Name: "node-reader-binding"}, RoleRefKind: "ClusterRole", RoleRefName: "node-reader", Subjects: []domain.Subject{{Kind: "ServiceAccount", Name: "watcher", Namespace: "ops"}}}),
	}}
	d := Effective(b, allComplete, domain.Subject{Kind: "ServiceAccount", Name: "watcher", Namespace: "ops"}, "get", "", "nodes", "", "")
	if !d.Allowed || !d.Known {
		t.Fatalf("expected allowed+known, got %+v", d)
	}
}

func TestEffectiveAllowsViaClusterRoleBoundByRoleBindingScopedToNamespace(t *testing.T) {
	b := domain.Bundle{Namespace: "demo", Evidence: []domain.Evidence{
		ev("cr", domain.Observation{Ref: domain.ResourceRef{Kind: "ClusterRole", Name: "configmap-editor"}, Rules: []domain.PolicyRule{{APIGroups: []string{""}, Resources: []string{"configmaps"}, Verbs: []string{"update"}}}}),
		ev("rb", domain.Observation{Ref: domain.ResourceRef{Kind: "RoleBinding", Namespace: "demo", Name: "cm-binding"}, RoleRefKind: "ClusterRole", RoleRefName: "configmap-editor", Subjects: []domain.Subject{{Kind: "User", Name: "alice"}}}),
	}}
	d := Effective(b, allComplete, domain.Subject{Kind: "User", Name: "alice"}, "update", "", "configmaps", "", "demo")
	if !d.Allowed || !d.Known {
		t.Fatalf("expected allowed+known, got %+v", d)
	}
}

func TestEffectiveServiceAccountSubjectDefaultsToBindingNamespace(t *testing.T) {
	b := domain.Bundle{Namespace: "demo", Evidence: []domain.Evidence{
		ev("role", domain.Observation{Ref: domain.ResourceRef{Kind: "Role", Namespace: "demo", Name: "reader"}, Rules: []domain.PolicyRule{{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get"}}}}),
		ev("rb", domain.Observation{Ref: domain.ResourceRef{Kind: "RoleBinding", Namespace: "demo", Name: "reader-binding"}, RoleRefKind: "Role", RoleRefName: "reader", Subjects: []domain.Subject{{Kind: "ServiceAccount", Name: "app"}}}),
	}}
	d := Effective(b, allComplete, domain.Subject{Kind: "ServiceAccount", Name: "app", Namespace: "demo"}, "get", "", "pods", "", "demo")
	if !d.Allowed || !d.Known {
		t.Fatalf("expected allowed+known via defaulted subject namespace, got %+v", d)
	}
}

func TestEffectiveDeniedWhenCollectionCompleteAndNoRuleGrantsIt(t *testing.T) {
	b := domain.Bundle{Namespace: "demo", Evidence: []domain.Evidence{
		ev("role", domain.Observation{Ref: domain.ResourceRef{Kind: "Role", Namespace: "demo", Name: "reader"}, Rules: []domain.PolicyRule{{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get"}}}}),
		ev("rb", domain.Observation{Ref: domain.ResourceRef{Kind: "RoleBinding", Namespace: "demo", Name: "reader-binding"}, RoleRefKind: "Role", RoleRefName: "reader", Subjects: []domain.Subject{{Kind: "ServiceAccount", Name: "app", Namespace: "demo"}}}),
	}}
	d := Effective(b, allComplete, domain.Subject{Kind: "ServiceAccount", Name: "app", Namespace: "demo"}, "delete", "", "pods", "", "demo")
	if d.Allowed || !d.Known {
		t.Fatalf("expected denied (not allowed, but known), got %+v", d)
	}
}

func TestEffectiveUnknownWhenClusterRoleBindingCollectionIncomplete(t *testing.T) {
	b := domain.Bundle{Namespace: "demo"}
	incomplete := func(resource string) bool { return resource != "clusterrolebindings" }
	d := Effective(b, incomplete, domain.Subject{Kind: "ServiceAccount", Name: "app", Namespace: "demo"}, "get", "", "pods", "", "demo")
	if d.Allowed || d.Known {
		t.Fatalf("expected unknown, got %+v", d)
	}
}

func TestEffectiveUnknownWhenRoleBindingCollectionIncomplete(t *testing.T) {
	b := domain.Bundle{Namespace: "demo"}
	incomplete := func(resource string) bool { return resource != "rolebindings" }
	d := Effective(b, incomplete, domain.Subject{Kind: "ServiceAccount", Name: "app", Namespace: "demo"}, "get", "", "pods", "", "demo")
	if d.Allowed || d.Known {
		t.Fatalf("expected unknown, got %+v", d)
	}
}

func TestEffectiveUnknownWhenReferencedRoleWasNotCollected(t *testing.T) {
	b := domain.Bundle{Namespace: "demo", Evidence: []domain.Evidence{
		ev("rb", domain.Observation{Ref: domain.ResourceRef{Kind: "RoleBinding", Namespace: "demo", Name: "reader-binding"}, RoleRefKind: "Role", RoleRefName: "reader", Subjects: []domain.Subject{{Kind: "ServiceAccount", Name: "app", Namespace: "demo"}}}),
	}}
	incomplete := func(resource string) bool { return resource != "roles" }
	d := Effective(b, incomplete, domain.Subject{Kind: "ServiceAccount", Name: "app", Namespace: "demo"}, "get", "", "pods", "", "demo")
	if d.Allowed || d.Known {
		t.Fatalf("expected unknown, got %+v", d)
	}
}

func TestEffectiveDeniedWhenReferencedRoleIsDanglingButCollectionComplete(t *testing.T) {
	b := domain.Bundle{Namespace: "demo", Evidence: []domain.Evidence{
		ev("rb", domain.Observation{Ref: domain.ResourceRef{Kind: "RoleBinding", Namespace: "demo", Name: "reader-binding"}, RoleRefKind: "Role", RoleRefName: "reader", Subjects: []domain.Subject{{Kind: "ServiceAccount", Name: "app", Namespace: "demo"}}}),
	}}
	d := Effective(b, allComplete, domain.Subject{Kind: "ServiceAccount", Name: "app", Namespace: "demo"}, "get", "", "pods", "", "demo")
	if d.Allowed || !d.Known {
		t.Fatalf("expected denied (dangling role ref grants nothing, fully collected so this is authoritative), got %+v", d)
	}
}

func TestEffectiveResourceNameRestrictionRequiresAnExplicitNameToGrant(t *testing.T) {
	b := domain.Bundle{Namespace: "demo", Evidence: []domain.Evidence{
		ev("role", domain.Observation{Ref: domain.ResourceRef{Kind: "Role", Namespace: "demo", Name: "secret-reader"}, Rules: []domain.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, ResourceNames: []string{"db-creds"}, Verbs: []string{"get"}}}}),
		ev("rb", domain.Observation{Ref: domain.ResourceRef{Kind: "RoleBinding", Namespace: "demo", Name: "secret-reader-binding"}, RoleRefKind: "Role", RoleRefName: "secret-reader", Subjects: []domain.Subject{{Kind: "ServiceAccount", Name: "app", Namespace: "demo"}}}),
	}}
	subject := domain.Subject{Kind: "ServiceAccount", Name: "app", Namespace: "demo"}
	if d := Effective(b, allComplete, subject, "get", "", "secrets", "", "demo"); d.Allowed {
		t.Fatalf("a resourceName-restricted rule must not grant the blanket (no name given) question, got %+v", d)
	}
	if d := Effective(b, allComplete, subject, "get", "", "secrets", "other-secret", "demo"); d.Allowed {
		t.Fatalf("a resourceName-restricted rule must not grant a non-matching name, got %+v", d)
	}
	if d := Effective(b, allComplete, subject, "get", "", "secrets", "db-creds", "demo"); !d.Allowed || !d.Known {
		t.Fatalf("expected allowed for the exact matching resourceName, got %+v", d)
	}
}

func TestEffectiveWildcardVerbAndGroupAndResourceGrantEverything(t *testing.T) {
	b := domain.Bundle{Evidence: []domain.Evidence{
		ev("cr", domain.Observation{Ref: domain.ResourceRef{Kind: "ClusterRole", Name: "cluster-admin"}, Rules: []domain.PolicyRule{{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}}}}),
		ev("crb", domain.Observation{Ref: domain.ResourceRef{Kind: "ClusterRoleBinding", Name: "admin-binding"}, RoleRefKind: "ClusterRole", RoleRefName: "cluster-admin", Subjects: []domain.Subject{{Kind: "Group", Name: "system:masters"}}}),
	}}
	d := Effective(b, allComplete, domain.Subject{Kind: "Group", Name: "system:masters"}, "delete", "apps", "deployments", "", "demo")
	if !d.Allowed || !d.Known {
		t.Fatalf("expected allowed+known via wildcard rule, got %+v", d)
	}
}

func TestEffectiveWrongSubjectIsNotGranted(t *testing.T) {
	b := domain.Bundle{Namespace: "demo", Evidence: []domain.Evidence{
		ev("role", domain.Observation{Ref: domain.ResourceRef{Kind: "Role", Namespace: "demo", Name: "reader"}, Rules: []domain.PolicyRule{{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get"}}}}),
		ev("rb", domain.Observation{Ref: domain.ResourceRef{Kind: "RoleBinding", Namespace: "demo", Name: "reader-binding"}, RoleRefKind: "Role", RoleRefName: "reader", Subjects: []domain.Subject{{Kind: "ServiceAccount", Name: "app", Namespace: "demo"}}}),
	}}
	d := Effective(b, allComplete, domain.Subject{Kind: "ServiceAccount", Name: "other", Namespace: "demo"}, "get", "", "pods", "", "demo")
	if d.Allowed || !d.Known {
		t.Fatalf("expected denied for an unrelated subject, got %+v", d)
	}
}

func TestEffectiveRoleBindingInADifferentNamespaceDoesNotGrant(t *testing.T) {
	b := domain.Bundle{Evidence: []domain.Evidence{
		ev("role", domain.Observation{Ref: domain.ResourceRef{Kind: "Role", Namespace: "other-ns", Name: "reader"}, Rules: []domain.PolicyRule{{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get"}}}}),
		ev("rb", domain.Observation{Ref: domain.ResourceRef{Kind: "RoleBinding", Namespace: "other-ns", Name: "reader-binding"}, RoleRefKind: "Role", RoleRefName: "reader", Subjects: []domain.Subject{{Kind: "ServiceAccount", Name: "app", Namespace: "other-ns"}}}),
	}}
	d := Effective(b, allComplete, domain.Subject{Kind: "ServiceAccount", Name: "app", Namespace: "other-ns"}, "get", "", "pods", "", "demo")
	if d.Allowed || !d.Known {
		t.Fatalf("expected denied, a RoleBinding in a different namespace must never grant this namespace's request, got %+v", d)
	}
}

// TestEffectiveAllNamespacesBundleCoversEveryNamespace: an all-namespaces
// ("*") bundle holds every namespace's RoleBindings, so a namespaced check is
// decidable; a bundle scoped to a different namespace is not.
func TestEffectiveAllNamespacesBundleCoversEveryNamespace(t *testing.T) {
	evs := []domain.Evidence{
		ev("role", domain.Observation{Ref: domain.ResourceRef{Kind: "Role", Namespace: "dev", Name: "reader"}, Rules: []domain.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}}}}),
		ev("rb", domain.Observation{Ref: domain.ResourceRef{Kind: "RoleBinding", Namespace: "dev", Name: "rb"}, RoleRefKind: "Role", RoleRefName: "reader", Subjects: []domain.Subject{{Kind: "ServiceAccount", Name: "app", Namespace: "dev"}}}),
	}
	subject := domain.Subject{Kind: "ServiceAccount", Name: "app", Namespace: "dev"}
	d := Effective(domain.Bundle{Namespace: "*", Evidence: evs}, allComplete, subject, "get", "", "secrets", "", "dev")
	if !d.Allowed || !d.Known {
		t.Fatalf("all-namespaces bundle: expected allowed+known, got %+v", d)
	}
	d = Effective(domain.Bundle{Namespace: "*", Evidence: evs}, allComplete, subject, "delete", "", "secrets", "", "dev")
	if d.Allowed || !d.Known {
		t.Fatalf("all-namespaces bundle: expected denied+known, got %+v", d)
	}
	d = Effective(domain.Bundle{Namespace: "other", Evidence: evs}, allComplete, subject, "get", "", "secrets", "", "dev")
	if d.Known {
		t.Fatalf("bundle scoped to another namespace must stay unknown, got %+v", d)
	}
}
