// Package rbacauth computes a subject's effective RBAC permission from the
// Role, ClusterRole, RoleBinding and ClusterRoleBinding evidence in a
// domain.Bundle, without a live SubjectAccessReview. RBAC rules are purely
// additive (verbs, apiGroups, resources and resourceNames with "*"
// wildcards, no deny rules), so they can be evaluated offline.
//
// Because RBAC is additive, one matching grant is a definite "allowed". The
// absence of a grant is only a definite "denied" when the relevant RBAC
// collection was complete; otherwise the result is "unknown", since a missing
// binding could hold the grant (for example, rbacInsight.enabled is off or
// the collector cannot read Roles/Bindings).
package rbacauth

import (
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// Decision is the outcome of Effective. When Known is false, Allowed is
// meaningless: the evidence could not tell denied from uncollected.
type Decision struct {
	Allowed      bool
	Known        bool
	Reason       string
	EvidenceRefs []string
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == "*" || v == want {
			return true
		}
	}
	return false
}

// matchRule reports whether one PolicyRule grants (verb, group, resource,
// resourceName). An empty resourceName asks about all objects of the
// resource, which a rule restricted to ResourceNames does not grant.
func matchRule(r domain.PolicyRule, verb, group, resource, resourceName string) bool {
	if !contains(r.Verbs, verb) || !contains(r.APIGroups, group) || !contains(r.Resources, resource) {
		return false
	}
	if len(r.ResourceNames) == 0 {
		return true
	}
	return resourceName != "" && contains(r.ResourceNames, resourceName)
}

// subjectMatches reports whether a binding Subject refers to want. A
// ServiceAccount subject without a namespace defaults to the binding's
// namespace, as Kubernetes does; want is never defaulted.
//
// Kubernetes also puts every identity in groups it never names in a
// binding of its own: a ServiceAccount is in system:serviceaccounts,
// system:serviceaccounts:<namespace> and system:authenticated, and any
// authenticated User is in system:authenticated. A binding to one of those
// groups grants want too, and is the broad kind a review most needs to see.
func subjectMatches(have domain.Subject, bindingNamespace string, want domain.Subject) bool {
	if have.Kind == "Group" && want.Kind != "Group" {
		switch have.Name {
		case "system:authenticated":
			return true
		case "system:serviceaccounts":
			return want.Kind == "ServiceAccount"
		case "system:serviceaccounts:" + want.Namespace:
			return want.Kind == "ServiceAccount" && want.Namespace != ""
		}
		return false
	}
	if have.Kind != want.Kind || have.Name != want.Name {
		return false
	}
	haveNamespace := have.Namespace
	if have.Kind == "ServiceAccount" && haveNamespace == "" {
		haveNamespace = bindingNamespace
	}
	return haveNamespace == want.Namespace
}

func findRole(b domain.Bundle, kind, namespace, name string) (domain.Observation, bool) {
	for _, e := range b.Evidence {
		o := e.Observation
		if o.Ref.Kind != kind || o.Ref.Name != name {
			continue
		}
		if kind == "Role" && o.Ref.Namespace != namespace {
			continue
		}
		return o, true
	}
	return domain.Observation{}, false
}

// Effective resolves whether subject can perform verb on resource in API
// group group (optionally a single resourceName) in namespace. An empty
// namespace means a cluster-scoped request, which only a ClusterRoleBinding
// can grant; a RoleBinding's grant is confined to its own namespace.
func Effective(b domain.Bundle, complete func(resource string) bool, subject domain.Subject, verb, group, resource, resourceName, namespace string) Decision {
	foundGrant := false
	missingEvidence := false
	// A User's other groups come from its authenticator and are not in the
	// evidence, so a grant to some other Group may or may not reach it.
	groupMayGrant := false
	var evidenceRefs []string

	evaluateBinding := func(e domain.Evidence, roleKind, bindingNamespace string) {
		o := e.Observation
		matched, otherGroup := false, false
		for _, s := range o.Subjects {
			if subjectMatches(s, bindingNamespace, subject) {
				matched = true
				break
			}
			if subject.Kind == "User" && s.Kind == "Group" && !strings.HasPrefix(s.Name, "system:serviceaccounts") {
				otherGroup = true
			}
		}
		if !matched && !otherGroup {
			return
		}
		rolesComplete := complete("roles") && complete("clusterroles")
		role, ok := findRole(b, roleKind, bindingNamespace, o.RoleRefName)
		if !ok {
			if !rolesComplete {
				missingEvidence = true
			}
			return
		}
		for _, r := range role.Rules {
			if matchRule(r, verb, group, resource, resourceName) {
				if !matched {
					groupMayGrant = true
					return
				}
				foundGrant = true
				evidenceRefs = append(evidenceRefs, e.ID, role.Ref.Key())
				return
			}
		}
	}

	if namespace != "" {
		if !complete("rolebindings") || (b.Namespace != "" && b.Namespace != "*" && b.Namespace != namespace) {
			missingEvidence = true
		} else {
			for _, e := range b.Evidence {
				o := e.Observation
				if o.Ref.Kind != "RoleBinding" || o.Ref.Namespace != namespace {
					continue
				}
				evaluateBinding(e, o.RoleRefKind, namespace)
				if foundGrant {
					return Decision{Allowed: true, Known: true, Reason: "granted by a RoleBinding in this namespace", EvidenceRefs: evidenceRefs}
				}
			}
		}
	}

	if !complete("clusterrolebindings") {
		missingEvidence = true
	} else {
		for _, e := range b.Evidence {
			o := e.Observation
			if o.Ref.Kind != "ClusterRoleBinding" {
				continue
			}
			evaluateBinding(e, "ClusterRole", "")
			if foundGrant {
				return Decision{Allowed: true, Known: true, Reason: "granted by a ClusterRoleBinding", EvidenceRefs: evidenceRefs}
			}
		}
	}

	if groupMayGrant {
		return Decision{Allowed: false, Known: false, Reason: "a binding to a group grants this, and a User's group memberships are not in the evidence; check with --as-kind Group for that group"}
	}
	if missingEvidence {
		return Decision{Allowed: false, Known: false, Reason: "Role/ClusterRole/RoleBinding/ClusterRoleBinding collection was incomplete for this scope; cannot distinguish denied from simply uncollected"}
	}
	return Decision{Allowed: false, Known: true, Reason: "no collected RoleBinding or ClusterRoleBinding grants this to this subject"}
}
