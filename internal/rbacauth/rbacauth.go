// Package rbacauth computes one subject's effective RBAC permission purely
// from already-collected Role/ClusterRole/RoleBinding/ClusterRoleBinding
// evidence inside a domain.Bundle -- never a live SubjectAccessReview
// against the apiserver, and never a reimplementation of admission-time
// defaulting. RBAC's own rule semantics (a fixed, small, purely additive
// allow-list grammar: verbs/apiGroups/resources/resourceNames with "*"
// wildcards, no deny rules, no precedence) are simple and fully specified
// enough to replicate correctly -- unlike, say, the kube-scheduler's
// predicates (deliberately left unreplicated elsewhere in this project for
// exactly that reason).
//
// The one question this package is built to answer correctly is the one
// FALTA.md calls out: distinguishing a genuine, evidence-backed "denied"
// from "unknown" (the relevant Role/ClusterRole/RoleBinding/
// ClusterRoleBinding collection was incomplete -- commonly because
// chart's rbacInsight.enabled is off, or the collecting identity itself
// lacks read access to Roles/Bindings). RBAC is purely additive: finding
// one authoritative granting rule is always a definitive "yes" regardless
// of what else might be missing; only the absence of a grant needs this
// distinction, since an incomplete view could easily be hiding the one
// binding that would have granted it.
package rbacauth

import (
	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// Decision is the outcome of Effective. Known false means Allowed is
// meaningless -- the evidence available was not sufficient to tell denied
// apart from simply never having been collected.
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
// resourceName). An empty resourceName means "the general ability, not any
// one named object" -- a rule scoped to specific ResourceNames can never
// answer that blanket question with "yes" (it grants some objects of this
// resource, not all of them), so such a rule is skipped rather than
// treated as a grant; it only counts once the caller names the exact
// object it is asking about.
func matchRule(r domain.PolicyRule, verb, group, resource, resourceName string) bool {
	if !contains(r.Verbs, verb) || !contains(r.APIGroups, group) || !contains(r.Resources, resource) {
		return false
	}
	if len(r.ResourceNames) == 0 {
		return true
	}
	return resourceName != "" && contains(r.ResourceNames, resourceName)
}

// subjectMatches reports whether one collected binding Subject refers to
// want. A ServiceAccount subject that omits its own Namespace defaults to
// the binding's own namespace, the same defaulting Kubernetes itself
// applies at admission for a RoleBinding; want itself must always be
// explicit (it is the caller's query, never defaulted).
func subjectMatches(have domain.Subject, bindingNamespace string, want domain.Subject) bool {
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

// Effective resolves whether subject can perform verb on resource
// (apiGroup group, optionally one specific resourceName) in namespace --
// namespace empty means a cluster-scoped request, which only a
// ClusterRoleBinding can ever grant (a RoleBinding's grant is always
// confined to its own namespace, regardless of what its referenced
// ClusterRole's rules themselves target).
func Effective(b domain.Bundle, complete func(resource string) bool, subject domain.Subject, verb, group, resource, resourceName, namespace string) Decision {
	foundGrant := false
	missingEvidence := false
	var evidenceRefs []string

	evaluateBinding := func(e domain.Evidence, roleKind, bindingNamespace string) {
		o := e.Observation
		matched := false
		for _, s := range o.Subjects {
			if subjectMatches(s, bindingNamespace, subject) {
				matched = true
				break
			}
		}
		if !matched {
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
				foundGrant = true
				evidenceRefs = append(evidenceRefs, e.ID, role.Ref.Key())
				return
			}
		}
	}

	if namespace != "" {
		if !complete("rolebindings") || (b.Namespace != "" && b.Namespace != namespace) {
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

	if missingEvidence {
		return Decision{Allowed: false, Known: false, Reason: "Role/ClusterRole/RoleBinding/ClusterRoleBinding collection was incomplete for this scope; cannot distinguish denied from simply uncollected"}
	}
	return Decision{Allowed: false, Known: true, Reason: "no collected RoleBinding or ClusterRoleBinding grants this to this subject"}
}
