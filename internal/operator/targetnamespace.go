package operator

import (
	"fmt"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	engine "github.com/luiscorreiaOps/K8G/internal/operator/v1alpha1"
)

// Stable reasons that prefix the status message when the namespace rule
// refuses an Investigation or RemediationPlan. Tooling can match on them.
const (
	// ReasonTargetNamespaceMismatch: spec.target.namespace names a namespace
	// other than the custom resource's own.
	ReasonTargetNamespaceMismatch = "TargetNamespaceMismatch"
	// ReasonPolicyNamespaceMismatch: the remediation policy configured for
	// the cluster covers a namespace other than the RemediationPlan's own.
	ReasonPolicyNamespaceMismatch = "PolicyNamespaceMismatch"
)

// targetNamespace returns the only namespace an Investigation or
// RemediationPlan living in crNamespace may read about or act on: its own.
//
// Creating one of these resources is namespaced RBAC, so honoring
// spec.target.namespace would let anyone allowed to create it in one
// namespace investigate, or trigger automatically approved actions on,
// workloads in another. An empty spec.target.namespace means the resource's
// own namespace; any other value must equal it. There is no cross-namespace
// mode: a remediation policy names exactly one namespace and is loaded from a
// file the cluster administrator gives the operator at startup, so a plan for
// that namespace has to be created in that namespace.
func targetNamespace(kind, crNamespace string, t engine.ResourceTarget) (string, error) {
	if crNamespace == "" {
		return "", fmt.Errorf("%s: the %s has no namespace", ReasonTargetNamespaceMismatch, kind)
	}
	if t.Namespace != "" && t.Namespace != crNamespace {
		return "", fmt.Errorf("%s: spec.target.namespace %q differs from the %s's own namespace %q; a %s may only target objects in its own namespace",
			ReasonTargetNamespaceMismatch, t.Namespace, kind, crNamespace, kind)
	}
	return crNamespace, nil
}

// inNamespace keeps the evidence about objects in namespace, about
// cluster-scoped objects (an empty namespace, such as Nodes) and the Events
// regarding a cluster-scoped object (Node Events are stored in another
// namespace, usually "default"), and drops the rest, so analysis and planning
// for one namespace never see, rank or summarize another namespace's
// workloads.
func inNamespace(b domain.Bundle, namespace string) domain.Bundle {
	kept := make([]domain.Evidence, 0, len(b.Evidence))
	for _, e := range b.Evidence {
		ns := e.Observation.Ref.Namespace
		regardsClusterScoped := e.Observation.Regarding != nil && e.Observation.Regarding.Namespace == ""
		if ns == namespace || ns == "" || regardsClusterScoped {
			kept = append(kept, e)
		}
	}
	b.Evidence = kept
	return b
}
