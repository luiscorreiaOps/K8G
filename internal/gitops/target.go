package gitops

import (
	"errors"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// FindDeployment locates exactly one observed Deployment by name in b,
// returning its namespace, current desired replica count and its own
// hashed labels (for a caller to independently confirm GitOpsManaged,
// the same hashed-label-key check every other GitOps-managed detection
// in this project already uses). Unlike internal/actionplan.Plan (built
// for the direct cluster-write path), this deliberately does not pin a
// live UID/resourceVersion: a drafted pull request has no live object to
// pin against -- the thing being changed here is a Git-tracked file, and
// the real precondition check that matters (does the file on disk still
// say what we expect) happens in PatchReplicas against the actual
// checked-out repo content, not against this Bundle.
func FindDeployment(b domain.Bundle, name string) (namespace string, desiredReplicas int64, labels map[string]string, err error) {
	found := false
	for _, e := range b.Evidence {
		o := e.Observation
		if o.Ref.Kind == "Deployment" && o.Ref.Name == name {
			if found {
				return "", 0, nil, errors.New("ambiguous target: more than one observed Deployment named " + name)
			}
			found = true
			namespace = o.Ref.Namespace
			desiredReplicas = o.Desired
			labels = o.Labels
		}
	}
	if !found {
		return "", 0, nil, errors.New("deployment " + name + " was not observed")
	}
	return namespace, desiredReplicas, labels, nil
}
