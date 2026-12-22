package gitops

import (
	"errors"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// FindDeployment returns the namespace, desired replicas and hashed labels
// of the one observed Deployment named name. No UID or resourceVersion is
// pinned: the change targets a Git file, and PatchReplicas verifies that
// file's current content instead.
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
