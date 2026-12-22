package graph

import (
	"sort"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// CalculateBlastRadius wraps Related with coverage and uncertainty
// bookkeeping (see domain.BlastRadius). g and coverage must come from the
// same Bundle.
func CalculateBlastRadius(g domain.Graph, root string, coverage []domain.Coverage) domain.BlastRadius {
	related := Related(g, root)
	nodes := make(map[string]domain.Node, len(g.Nodes))
	for _, n := range g.Nodes {
		nodes[n.ID] = n
	}
	incompleteKind := map[string]bool{}
	for _, c := range coverage {
		if c.Status != "complete" {
			incompleteKind[c.Resource] = true
		}
	}
	keys := make([]string, 0, len(related))
	for id := range related {
		if id == root {
			continue
		}
		keys = append(keys, id)
	}
	sort.Strings(keys)
	br := domain.BlastRadius{Root: root, Related: keys, TotalCount: len(keys)}
	for _, id := range keys {
		n, ok := nodes[id]
		if ok && n.Observed {
			br.ObservedCount++
		} else {
			br.Uncertain = true
		}
		if ok && incompleteKind[resourceKindToCoverageName(n.Resource.Kind)] {
			br.Uncertain = true
		}
	}
	if br.TotalCount == 0 {
		br.Coverage = 1
	} else {
		br.Coverage = float64(br.ObservedCount) / float64(br.TotalCount)
	}
	return br
}

// resourceKindToCoverageName maps a Kind to the lowercase plural resource
// name used in domain.Coverage.Resource.
func resourceKindToCoverageName(kind string) string {
	known := map[string]string{
		"Pod": "pods", "Service": "services", "Deployment": "deployments",
		"ReplicaSet": "replicasets", "StatefulSet": "statefulsets", "DaemonSet": "daemonsets",
		"Node": "nodes", "EndpointSlice": "endpointslices", "PersistentVolumeClaim": "persistentvolumeclaims",
		"Event": "events", "Job": "jobs", "CronJob": "cronjobs",
	}
	return known[kind]
}
