package actionplan

import (
	"sort"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	apiresource "k8s.io/apimachinery/pkg/api/resource"
)

// Suggestion names an operation whose Build* function fits a finding. It is
// advisory: drafting still applies every Build* bound, and execution still
// requires policy and a signed approval.
type Suggestion struct {
	Operation     string   `json:"operation"`
	Kind          string   `json:"kind"`
	Name          string   `json:"name"`
	ContainerName string   `json:"containerName,omitempty"`
	FindingIDs    []string `json:"findingIds"`
}

// Suggest maps findings to the operations that address them:
//   - "pod.oom-killed": bump-memory-limit on the owning workload's container
//     when it has a memory limit, otherwise bump-memory-request when it has
//     a memory request. Init containers and Pods without an observed
//     Deployment/StatefulSet/DaemonSet owner are skipped.
//   - "pod.cpu-throttled": bump-cpu-limit on the owning workload's container
//     when it has a CPU limit. The limit is what the kernel throttles
//     against, so raising the request would change what the scheduler
//     reserves and not the throttling; a container with no limit is skipped,
//     because nothing is throttling it.
//   - "hpa.at-ceiling-above-target", "hpa.scaling-limited": raise-hpa-max
//     when the HPA is pinned at maxReplicas with unmet demand (a
//     ScalingLimited at minReplicas is not).
//
// Other findings have no bounded, unambiguous operation and are skipped.
func Suggest(b domain.Bundle, findings []domain.Finding) []Suggestion {
	byKey := map[string]domain.Observation{}
	byKindName := map[string]domain.Observation{}
	for _, e := range b.Evidence {
		byKey[e.Observation.Ref.Key()] = e.Observation
		byKindName[e.Observation.Ref.Kind+"/"+e.Observation.Ref.Name] = e.Observation
	}
	merged := map[string]*Suggestion{}
	add := func(s Suggestion, findingID string) {
		key := s.Operation + "\x00" + s.Kind + "\x00" + s.Name + "\x00" + s.ContainerName
		if existing, ok := merged[key]; ok {
			for _, id := range existing.FindingIDs {
				if id == findingID {
					return
				}
			}
			existing.FindingIDs = append(existing.FindingIDs, findingID)
			return
		}
		s.FindingIDs = []string{findingID}
		merged[key] = &s
	}
	for _, f := range findings {
		o, ok := byKey[f.Resource.Key()]
		if !ok {
			continue
		}
		switch f.Analyzer {
		case "pod.oom-killed":
			workload, ok := owningWorkload(o, byKindName)
			if !ok {
				continue
			}
			for _, c := range o.Containers {
				if c.IsInit || (c.Terminated != "OOMKilled" && c.PreviousTermination != "OOMKilled") {
					continue
				}
				if op := memoryOperation(workload, c.Name); op != "" {
					add(Suggestion{Operation: op, Kind: workload.Ref.Kind, Name: workload.Ref.Name, ContainerName: c.Name}, f.ID)
				}
			}
		case "pod.cpu-throttled":
			workload, ok := owningWorkload(o, byKindName)
			if !ok {
				continue
			}
			for _, c := range o.Containers {
				// An init container is not what a steady throttling signal
				// is about, and a container with no CPU limit is not being
				// throttled by one.
				if c.IsInit || !positiveQuantity(c.CPULimit) {
					continue
				}
				add(Suggestion{Operation: "bump-cpu-limit", Kind: workload.Ref.Kind, Name: workload.Ref.Name, ContainerName: c.Name}, f.ID)
			}
		case "hpa.at-ceiling-above-target", "hpa.scaling-limited":
			if o.Ref.Kind == hpaKind && hpaScaleTargetValid(o) && hpaSaturated(o) && RaisedHPAMax(o.HPAMaxReplicas) <= maxHPAMaxReplicas {
				add(Suggestion{Operation: "raise-hpa-max", Kind: hpaKind, Name: o.Ref.Name}, f.ID)
			}
		}
	}
	out := make([]Suggestion, 0, len(merged))
	for _, s := range merged {
		sort.Strings(s.FindingIDs)
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool {
		a, c := out[i], out[j]
		if a.Kind+"/"+a.Name != c.Kind+"/"+c.Name {
			return a.Kind+"/"+a.Name < c.Kind+"/"+c.Name
		}
		if a.ContainerName != c.ContainerName {
			return a.ContainerName < c.ContainerName
		}
		return a.Operation < c.Operation
	})
	return out
}

// owningWorkload resolves a Pod to its observed Deployment (via its
// ReplicaSet), StatefulSet or DaemonSet.
func owningWorkload(pod domain.Observation, byKindName map[string]domain.Observation) (domain.Observation, bool) {
	for _, owner := range pod.Owners {
		switch owner.Kind {
		case "StatefulSet", "DaemonSet":
			if w, ok := byKindName[owner.Kind+"/"+owner.Name]; ok {
				return w, true
			}
		case "ReplicaSet":
			rs, ok := byKindName["ReplicaSet/"+owner.Name]
			if !ok {
				continue
			}
			for _, rsOwner := range rs.Owners {
				if rsOwner.Kind != "Deployment" {
					continue
				}
				if w, ok := byKindName["Deployment/"+rsOwner.Name]; ok {
					return w, true
				}
			}
		}
	}
	return domain.Observation{}, false
}

// memoryOperation picks the memory operation for one template container:
// bump-memory-limit when a limit is set, bump-memory-request when only a
// request is, and "" when neither is.
func memoryOperation(workload domain.Observation, containerName string) string {
	for _, c := range workload.Containers {
		if c.Name != containerName {
			continue
		}
		if positiveQuantity(c.MemoryLimit) {
			return "bump-memory-limit"
		}
		if positiveQuantity(c.MemoryRequest) {
			return "bump-memory-request"
		}
		return ""
	}
	return ""
}

func positiveQuantity(raw string) bool {
	q, err := apiresource.ParseQuantity(raw)
	return err == nil && q.Sign() > 0
}
