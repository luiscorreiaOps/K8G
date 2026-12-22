package guardian

import (
	"fmt"
	"sort"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// Correlate returns one "correlated-runtime-signal" per group of two or
// more signals on the same resource whose consecutive DetectedAt values
// are within window. It returns only the new signals; callers append them
// to their list. Signals without both Resource and DetectedAt (e.g. from
// Detect) are ignored.
func Correlate(signals []Signal, window time.Duration) []Signal {
	type bucketed struct {
		key string
		sig Signal
	}
	var candidates []bucketed
	for _, s := range signals {
		if s.Resource == nil || s.DetectedAt == nil {
			continue
		}
		key := fmt.Sprintf("%s/%s/%s", s.Resource.Kind, s.Resource.Namespace, s.Resource.Name)
		candidates = append(candidates, bucketed{key, s})
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].key != candidates[j].key {
			return candidates[i].key < candidates[j].key
		}
		return candidates[i].sig.DetectedAt.Before(*candidates[j].sig.DetectedAt)
	})
	var out []Signal
	i := 0
	for i < len(candidates) {
		j := i + 1
		group := []bucketed{candidates[i]}
		for j < len(candidates) && candidates[j].key == candidates[i].key &&
			candidates[j].sig.DetectedAt.Sub(*group[len(group)-1].sig.DetectedAt) <= window {
			group = append(group, candidates[j])
			j++
		}
		if len(group) >= 2 {
			var ids, categories []string
			for _, g := range group {
				ids = append(ids, g.sig.ID)
				categories = append(categories, g.sig.Category)
			}
			out = append(out, Signal{
				ID:           domain.Hash(append([]string{"guardian-correlated"}, ids...)),
				Category:     "correlated-runtime-signal",
				Status:       "detected",
				Resource:     group[0].sig.Resource,
				Explanation:  fmt.Sprintf("%d signals (%v) for %s/%s/%s within %s of each other -- correlated by identity, resource and time; could reinforce a single real incident or be unrelated routine activity, inspect before treating as either", len(group), categories, group[0].sig.Resource.Kind, group[0].sig.Resource.Namespace, group[0].sig.Resource.Name, window),
				EvidenceRefs: ids,
				DetectedAt:   group[0].sig.DetectedAt,
			})
		}
		i = j
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
