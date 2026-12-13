package guardian

import (
	"fmt"
	"sort"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// Correlate groups signals (from ANY of this package's sources -- snapshot
// diff, audit log, Falco, Tetragon) that share the same resource identity
// and whose DetectedAt timestamps fall within window of each other, and
// returns one ADDITIONAL "correlated-runtime-signal" Signal per such
// group. It returns ONLY these new synthetic signals, never the input
// signals themselves -- a caller appends the result to its own
// already-merged list, exactly like DetectFromAudit's signals are already
// appended to Detect's in internal/cli/guardian.go. A group of fewer than
// 2 signals is not a correlation and produces nothing.
//
// Only signals with BOTH a non-nil Resource and a non-nil DetectedAt can
// participate: that is the literal "identidade/recurso/tempo" this
// correlates on, and it is why falco.go/tetragon.go populate both fields
// for every signal they produce. Signals from Detect/DetectFromAudit that
// leave either field unset are simply never considered for grouping -- a
// deliberate, narrower scope than "correlate everything", matching this
// package's existing restraint elsewhere (see classifyPrivilegedAction's
// own bounded category list in audit.go).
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
