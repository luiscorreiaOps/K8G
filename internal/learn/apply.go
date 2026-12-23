package learn

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/learnedpack"
	"github.com/luiscorreiaOps/K8G/internal/localrules"
)

// ContextRoutineHour marks a finding seen during a learned routine hour.
const ContextRoutineHour = "routine-hour"

// Annotate adds routine context to the findings of r observed at at: a
// finding whose rule a routine series explains, at an hour when that
// routine repeats, gets Finding.Learned. Severity, order and presence of
// findings never change. It returns how many findings were marked.
func Annotate(r *domain.Report, packs []*learnedpack.Pack, disabled []string, at time.Time) int {
	marked := 0
	for i := range r.Findings {
		f := &r.Findings[i]
		if f.Learned != nil {
			continue
		}
		if c := Lookup(packs, f.Analyzer, disabled, at); c != nil {
			f.Learned = c
			marked++
		}
	}
	if marked > 0 {
		r.Limitations = append(r.Limitations, fmt.Sprintf("%d finding(s) came at an hour when a learned routine repeats (marked learned.context=routine-hour); severity is unchanged. Compare with --learned off.", marked))
	}
	return marked
}

func routineContext(p *learnedpack.Pack, rule string, disabled []string, at time.Time) *domain.LearnedContext {
	if p == nil || p.Routines == nil {
		return nil
	}
	loc, err := p.Routines.Location()
	if err != nil {
		return nil
	}
	for _, s := range p.Routines.Series {
		e := entry(s.Name)
		if p.Manifest.IsPaused(e) || slices.Contains(disabled, e) || !explains(s.Explains, rule) {
			continue
		}
		b, ok := s.BucketAt(at, loc)
		if !ok || !b.Routine {
			continue
		}
		c := &domain.LearnedContext{Pack: filepath.Base(filepath.Dir(p.Dir)), Generation: p.Manifest.Generation, Entry: e, Context: ContextRoutineHour, Detail: b.Describe(s.Name, loc)}
		for _, n := range p.Provenance.Notes {
			if n.Entry == e {
				c.Note = n.Text
				if n.Provider == "operator" {
					break
				}
			}
		}
		return c
	}
	return nil
}

func explains(prefixes []string, rule string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(rule, p) {
			return true
		}
	}
	return false
}

// Lookup is the routine context packs give findings of rule at at, or nil.
func Lookup(packs []*learnedpack.Pack, rule string, disabled []string, at time.Time) *domain.LearnedContext {
	for _, p := range packs {
		if c := routineContext(p, rule, disabled, at); c != nil {
			return c
		}
	}
	return nil
}

// Rules merges the rules of packs, leaving out paused entries and those in
// disabled. missing lists disabled entries no pack has.
func Rules(packs []*learnedpack.Pack, disabled []string) (*localrules.Set, []string, error) {
	found := map[string]bool{}
	var sets []*localrules.Set
	for _, p := range packs {
		var drop []string
		for _, id := range p.Rules.IDs() {
			if slices.Contains(disabled, id) {
				found[id] = true
				drop = append(drop, id)
			} else if p.Manifest.IsPaused(id) {
				drop = append(drop, id)
			}
		}
		if p.Routines != nil {
			for _, s := range p.Routines.Series {
				if e := entry(s.Name); slices.Contains(disabled, e) {
					found[e] = true
				}
			}
		}
		s, _ := p.Rules.Without(drop)
		sets = append(sets, s)
	}
	var missing []string
	for _, id := range disabled {
		if !found[id] {
			missing = append(missing, id)
		}
	}
	s, err := localrules.Merge(sets...)
	return s, missing, err
}
