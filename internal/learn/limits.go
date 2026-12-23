package learn

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/learnedpack"
	"github.com/luiscorreiaOps/K8G/internal/localrules"
	"github.com/luiscorreiaOps/K8G/internal/routine"
)

// Use is how full one limit of a pack is.
type Use struct {
	Item  string `json:"item"`
	Used  int    `json:"used"`
	Limit int    `json:"limit"`
}

// NearShare is the share of a limit from which K8G warns that a pack is
// close to it.
const NearShare = 0.9

// Near reports whether u is at NearShare of its limit or above.
func (u Use) Near() bool { return u.Limit > 0 && float64(u.Used) >= NearShare*float64(u.Limit) }

// Usage lists how full each limit of p is. Past a limit, learning
// reorganizes the pack instead of failing: the least useful series and
// model notes go first, the oldest changes leave the history.
func Usage(p *learnedpack.Pack) []Use {
	series := 0
	if p.Routines != nil {
		series = len(p.Routines.Series)
	}
	return []Use{
		{"series", series, routine.MaxSeries},
		{"rules", p.Rules.Len(), localrules.MaxRules},
		{"notes", len(p.Provenance.Notes), learnedpack.MaxNotes},
		{"change history", len(p.Provenance.Changes), learnedpack.MaxChanges},
		{"pack bytes", packBytes(p.Dir), learnedpack.MaxPackBytes},
	}
}

func packBytes(dir string) int {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	total := 0
	for _, e := range entries {
		if info, err := os.Lstat(filepath.Join(dir, e.Name())); err == nil && info.Mode().IsRegular() {
			total += int(info.Size())
		}
	}
	return total
}

// MaxReorganized is how many reorganization lines a pack keeps; older
// ones leave first.
const MaxReorganized = 256

// Fit brings a pack's provenance within its limits before it is written:
// it keeps the notes of entries that are still in the pack and at most
// learnedpack.MaxNotes of them (people's notes before a model's, the
// newest within each), and the newest MaxReorganized reorganization
// lines. What it drops is listed under Reorganized.
func Fit(p *learnedpack.Provenance, entries []string) {
	fitNotes(p, entries)
	if over := len(p.Reorganized) - MaxReorganized; over > 0 {
		p.Reorganized = p.Reorganized[over:]
	}
}

func fitNotes(p *learnedpack.Provenance, list []string) {
	entries := map[string]bool{}
	for _, e := range list {
		entries[e] = true
	}
	var people, models []learnedpack.Note
	for _, n := range p.Notes {
		switch {
		case !entries[n.Entry]:
			p.Reorganized = append(p.Reorganized, "dropped a note on "+n.Entry+": the entry is no longer in the pack")
		case n.Provider == OperatorProvider:
			people = append(people, n)
		default:
			models = append(models, n)
		}
	}
	if over := len(people) - learnedpack.MaxNotes; over > 0 {
		p.Reorganized = append(p.Reorganized, fmt.Sprintf("dropped the %d oldest people's notes: over the limit of %d notes", over, learnedpack.MaxNotes))
		people = people[over:]
	}
	if over := len(people) + len(models) - learnedpack.MaxNotes; over > 0 {
		p.Reorganized = append(p.Reorganized, fmt.Sprintf("dropped %d model notes: over the limit of %d notes, people's notes kept first", over, learnedpack.MaxNotes))
		models = models[:len(models)-over]
	}
	p.Notes = append(models, people...)
}

// band is how close to the cut a series' usefulness must be for a model
// to have a say: within 25% of the last series the ranking keeps.
const band = 0.75

// fitSeries chooses the series that stay when more passed the gates than
// the limit allows. The ranking by held-out usefulness decides, except
// among near-ties around the cut: there a model, when the plan has one,
// says which are worth more to this cluster (two series explaining the
// same findings, one that held on more windows). It can neither keep a
// series below the band nor drop one above it, and anything it answers
// that is not a candidate is ignored.
func fitSeries(ctx context.Context, p Plan, keep []kept, res *Result) []kept {
	sort.SliceStable(keep, func(i, j int) bool { return keep[i].score > keep[j].score })
	if len(keep) <= p.MaxSeries {
		return keep
	}
	stay := keep[:p.MaxSeries]
	cut := keep[p.MaxSeries-1].score
	if p.Namer != nil && p.Reorganize && cut > 0 {
		var locked, near []kept
		for _, k := range keep {
			switch {
			case k.score >= cut/band:
				locked = append(locked, k)
			case k.score >= cut*band:
				near = append(near, k)
			}
		}
		if slots := p.MaxSeries - len(locked); slots > 0 && len(near) > slots {
			stay = append(locked, rankNear(ctx, p, near, slots, res)...)
		}
	}
	in := map[string]bool{}
	for _, k := range stay {
		in[k.series.Name] = true
	}
	for _, k := range keep {
		if in[k.series.Name] {
			continue
		}
		res.Outcomes[k.index].Kept = false
		res.Outcomes[k.index].Reason = fmt.Sprintf("dropped to fit the limit of %d series", p.MaxSeries)
		res.Provenance.Reorganized = append(res.Provenance.Reorganized, fmt.Sprintf("dropped %s: over the limit of %d series, usefulness %.0f on the holdout", entry(k.series.Name), p.MaxSeries, k.score))
	}
	return stay
}

// rankNear asks the model to order the near-tied candidates and returns
// the slots it fills; places it leaves empty go by usefulness.
func rankNear(ctx context.Context, p Plan, near []kept, slots int, res *Result) []kept {
	byName := map[string]kept{}
	for _, k := range near {
		byName[strings.ToLower(k.series.Name)] = k
	}
	text, err := p.Namer.Note(ctx, "learn", p.ReorganizeSystem, ReorganizePrompt(near, res.Outcomes, slots, p.MaxSeries), 400)
	if err != nil {
		res.Provenance.Reorganized = append(res.Provenance.Reorganized, "near-tied series ranked by usefulness: the model did not answer")
		return near[:slots]
	}
	var out []kept
	taken := map[string]bool{}
	reasons := map[string]string{}
	// Note returns one line: entries are separated by semicolons.
	for line := range strings.FieldsFuncSeq(text, func(r rune) bool { return r == ';' || r == '\n' }) {
		name, reason, _ := strings.Cut(strings.TrimSpace(strings.TrimLeft(line, "-*0123456789. ")), ":")
		name = strings.ToLower(strings.TrimSpace(name))
		k, ok := byName[name]
		if !ok || taken[name] || len(out) == slots {
			continue
		}
		taken[name] = true
		reasons[name] = Clean(reason)
		out = append(out, k)
	}
	for _, k := range near {
		if len(out) == slots {
			break
		}
		if !taken[strings.ToLower(k.series.Name)] {
			taken[strings.ToLower(k.series.Name)] = true
			out = append(out, k)
		}
	}
	byRank := map[string]bool{}
	for _, k := range near[:slots] {
		byRank[k.series.Name] = true
	}
	for _, k := range out {
		if !byRank[k.series.Name] {
			note := fmt.Sprintf("kept %s among near-tied series as model %s proposed (unverified)", entry(k.series.Name), evidence.SafeText(p.NamerModel, 64))
			if r := reasons[strings.ToLower(k.series.Name)]; r != "" {
				note += ": " + r
			}
			res.Provenance.Reorganized = append(res.Provenance.Reorganized, note)
		}
	}
	return out
}

// ReorganizePrompt is the only text the model sees when the series limit
// is hit: the free places and, per near-tied candidate, numbers computed
// here and the rule prefixes it explains.
func ReorganizePrompt(near []kept, outcomes []Outcome, slots, limit int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "The pack keeps at most %d series; %d places are left for these %d near-tied candidates.\n", limit, slots, len(near))
	for _, k := range near {
		o := outcomes[k.index]
		explains := "none"
		if len(k.series.Explains) > 0 {
			explains = strings.Join(k.series.Explains, ", ")
		}
		fmt.Fprintf(&b, "- %s: explains findings %s; %d routine hours; held on %d of %d held-out windows; %d held-out hours explained, %d missed, %d above\n",
			evidence.SafeText(k.series.Name, 64), explains, len(o.Routines), o.Held, o.Folds, o.Holdout.Explained, o.Holdout.Below, o.Holdout.Above)
	}
	return b.String()
}
