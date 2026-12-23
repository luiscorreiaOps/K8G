package learn

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/learnedpack"
	"github.com/luiscorreiaOps/K8G/internal/localrules"
	"github.com/luiscorreiaOps/K8G/internal/routine"
)

// Edits by people never change a generation in place: each one writes the
// next generation from the current one, so every change can be undone
// with Rollback and is recorded in provenance.

// Draft is the current generation being turned into the next one.
type Draft struct {
	Rules      *localrules.File
	Routines   *routine.File
	Provenance learnedpack.Provenance
	Paused     []string
	Cluster    string
	Keep       int
	// Actions are this draft's changes, recorded with Actor on Commit.
	Actions []string
}

// Entries lists every entry of the draft.
func (d *Draft) Entries() []string {
	var out []string
	if d.Rules != nil {
		for _, r := range d.Rules.Rules {
			out = append(out, r.ID)
		}
	}
	if d.Routines != nil {
		for _, s := range d.Routines.Series {
			out = append(out, "routine:"+strings.ToLower(s.Name))
		}
	}
	return out
}

func (d *Draft) has(entry string) bool { return slices.Contains(d.Entries(), entry) }

// Pause marks entries as not used until resumed.
func (d *Draft) Pause(entries []string) error {
	for _, e := range entries {
		if !d.has(e) {
			return fmt.Errorf("%s is not in the learned pack", e)
		}
		if !slices.Contains(d.Paused, e) {
			d.Paused = append(d.Paused, e)
			d.record("paused " + e)
		}
	}
	return nil
}

// Resume undoes Pause.
func (d *Draft) Resume(entries []string) error {
	for _, e := range entries {
		i := slices.Index(d.Paused, e)
		if i < 0 {
			return fmt.Errorf("%s is not paused", e)
		}
		d.Paused = slices.Delete(d.Paused, i, i+1)
		d.record("resumed " + e)
	}
	return nil
}

// Delete removes entries from the next generation.
func (d *Draft) Delete(entries []string) error {
	for _, e := range entries {
		if !d.has(e) {
			return fmt.Errorf("%s is not in the learned pack", e)
		}
		if name, ok := strings.CutPrefix(e, "routine:"); ok {
			d.Routines.Series = slices.DeleteFunc(d.Routines.Series, func(s routine.Series) bool { return strings.ToLower(s.Name) == name })
		} else {
			d.Rules.Rules = slices.DeleteFunc(d.Rules.Rules, func(r localrules.Rule) bool { return r.ID == e })
		}
		d.Paused = slices.DeleteFunc(d.Paused, func(p string) bool { return p == e })
		d.Provenance.Notes = slices.DeleteFunc(d.Provenance.Notes, func(n learnedpack.Note) bool { return n.Entry == e })
		d.record("deleted " + e)
	}
	return nil
}

// PutRules adds or replaces rules from a rules file; each must have
// passed 'k8g rules check' (the caller gates them).
func (d *Draft) PutRules(f localrules.File) {
	if d.Rules == nil {
		d.Rules = &localrules.File{SchemaVersion: localrules.SchemaVersion, Cluster: f.Cluster}
	}
	for _, r := range f.Rules {
		i := slices.IndexFunc(d.Rules.Rules, func(x localrules.Rule) bool { return x.ID == r.ID })
		if i >= 0 {
			d.Rules.Rules[i] = r
			d.record("edited " + r.ID)
		} else {
			d.Rules.Rules = append(d.Rules.Rules, r)
			d.record("added " + r.ID)
		}
	}
}

// Annotate sets a person's note on an entry, replacing an earlier note
// by a person; model notes are kept apart.
func (d *Draft) Annotate(entry, text string) error {
	if !d.has(entry) {
		return fmt.Errorf("%s is not in the learned pack", entry)
	}
	cleaned := Clean(text)
	if cleaned == "" && strings.TrimSpace(text) != "" {
		return errors.New("note refused: it must be plain text without commands or links")
	}
	text = cleaned
	d.Provenance.Notes = slices.DeleteFunc(d.Provenance.Notes, func(n learnedpack.Note) bool { return n.Entry == entry && n.Provider == OperatorProvider })
	if text != "" {
		d.Provenance.Notes = append(d.Provenance.Notes, learnedpack.Note{Entry: entry, Text: text, Provider: OperatorProvider})
	}
	d.record("annotated " + entry)
	return nil
}

func (d *Draft) record(what string) { d.Actions = append(d.Actions, what) }

// Record appends one change to provenance, keeping the newest
// MaxChanges.
func Record(p *learnedpack.Provenance, at time.Time, by, action string, generation int) {
	p.Changes = append(p.Changes, learnedpack.Change{At: at.UTC(), By: evidence.SafeText(by, 128), Action: evidence.SafeText(action, 512), Generation: generation})
	if n := len(p.Changes); n > learnedpack.MaxChanges {
		p.Changes = p.Changes[n-learnedpack.MaxChanges:]
	}
}

// DraftOf copies a pack into a Draft.
func DraftOf(p *learnedpack.Pack) *Draft {
	d := &Draft{Provenance: p.Provenance, Paused: slices.Clone(p.Manifest.Paused), Cluster: p.Manifest.Cluster, Keep: p.Manifest.Keep}
	if p.RulesFile != nil {
		f := *p.RulesFile
		f.Rules = slices.Clone(f.Rules)
		d.Rules = &f
	}
	if p.Routines != nil {
		f := *p.Routines
		f.Series = slices.Clone(f.Series)
		d.Routines = &f
	}
	return d
}

// Commit writes the draft as the next generation of root and returns its
// number. by is who made the change; it goes in the pack's change
// history.
func Commit(root string, d *Draft, by, version string, now time.Time) (int, error) {
	if len(d.Actions) == 0 {
		return 0, errors.New("nothing changed")
	}
	dir, n, err := NextDir(root)
	if err != nil {
		return 0, err
	}
	Fit(&d.Provenance, d.Entries())
	for _, a := range d.Actions {
		Record(&d.Provenance, now, by, a, n)
	}
	c := learnedpack.Contents{Generation: n, Cluster: d.Cluster, K8GVersion: version, CreatedAt: now, Provenance: d.Provenance, Paused: d.Paused, Keep: d.Keep}
	if d.Rules != nil && len(d.Rules.Rules) > 0 {
		raw, err := json.MarshalIndent(d.Rules, "", "  ")
		if err != nil {
			return 0, err
		}
		c.Rules = append(raw, '\n')
	}
	if d.Routines != nil && len(d.Routines.Series) > 0 {
		c.Routines = d.Routines
	}
	if c.Rules == nil && c.Routines == nil {
		return 0, errors.New("the change would leave the pack empty; delete the directory instead, or turn learning off with --learned off")
	}
	if err := learnedpack.Write(dir, c); err != nil {
		return 0, err
	}
	return n, nil
}

// Rollback writes generation number's content as the next generation, so
// going back is itself a recorded step and can be undone too.
func Rollback(root string, number int, by, version string, now time.Time) (int, error) {
	gens, err := Generations(root)
	if err != nil {
		return 0, err
	}
	for _, g := range gens {
		if g.Number == number {
			p, err := learnedpack.Read(g.Dir, now)
			if err != nil {
				return 0, fmt.Errorf("generation %d: %w", number, err)
			}
			cur, _, err := Current(root, now)
			if err != nil {
				return 0, err
			}
			d := DraftOf(p)
			// The history goes on from the newest generation, not the
			// restored one.
			d.Provenance.Changes = cur.Provenance.Changes
			d.record(fmt.Sprintf("rolled back to generation %d", number))
			return Commit(root, d, by, version, now)
		}
	}
	return 0, fmt.Errorf("generation %d is not in %s", number, root)
}
