package learn

import (
	"crypto/ed25519"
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
	// from is the generation the draft was derived from, nil for none.
	from       *learnedpack.Pack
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
// passed 'k8g rules check' (the caller gates them). The file's cluster
// pin must match the pack's: a rule gated for one cluster is never
// stored unpinned or under another cluster's pin.
func (d *Draft) PutRules(f localrules.File) error {
	if d.Rules == nil {
		d.Rules = &localrules.File{SchemaVersion: localrules.SchemaVersion, Cluster: f.Cluster}
	}
	if f.Cluster != d.Rules.Cluster {
		return fmt.Errorf("the rules file is pinned to cluster %q and the pack's rules to %q: keep one pin per pack", pinName(f.Cluster), pinName(d.Rules.Cluster))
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
	return nil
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

// Signer is how a writer signs new generations: with Key, or not at all
// when Off declares so. Neither set means nothing was declared.
type Signer struct {
	Key ed25519.PrivateKey
	Off bool
}

// Keys are the keys a writer derives from: the trusted keys and its own
// signing key.
func (s Signer) Keys(trusted []ed25519.PublicKey) []ed25519.PublicKey {
	keys := slices.Clone(trusted)
	if s.Key != nil {
		if pub, ok := s.Key.Public().(ed25519.PublicKey); ok {
			keys = append(keys, pub)
		}
	}
	return keys
}

// Check refuses to derive a generation from prev that would silently drop
// its signature, and one whose signature by this very key does not
// verify (it was changed after signing).
func (s Signer) Check(prev *learnedpack.Pack) error {
	if prev == nil || prev.Signature == nil {
		return nil
	}
	if s.Key != nil {
		pub, _ := s.Key.Public().(ed25519.PublicKey)
		if prev.Signature.KeyID == learnedpack.KeyID(pub) {
			if err := prev.Verify([]ed25519.PublicKey{pub}); err != nil {
				return fmt.Errorf("generation %d: %w; it was changed after it was signed, so nothing is derived from it", prev.Manifest.Generation, err)
			}
		}
		return nil
	}
	if s.Off {
		return nil
	}
	return fmt.Errorf("generation %d is signed (key %s): sign the new generation with --sign-key, or declare signing off (--sign-key off, or \"signing\": \"off\" under learned in the config file)", prev.Manifest.Generation, prev.Signature.KeyID)
}

// DraftOf copies a pack into a Draft.
func DraftOf(p *learnedpack.Pack) *Draft {
	d := &Draft{from: p, Provenance: p.Provenance, Paused: slices.Clone(p.Manifest.Paused), Cluster: p.Manifest.Cluster, Keep: p.Manifest.Keep}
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
func Commit(root string, d *Draft, by, version string, now time.Time, s Signer) (int, error) {
	if len(d.Actions) == 0 {
		return 0, errors.New("nothing changed")
	}
	if err := s.Check(d.from); err != nil {
		return 0, err
	}
	dir, n, err := NextDir(root)
	if err != nil {
		return 0, err
	}
	Fit(&d.Provenance, d.Entries())
	for _, a := range d.Actions {
		Record(&d.Provenance, now, by, a, n)
	}
	c := learnedpack.Contents{Generation: n, Cluster: d.Cluster, K8GVersion: version, CreatedAt: now, Provenance: d.Provenance, Paused: d.Paused, Keep: d.Keep, Signer: s.Key}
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
func Rollback(root string, number int, by, version string, now time.Time, s Signer, trusted []ed25519.PublicKey) (int, error) {
	gens, err := Generations(root)
	if err != nil {
		return 0, err
	}
	keys := s.Keys(trusted)
	for _, g := range gens {
		if g.Number == number {
			p, err := learnedpack.Read(g.Dir, now)
			if err != nil {
				return 0, fmt.Errorf("generation %d: %w", number, err)
			}
			if p.Manifest.Generation != number {
				return 0, fmt.Errorf("generation %d: its manifest names generation %d", number, p.Manifest.Generation)
			}
			// What is restored is signed again: it must be trusted now.
			if err := p.Verify(keys); err != nil {
				return 0, fmt.Errorf("generation %d: %w; it is not restored under a trusted signature", number, err)
			}
			cur, _, err := Source(root, now, keys)
			if err != nil {
				return 0, err
			}
			d := DraftOf(p)
			// The history goes on from the newest generation, not the
			// restored one.
			d.Provenance.Changes = cur.Provenance.Changes
			d.record(fmt.Sprintf("rolled back to generation %d", number))
			// Restoring must not drop the signature the pack has now.
			if err := s.Check(cur); err != nil {
				return 0, err
			}
			return Commit(root, d, by, version, now, s)
		}
	}
	return 0, fmt.Errorf("generation %d is not in %s", number, root)
}

func pinName(cluster string) string {
	if cluster == "" {
		return "none"
	}
	return cluster
}
