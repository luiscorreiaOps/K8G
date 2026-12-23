package learn

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/learnedpack"
	"github.com/luiscorreiaOps/K8G/internal/localrules"
)

func TestEditsWriteNewGenerationsWithHistory(t *testing.T) {
	root := filepath.Join(t.TempDir(), "learned")
	f := byQuery{"logins": history(5, 120, 8, func(int) bool { return true })}
	res, err := Run(context.Background(), f.fetch, plan("logins"))
	if err != nil {
		t.Fatal(err)
	}
	dir, n, _ := NextDir(root)
	Record(&res.Provenance, now, "alice@laptop", "built", n)
	if err := learnedpack.Write(dir, learnedpack.Contents{Generation: n, CreatedAt: now, K8GVersion: "t", Routines: res.Routines, Provenance: res.Provenance}); err != nil {
		t.Fatal(err)
	}
	step := func(by string, change func(*Draft) error) *learnedpack.Pack {
		t.Helper()
		p, _, err := Current(root, now)
		if err != nil {
			t.Fatal(err)
		}
		d := DraftOf(p)
		if err := change(d); err != nil {
			t.Fatal(err)
		}
		if _, err := Commit(root, d, by, "t", now, Signer{}); err != nil {
			t.Fatal(err)
		}
		p, _, err = Current(root, now)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := step("bob@host", func(d *Draft) error { return d.Pause([]string{"routine:logins"}) })
	if p.Manifest.Generation != 2 || !p.Manifest.IsPaused("routine:logins") {
		t.Fatalf("pause: %+v", p.Manifest)
	}
	p = step("bob@host", func(d *Draft) error { return d.Resume([]string{"routine:logins"}) })
	if p.Manifest.IsPaused("routine:logins") {
		t.Fatal("resume did not resume")
	}
	if err := DraftOf(p).Annotate("routine:logins", "Office opens at 8.\nkubectl x"); err == nil {
		t.Fatal("a note with a command line was accepted")
	}
	p = step("carol@ci", func(d *Draft) error { return d.Annotate("routine:logins", "Office opens at 8.") })
	if len(p.Provenance.Notes) != 1 || p.Provenance.Notes[0].Provider != "operator" {
		t.Fatalf("note: %+v", p.Provenance.Notes)
	}
	rule := localrules.Rule{ID: "local.payments-config", Description: "d", Severity: "warning", Created: "2026-12-01T00:00:00Z", Expires: "2027-03-01T00:00:00Z",
		Match: localrules.Match{Kind: "Pod"}, When: []localrules.Condition{{Field: "phase", Op: localrules.OpEq, Value: ptr("Pending")}}, Explanation: "e", NextSteps: []string{"n"}}
	p = step("dave@host", func(d *Draft) error {
		return d.PutRules(localrules.File{SchemaVersion: localrules.SchemaVersion, Rules: []localrules.Rule{rule}})
	})
	if p.Rules.Len() != 1 {
		t.Fatal("rule not added")
	}
	// A rule gated for another cluster never joins the pack's rules.
	if err := DraftOf(p).PutRules(localrules.File{SchemaVersion: localrules.SchemaVersion, Cluster: "sha256:other", Rules: []localrules.Rule{rule}}); err == nil {
		t.Fatal("a rules file pinned to another cluster was merged")
	}
	p = step("dave@host", func(d *Draft) error { return d.Delete([]string{"local.payments-config"}) })
	if p.Rules.Len() != 0 || p.Routines == nil {
		t.Fatal("delete removed the wrong entry")
	}
	// Deleting the last entry would leave an empty pack: refused.
	cur, _, _ := Current(root, now)
	d := DraftOf(cur)
	if err := d.Delete([]string{"routine:logins"}); err != nil {
		t.Fatal(err)
	}
	if _, err := Commit(root, d, "x", "t", now, Signer{}); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("empty pack written: %v", err)
	}
	if err := DraftOf(cur).Pause([]string{"routine:nope"}); err == nil {
		t.Fatal("paused an entry that does not exist")
	}
	if _, err := Commit(root, DraftOf(cur), "x", "t", now, Signer{}); err == nil {
		t.Fatal("wrote a generation with no change")
	}
	n, err = Rollback(root, 5, "erin@host", "t", now, Signer{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p, _, _ = Current(root, now)
	if p.Manifest.Generation != n || p.Rules.Len() != 1 {
		t.Fatalf("rollback to 5 should restore the rule (added in 5): gen %d rules %d", p.Manifest.Generation, p.Rules.Len())
	}
	var by []string
	for _, c := range p.Provenance.Changes {
		by = append(by, c.By+":"+c.Action)
	}
	want := []string{"alice@laptop:built", "bob@host:paused routine:logins", "bob@host:resumed routine:logins", "carol@ci:annotated routine:logins", "dave@host:added local.payments-config", "dave@host:deleted local.payments-config", "erin@host:rolled back to generation 5"}
	if strings.Join(by, "|") != strings.Join(want, "|") {
		t.Fatalf("history\n got %q\nwant %q", by, want)
	}
}

func ptr[T any](v T) *T { return &v }

// Two writers racing for the same next generation: at most one wins each
// number, nothing is overwritten and every generation left reads cleanly.
func TestConcurrentWritersNeverOverwrite(t *testing.T) {
	root := filepath.Join(t.TempDir(), "learned")
	f := byQuery{"logins": history(5, 120, 8, func(int) bool { return true })}
	res, err := Run(context.Background(), f.fetch, plan("logins"))
	if err != nil {
		t.Fatal(err)
	}
	dir, n, _ := NextDir(root)
	if err := learnedpack.Write(dir, learnedpack.Contents{Generation: n, CreatedAt: now, K8GVersion: "t", Routines: res.Routines, Provenance: res.Provenance}); err != nil {
		t.Fatal(err)
	}
	errs := make(chan error, 16)
	for i := range 16 {
		go func() {
			p, _, err := Current(root, now)
			if err != nil {
				errs <- err
				return
			}
			d := DraftOf(p)
			if i%2 == 0 {
				err = d.Pause([]string{"routine:logins"})
			} else {
				err = d.Annotate("routine:logins", "writer note")
			}
			if err == nil {
				_, err = Commit(root, d, "w", "t", now, Signer{})
			}
			errs <- err
		}()
	}
	wins := 0
	for range 16 {
		if <-errs == nil {
			wins++
		}
	}
	gens, _ := Generations(root)
	if wins == 0 || len(gens) != wins+1 {
		t.Fatalf("%d writes won, %d generations", wins, len(gens))
	}
	for _, g := range gens {
		if _, err := learnedpack.Read(g.Dir, now); err != nil {
			t.Fatalf("generation %d: %v", g.Number, err)
		}
	}
}
