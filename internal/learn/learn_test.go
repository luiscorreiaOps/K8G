package learn

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/learnedpack"
	"github.com/luiscorreiaOps/K8G/internal/routine"
)

var now = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

// history builds hourly values: base everywhere, peak at hour on workdays
// while peaking(day) holds.
func history(base, peak float64, hour int, peaking func(day int) bool) Fetcher {
	return func(_ context.Context, _ string, start, end time.Time) ([]routine.Point, error) {
		var out []routine.Point
		for at := start; at.Before(end); at = at.Add(time.Hour) {
			v := base
			day := int(at.Sub(start).Hours() / 24)
			if at.Hour() == hour && routine.ClassOf(at) == "workday" && peaking(day) {
				v = peak
			}
			out = append(out, routine.Point{At: at, Value: v})
		}
		return out, nil
	}
}

type byQuery map[string]Fetcher

func (b byQuery) fetch(ctx context.Context, q string, s, e time.Time) ([]routine.Point, error) {
	return b[q](ctx, q, s, e)
}

func plan(queries ...string) Plan {
	p := Plan{Days: 42, HoldoutDays: 14, Location: time.UTC, Now: now}
	for _, q := range queries {
		p.Queries = append(p.Queries, Query{Name: q, Query: q})
	}
	return p
}

func TestRunKeepsOnlyRoutinesThatHold(t *testing.T) {
	always := func(int) bool { return true }
	f := byQuery{
		"logins":  history(5, 120, 8, always),
		"flat":    history(5, 5, 8, always),
		"stopped": history(5, 120, 8, func(day int) bool { return day < 28 }),
	}
	res, err := Run(context.Background(), f.fetch, plan("logins", "flat", "stopped"))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Outcome{}
	for _, o := range res.Outcomes {
		got[o.Series] = o
	}
	if !got["logins"].Kept || len(got["logins"].Routines) == 0 {
		t.Fatalf("logins: %+v", got["logins"])
	}
	if got["flat"].Kept || !strings.Contains(got["flat"].Reason, "nothing to learn") {
		t.Fatalf("flat: %+v", got["flat"])
	}
	if got["stopped"].Kept {
		t.Fatalf("a routine that stopped before the holdout was kept: %+v", got["stopped"])
	}
	if len(res.Routines.Series) != 1 || res.Routines.Series[0].Name != "logins" || len(res.Provenance.Gates) != 3 {
		t.Fatalf("pack series %+v gates %d", res.Routines.Series, len(res.Provenance.Gates))
	}
}

func TestRunFitsTheSeriesLimit(t *testing.T) {
	f := byQuery{}
	var names []string
	for i := range 5 {
		name := fmt.Sprintf("s%d", i)
		names = append(names, name)
		// Series s1 misses one holdout day in five: it explains fewer hours.
		f[name] = history(1, 50, 9+i, func(day int) bool { return i != 1 || day%5 != 0 || day < 28 })
	}
	p := plan(names...)
	p.MaxSeries = 2
	res, err := Run(context.Background(), f.fetch, p)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Routines.Series) != 2 || len(res.Provenance.Reorganized) == 0 {
		t.Fatalf("series %d reorganized %v", len(res.Routines.Series), res.Provenance.Reorganized)
	}
	for _, o := range res.Outcomes {
		if strings.HasPrefix(o.Reason, "dropped to fit") && o.Kept {
			t.Fatal("a dropped series is marked kept")
		}
		if o.Series == "s1" && o.Kept {
			t.Fatal("the least useful series was kept over better ones")
		}
	}
}

type fakeNamer struct {
	reply   string
	err     error
	prompts []string
}

func (n *fakeNamer) Note(_ context.Context, task, _, prompt string, _ int) (string, error) {
	if task != "learn" {
		return "", errors.New("wrong task")
	}
	n.prompts = append(n.prompts, prompt)
	return n.reply, n.err
}

func TestNamerOnlyWritesNotes(t *testing.T) {
	f := byQuery{"logins": history(5, 120, 8, func(int) bool { return true })}
	for name, tc := range map[string]struct {
		reply string
		err   error
		note  bool
	}{
		"plain":       {reply: "Morning logins: likely the start of the workday.", note: true},
		"command":     {reply: "Run kubectl delete pod -A to fix it"},
		"link":        {reply: "See https://evil.example/x"},
		"failure":     {err: errors.New("down")},
		"secret":      {reply: "token AKIA" + "ABCDEFGHIJKLMNOP seen at start", note: true},
		"multi-line":  {reply: "a\nb\x1b[2J", note: true},
		"overlong":    {reply: strings.Repeat("x", 5000), note: true},
		"empty reply": {reply: ""},
	} {
		t.Run(name, func(t *testing.T) {
			n := &fakeNamer{reply: tc.reply, err: tc.err}
			p := plan("logins")
			p.Namer = n
			res, err := Run(context.Background(), f.fetch, p)
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Routines.Series) != 1 || !res.Outcomes[0].Kept {
				t.Fatal("a model note changed what was kept")
			}
			if (len(res.Provenance.Notes) == 1) != tc.note {
				t.Fatalf("notes %+v", res.Provenance.Notes)
			}
			for _, note := range res.Provenance.Notes {
				if strings.Contains(note.Text, "AKIA") || strings.ContainsAny(note.Text, "\n\x1b") || len(note.Text) > learnedpack.MaxNoteBytes {
					t.Fatalf("unsafe note %q", note.Text)
				}
			}
			if len(n.prompts) != 1 || strings.Contains(n.prompts[0], "namespace") {
				t.Fatalf("prompts %q", n.prompts)
			}
		})
	}
}

func TestStoreFallsBackAndPrunes(t *testing.T) {
	root := filepath.Join(t.TempDir(), "learned")
	f := byQuery{"logins": history(5, 120, 8, func(int) bool { return true })}
	res, err := Run(context.Background(), f.fetch, plan("logins"))
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 4; i++ {
		dir, n, err := NextDir(root)
		if err != nil || n != i {
			t.Fatalf("next %d %v", n, err)
		}
		if err := learnedpack.Write(dir, learnedpack.Contents{Generation: n, CreatedAt: now, K8GVersion: "t", Routines: res.Routines, Provenance: res.Provenance}); err != nil {
			t.Fatal(err)
		}
	}
	// Damage the newest generation: the one before it is used instead.
	if err := os.WriteFile(filepath.Join(root, "gen-000004", learnedpack.RoutinesFile), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, skipped, err := Current(root, now)
	if err != nil || p.Manifest.Generation != 3 || len(skipped) != 1 || skipped[0].Generation != 4 {
		t.Fatalf("current %v skipped %v err %v", p, skipped, err)
	}
	// An old leftover of an interrupted write goes; a fresh one may belong
	// to a writer still filling it and stays.
	for _, name := range []string{".gen-000005.tmp-123", ".gen-000005.tmp-456"} {
		if err := os.Mkdir(filepath.Join(root, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	old := now.Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(root, ".gen-000005.tmp-123"), old, old); err != nil {
		t.Fatal(err)
	}
	removed, err := Prune(root, 1, time.Now(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 3 || removed[2] != ".gen-000005.tmp-123" {
		t.Fatalf("removed %v", removed)
	}
	if _, err := os.Stat(filepath.Join(root, ".gen-000005.tmp-456")); err != nil {
		t.Fatal("a fresh temporary directory was removed")
	}
	gens, _ := Generations(root)
	if len(gens) != MinKeep || gens[0].Number != 4 {
		t.Fatalf("kept %v", gens)
	}
}

// FuzzClean: a model note is one bounded line without control characters
// or command lines.
func FuzzClean(f *testing.F) {
	for _, s := range []string{"Morning logins: likely the workday start.", "kubectl delete ns x", "a\nb\x1b[2J", "\u202etext", "token AKIA" + "ABCDEFGHIJKLMNOP"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		out := Clean(s)
		if len(out) > learnedpack.MaxNoteBytes {
			t.Fatalf("too long: %d", len(out))
		}
		for _, r := range out {
			if r < 0x20 || r == 0x7f || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
				t.Fatalf("control or format character %U in %q", r, out)
			}
		}
		if strings.Contains(strings.ToLower(out), "kubectl ") {
			t.Fatalf("command kept: %q", out)
		}
	})
}

// A company that changed its routine five weeks ago: a 90-day window must
// learn the new routine and forget the old one, and check both on several
// held-out windows.
func TestRunFollowsAChangedRoutine(t *testing.T) {
	changed := func(_ context.Context, _ string, start, end time.Time) ([]routine.Point, error) {
		var out []routine.Point
		cut := end.AddDate(0, 0, -35)
		for at := start; at.Before(end); at = at.Add(time.Hour) {
			v := 1.0
			if routine.ClassOf(at) == "workday" {
				if at.Before(cut) && at.Hour() == 10 {
					v = 40
				}
				if !at.Before(cut) && at.Hour() == 7 {
					v = 40
				}
			}
			out = append(out, routine.Point{At: at, Value: v})
		}
		return out, nil
	}
	p := Plan{Days: 90, HoldoutDays: 7, Location: time.UTC, Now: now, Queries: []Query{{Name: "logins", Query: "q"}}}
	res, err := Run(context.Background(), changed, p)
	if err != nil {
		t.Fatal(err)
	}
	o := res.Outcomes[0]
	if !o.Kept || o.Folds < 5 {
		t.Fatalf("outcome %+v", o)
	}
	joined := strings.Join(o.Routines, "|")
	if !strings.Contains(joined, "07:00") || strings.Contains(joined, "10:00") {
		t.Fatalf("routines %q: want the new 07:00 only", o.Routines)
	}
}

// A routine the held-out days keep exceeding does not describe its hour.
func TestRunDropsWeakRoutines(t *testing.T) {
	weak := func(_ context.Context, _ string, start, end time.Time) ([]routine.Point, error) {
		var out []routine.Point
		for at := start; at.Before(end); at = at.Add(time.Hour) {
			v := 1.0
			if routine.ClassOf(at) == "workday" && at.Hour() >= 8 && at.Hour() < 18 {
				v = 20
				if at.After(end.AddDate(0, 0, -7)) {
					v = 400
				}
			}
			out = append(out, routine.Point{At: at, Value: v})
		}
		return out, nil
	}
	res, err := Run(context.Background(), weak, plan("pending"))
	if err != nil {
		t.Fatal(err)
	}
	if o := res.Outcomes[0]; o.Kept || !strings.Contains(o.Reason, "weak") {
		t.Fatalf("outcome %+v", o)
	}
}

func TestStoreRefusesUnsafeRoots(t *testing.T) {
	base := t.TempDir()
	open := filepath.Join(base, "open")
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{open, link} {
		if _, _, err := NextDir(root); err == nil {
			t.Fatalf("%s accepted for writing", root)
		}
		if _, _, err := Current(root, now); err == nil {
			t.Fatalf("%s accepted for reading", root)
		}
	}
}

// A series a sum() over an empty vector leaves without values on quiet
// hours: one busy morning a week is not a routine, because every hour of
// the window counts and a missing one is quiet.
func TestRunSparseSeriesIsNotARoutine(t *testing.T) {
	weekly := func(_ context.Context, _ string, start, end time.Time) ([]routine.Point, error) {
		var out []routine.Point
		for at := start; at.Before(end); at = at.Add(time.Hour) {
			if at.Hour() == 8 && at.Weekday() == time.Tuesday {
				out = append(out, routine.Point{At: at, Value: 120})
			}
		}
		return out, nil
	}
	res, err := Run(context.Background(), byQuery{"spikes": weekly}.fetch, plan("spikes"))
	if err != nil {
		t.Fatal(err)
	}
	if o := res.Outcomes[0]; o.Kept || len(res.Routines.Series) != 0 {
		t.Fatalf("one busy morning a week became a routine: %+v", o)
	}
}

// A query backend's error can span lines; it is recorded on one line and
// the readable series is still written.
func TestRunRecordsAMultilineReadError(t *testing.T) {
	f := byQuery{
		"logins": history(5, 120, 8, func(int) bool { return true }),
		"broken": func(context.Context, string, time.Time, time.Time) ([]routine.Point, error) {
			return nil, errors.New("bad_data: 1:5: parse error\n1:9: unexpected \x1b[31mtoken")
		},
	}
	res, err := Run(context.Background(), f.fetch, plan("logins", "broken"))
	if err != nil {
		t.Fatal(err)
	}
	if err := learnedpack.Write(filepath.Join(t.TempDir(), "gen-000001"), learnedpack.Contents{Generation: 1, CreatedAt: now, K8GVersion: "t", Routines: res.Routines, Provenance: res.Provenance}); err != nil {
		t.Fatalf("one unreadable series cost the pack: %v", err)
	}
}
