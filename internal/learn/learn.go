// Package learn turns a cluster's history into a learned pack generation
// (ADR 0003). It reads series through a Fetcher, learns routines on the
// older part of the window, judges them on the held-out recent days, keeps
// only what passes, fits the result to the pack's limits and writes a new
// generation. A model may name what was learned (Namer); its text is a
// note, never an input to a gate.
package learn

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/learnedpack"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/routine"
)

// Fetcher reads one hourly series: each point's At is the start of the
// hour its value covers.
type Fetcher func(ctx context.Context, query string, start, end time.Time) ([]routine.Point, error)

// Namer writes a short note about one routine. It is the model slot:
// optional, and its answer is sanitized and stored as a note only.
type Namer interface {
	Note(ctx context.Context, task, system, prompt string, maxTokens int) (string, error)
}

// Query is one named series to learn.
type Query struct {
	Name  string
	Query string
	// Explains are finding rule prefixes the series gives context to.
	Explains []string
}

// Plan is one learning run.
type Plan struct {
	Queries     []Query
	Days        int
	HoldoutDays int
	// LearnDays is how much recent history a routine is learned from
	// (default 28, at most Days-HoldoutDays): routines follow the company
	// as it changes, and older history serves as more held-out checks.
	LearnDays int
	Location  *time.Location
	Now       time.Time
	// MaxSeries caps the series kept; the least useful go first.
	MaxSeries int
	// MaxMissedShare is the largest share of routine hours in the holdout
	// a series may miss (routine expected, nothing came) and still be
	// kept.
	MaxMissedShare float64
	Namer          Namer
	NamerSystem    string
	NamerProvider  string
	NamerModel     string
	NamerTemplate  string
	// Reorganize lets the Namer's model order the near-tied series when
	// more passed the gates than MaxSeries allows; ReorganizeSystem is its
	// system message.
	Reorganize       bool
	ReorganizeSystem string
}

// kept is a series that passed the gates, with its held-out usefulness
// and its index in Result.Outcomes.
type kept struct {
	series routine.Series
	score  float64
	index  int
}

// OperatorProvider marks a note a person wrote ('k8g learn edit --note').
const OperatorProvider = "operator"

// Outcome is what happened to one series.
type Outcome struct {
	Series   string          `json:"series"`
	Kept     bool            `json:"kept"`
	Reason   string          `json:"reason"`
	Routines []string        `json:"routines,omitempty"`
	Holdout  routine.Holdout `json:"holdout"`
	// Folds is how many held-out windows judged the series; Held is on
	// how many of them its routines held.
	Folds int `json:"folds"`
	Held  int `json:"held"`
	// LatestHeld is whether the newest window that checked a routine held.
	LatestHeld bool   `json:"latestHeld"`
	Note       string `json:"note,omitempty"`
}

// Result is a learning run: the routines to store and how each series
// fared.
type Result struct {
	Routines   *routine.File
	Outcomes   []Outcome
	Provenance learnedpack.Provenance
}

// Defaults for Plan.
const (
	DefaultMaxMissedShare = 0.25
	minHoldoutRoutineHrs  = 1
)

// Run learns every query and gates it on the holdout.
func Run(ctx context.Context, fetch Fetcher, p Plan) (Result, error) {
	if len(p.Queries) == 0 || len(p.Queries) > routine.MaxSeries {
		return Result{}, fmt.Errorf("1 to %d series", routine.MaxSeries)
	}
	if p.Days < 7 || p.Days > routine.MaxWindowDays || p.HoldoutDays < 1 || p.HoldoutDays*2 > p.Days {
		return Result{}, errors.New("days must be 7..90 and the holdout at most half of them")
	}
	if p.Location == nil {
		return Result{}, errors.New("a time zone is required")
	}
	if p.MaxSeries <= 0 || p.MaxSeries > routine.MaxSeries {
		p.MaxSeries = routine.MaxSeries
	}
	if p.MaxMissedShare <= 0 {
		p.MaxMissedShare = DefaultMaxMissedShare
	}
	if p.LearnDays == 0 {
		p.LearnDays = min(DefaultLearnDays, p.Days-p.HoldoutDays)
	}
	if p.LearnDays < 7 || p.LearnDays+p.HoldoutDays > p.Days {
		return Result{}, errors.New("learn days must be at least 7 and, with the holdout, fit in days")
	}
	now := p.Now.UTC().Truncate(time.Hour)
	start := now.AddDate(0, 0, -p.Days)
	folds := walkForward(now, start, p.LearnDays, p.HoldoutDays)
	res := Result{Routines: &routine.File{SchemaVersion: routine.SchemaVersion, TimeZone: p.Location.String(), LearnedAt: now, From: now.AddDate(0, 0, -p.LearnDays), To: now}}
	var keep []kept
	fetched := fetchAll(ctx, fetch, p.Queries, start, now)
	read := 0
	for i, q := range p.Queries {
		points, err := fetched[i].points, fetched[i].err
		if err != nil {
			// One unreadable series does not cost the others.
			o := Outcome{Series: q.Name, Reason: gateDetail("could not read: " + err.Error())}
			res.Outcomes = append(res.Outcomes, o)
			res.Provenance.Gates = append(res.Provenance.Gates, learnedpack.Gate{Entry: entry(q.Name), Gate: "read", Detail: o.Reason})
			continue
		}
		read++
		res.Provenance.Sources = append(res.Provenance.Sources, learnedpack.Source{Kind: "prometheus", Detail: q.Name, From: start, To: now})
		o := Outcome{Series: q.Name}
		// Walk forward: learn from LearnDays, judge the next HoldoutDays,
		// for every such window the history holds.
		for fi, f := range folds {
			// Whole windows: an hour with no value is a quiet hour, so
			// a few busy days never pass for a routine and a missed
			// routine hour counts as missed.
			learned, err := routine.LearnWindow(q.Name, between(points, f.trainFrom, f.testFrom), p.Location, f.trainFrom, f.testFrom)
			if err != nil {
				continue
			}
			h := learned.TestWindow(between(points, f.testFrom, f.testTo), p.Location, f.testFrom, f.testTo)
			if fi > 0 {
				h.Examples = nil
			}
			if expected := h.Explained + h.Above + h.Below; expected > 0 {
				held := float64(h.Below) <= p.MaxMissedShare*float64(expected)
				if o.Folds == 0 {
					o.LatestHeld = held
				}
				o.Folds++
				if held {
					o.Held++
				}
			}
			o.Holdout = addHoldout(o.Holdout, h)
		}
		final, err := routine.LearnWindow(q.Name, between(points, now.AddDate(0, 0, -p.LearnDays), now), p.Location, now.AddDate(0, 0, -p.LearnDays), now)
		if err != nil {
			o.Reason = gateDetail("could not learn: " + err.Error())
			res.Outcomes = append(res.Outcomes, o)
			res.Provenance.Gates = append(res.Provenance.Gates, learnedpack.Gate{Entry: entry(q.Name), Gate: "learn", Detail: o.Reason})
			continue
		}
		final.Explains = q.Explains
		o.Kept, o.Reason = gate(final, o, p.MaxMissedShare)
		res.Provenance.Gates = append(res.Provenance.Gates, learnedpack.Gate{Entry: entry(q.Name), Gate: "holdout", Passed: o.Kept, Detail: o.Reason})
		if o.Kept {
			for _, b := range final.Buckets {
				if b.Routine {
					o.Routines = append(o.Routines, b.Describe(q.Name, p.Location))
				}
			}
			keep = append(keep, kept{final, usefulness(o.Holdout), len(res.Outcomes)})
		}
		res.Outcomes = append(res.Outcomes, o)
	}
	if read == 0 {
		return Result{}, fmt.Errorf("no series could be read (%s: %s)", res.Outcomes[0].Series, res.Outcomes[0].Reason)
	}
	// Fit the limit: the series whose routines explained the most held-out
	// hours stay; a model may only order the near-ties at the cut.
	for _, k := range fitSeries(ctx, p, keep, &res) {
		res.Routines.Series = append(res.Routines.Series, k.series)
	}
	sort.Slice(res.Routines.Series, func(i, j int) bool { return res.Routines.Series[i].Name < res.Routines.Series[j].Name })
	if p.Namer != nil {
		for i := range res.Outcomes {
			o := &res.Outcomes[i]
			if !o.Kept || len(o.Routines) == 0 || len(res.Provenance.Notes) >= learnedpack.MaxNotes {
				continue
			}
			text, err := p.Namer.Note(ctx, "learn", p.NamerSystem, NamePrompt(o.Series, o.Routines), 120)
			if err != nil || text == "" {
				continue
			}
			o.Note = Clean(text)
			if o.Note == "" {
				continue
			}
			res.Provenance.Notes = append(res.Provenance.Notes, learnedpack.Note{Entry: entry(o.Series), Text: o.Note, Provider: p.NamerProvider, Model: p.NamerModel, Template: p.NamerTemplate})
		}
	}
	return res, nil
}

// gate keeps a series whose final learning has a routine, whose routines
// held on the newest held-out window that checked them (at most maxMissed
// of the routine hours missed), and on at least half of all windows: a
// company that changed its routine keeps a place, an erratic series does
// not.
func gate(s routine.Series, o Outcome, maxMissed float64) (bool, string) {
	routines := 0
	for _, b := range s.Buckets {
		if b.Routine {
			routines++
		}
	}
	if routines == 0 {
		return false, "no hour repeats on most recent days: nothing to learn"
	}
	h := o.Holdout
	expected := h.Explained + h.Above + h.Below
	if expected < minHoldoutRoutineHrs || o.Folds == 0 {
		return false, "too new: no held-out window has checked its routines yet"
	}
	if !o.LatestHeld {
		return false, fmt.Sprintf("did not hold on the most recent held-out window (more than %.0f%% of its routine hours missed)", maxMissed*100)
	}
	if float64(h.Above) > maxAboveShare*float64(expected) {
		return false, fmt.Sprintf("weak: exceeded at %d of %d routine hours held out (more than %.0f%%)", h.Above, expected, maxAboveShare*100)
	}
	if 2*o.Held < o.Folds {
		return false, fmt.Sprintf("unstable: held on only %d of %d held-out windows", o.Held, o.Folds)
	}
	return true, fmt.Sprintf("held on %d of %d held-out windows: %d of %d routine hours explained, %d above, %d missed", o.Held, o.Folds, h.Explained, expected, h.Above, h.Below)
}

// maxAboveShare is the largest share of held-out routine hours a series
// may exceed and still be kept: a routine exceeded that often does not
// describe the hour.
const maxAboveShare = 0.25

// DefaultLearnDays is Plan.LearnDays' default.
const DefaultLearnDays = 28

type fold struct{ trainFrom, testFrom, testTo time.Time }

// walkForward lays held-out windows back from now, newest first, each
// after LearnDays of training, while the history from start holds them.
func walkForward(now, start time.Time, learnDays, holdoutDays int) []fold {
	var out []fold
	for testTo := now; ; testTo = testTo.AddDate(0, 0, -holdoutDays) {
		testFrom := testTo.AddDate(0, 0, -holdoutDays)
		trainFrom := testFrom.AddDate(0, 0, -learnDays)
		if trainFrom.Before(start) {
			return out
		}
		out = append(out, fold{trainFrom, testFrom, testTo})
	}
}

// between is the points in [from, to).
func between(points []routine.Point, from, to time.Time) []routine.Point {
	var out []routine.Point
	for _, p := range points {
		if !p.At.Before(from) && p.At.Before(to) {
			out = append(out, p)
		}
	}
	return out
}

func addHoldout(a, b routine.Holdout) routine.Holdout {
	if a.Series == "" {
		a.Series = b.Series
	}
	a.Hours += b.Hours
	a.Active += b.Active
	a.Explained += b.Explained
	a.Above += b.Above
	a.Unexplained += b.Unexplained
	a.Below += b.Below
	if len(a.Examples) < 12 {
		a.Examples = append(a.Examples, b.Examples[:min(len(b.Examples), 12-len(a.Examples))]...)
	}
	return a
}

// usefulness ranks a kept series: held-out hours explained, less those
// the routine missed.
func usefulness(h routine.Holdout) float64 {
	return float64(h.Explained) - 2*float64(h.Below)
}

func entry(series string) string {
	return "routine:" + strings.ToLower(series)
}

// NamePrompt is the only text a model sees: the series name and the
// routines' hours and typical values, all computed here.
func NamePrompt(series string, routines []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Series: %s\nLearned routines (hour windows in the company's time zone, typical value, days seen):\n", evidence.SafeText(series, 64))
	for i, r := range routines {
		if i == 12 {
			fmt.Fprintf(&b, "- and %d more hours\n", len(routines)-i)
			break
		}
		fmt.Fprintf(&b, "- %s\n", evidence.SafeText(r, 160))
	}
	return b.String()
}

// Clean bounds a model note: one line, redacted, no control characters,
// at most learnedpack.MaxNoteBytes, and no command lines.
func Clean(s string) string {
	s = evidence.SafeText(s, learnedpack.MaxNoteBytes)
	lower := strings.ToLower(s)
	for _, bad := range []string{"kubectl ", "helm ", "curl ", "rm -", "sudo ", "http://", "https://", "```"} {
		if strings.Contains(lower, bad) {
			return ""
		}
	}
	return s
}

// fetchParallel is how many series are read at once.
const fetchParallel = 4

type fetched struct {
	points []routine.Point
	err    error
}

// fetchAll reads every query, fetchParallel at a time, keeping their
// order.
func fetchAll(ctx context.Context, fetch Fetcher, queries []Query, start, end time.Time) []fetched {
	out := make([]fetched, len(queries))
	sem := make(chan struct{}, fetchParallel)
	var wg sync.WaitGroup
	for i, q := range queries {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			started := time.Now()
			out[i].points, out[i].err = fetch(ctx, q.Query, start, end)
			took := logx.Duration(time.Since(started))
			if out[i].err != nil {
				// One line per unreadable series: there are at most
				// routine.MaxSeries of them, and each names its own cause.
				logx.From(ctx).Named("learn").Warnf("series %s could not be read after %s: %s", q.Name, took, gateDetail(out[i].err.Error()))
				return
			}
			logx.From(ctx).Named("learn").Debugf("series %s: %d hourly point(s) read in %s", q.Name, len(out[i].points), took)
		}()
	}
	wg.Wait()
	return out
}

// gateDetail makes an error text fit a gate record: one line without
// control characters, at most 1024 bytes. A query backend's error body can
// span lines.
func gateDetail(s string) string { return evidence.SafeText(s, 1024) }
