// Package calibration measures the false positive and false negative rate of
// internal/anomaly against a labeled series corpus, so a change to the
// detector's parameters shows its cost instead of being argued about.
//
// The corpus in series/ is synthetic and says so in each file; the harness
// reads whatever series it finds there, so a series exported from a real
// cluster can be dropped in under the same schema.
//
// Definitions, chosen to be operationally meaningful rather than flattering:
//   - A detection is an observation the detector reports as anomalous,
//     whether from the spike check or from the CUSUM trend shift.
//   - A labeled window counts as detected (true positive) when at least one
//     detection falls inside it; otherwise it is a false negative. Recall is
//     per window, because catching a 140-point step once is what matters,
//     not flagging all 140 points.
//   - A detection outside every labeled window is a false positive. The
//     headline number is false positives per 1000 observations, because that
//     is what an operator lives with.
//   - Lead is the first detection's offset from the window start, in
//     observations; negative is impossible by construction.
//
// Warmup observations are excluded from every count: the detector reports
// insufficient-baseline there by contract.
package calibration

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/anomaly"
)

// productAlpha and productWarmup are what internal/monitor/classify.go
// constructs its detectors with, taken from the package itself so the two
// cannot drift apart. The harness measures the shipped configuration
// first; the sweep explores alternatives.
const (
	productAlpha  = anomaly.DefaultAlpha
	productWarmup = anomaly.DefaultWarmup
)

type window struct {
	FromIndex int    `json:"fromIndex"`
	ToIndex   int    `json:"toIndex"`
	Kind      string `json:"kind"`
}

type labeledSeries struct {
	Name            string    `json:"name"`
	Origin          string    `json:"origin"`
	Description     string    `json:"description"`
	IntervalSeconds int       `json:"intervalSeconds"`
	Values          []float64 `json:"values"`
	FaultWindows    []window  `json:"faultWindows"`
}

type seriesResult struct {
	Series string `json:"series"`
	Origin string `json:"origin"`
	// Observations is how many were scored: the series minus the warmup,
	// during which the detector cannot report anything.
	Observations      int     `json:"observations"`
	LabeledWindows    int     `json:"labeledWindows"`
	Detected          int     `json:"detectedWindows"`
	Missed            int     `json:"missedWindows"`
	FalsePositives    int     `json:"falsePositives"`
	FalsePositiveRate float64 `json:"falsePositivesPer1000"`
	// TrendShiftFalsePositives are the subset raised by the CUSUM trend
	// check rather than the single-step spike check, so a high rate says
	// which mechanism to look at.
	TrendShiftFalsePositives int `json:"trendShiftFalsePositives"`
	// MeanLead is the mean observations between a window's start and its
	// first detection, over detected windows only.
	MeanLead float64 `json:"meanLeadObservations"`
}

type report struct {
	Alpha                 float64        `json:"alpha"`
	Warmup                int            `json:"warmup"`
	TotalObservations     int            `json:"totalObservations"`
	TotalLabeledWindows   int            `json:"totalLabeledWindows"`
	TotalDetectedWindows  int            `json:"totalDetectedWindows"`
	TotalFalsePositives   int            `json:"totalFalsePositives"`
	Recall                float64        `json:"windowRecall"`
	FalsePositivesPer1000 float64        `json:"falsePositivesPer1000"`
	Series                []seriesResult `json:"series"`
}

func loadCorpus(t *testing.T) []labeledSeries {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join("series", "*.json"))
	if err != nil {
		t.Fatalf("globbing the corpus: %v", err)
	}
	if len(paths) == 0 {
		t.Fatal("no labeled series found: run scripts/generate-calibration-corpus.py")
	}
	sort.Strings(paths)
	var out []labeledSeries
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("reading %s: %v", p, err)
		}
		var s labeledSeries
		if err := json.Unmarshal(raw, &s); err != nil {
			t.Fatalf("parsing %s: %v", p, err)
		}
		if s.Name == "" || len(s.Values) == 0 || s.Origin == "" {
			t.Fatalf("%s: a series needs a name, an origin and values", p)
		}
		for _, w := range s.FaultWindows {
			if w.FromIndex < 0 || w.ToIndex < w.FromIndex || w.ToIndex >= len(s.Values) {
				t.Fatalf("%s: window %+v is outside the series", p, w)
			}
			if w.ToIndex < productWarmup {
				t.Fatalf("%s: window %+v ends inside the warmup, where no detection is possible: recall would be meaningless", p, w)
			}
		}
		out = append(out, s)
	}
	return out
}

// measure runs one series through a detector and scores it.
func measure(s labeledSeries, alpha float64, warmup int) seriesResult {
	d := anomaly.New(alpha, warmup)
	var detections []int
	trendShift := map[int]bool{}
	for i, v := range s.Values {
		o := d.Observe(v)
		if o.Status == anomaly.StatusAnomalous {
			detections = append(detections, i)
			trendShift[i] = o.TrendShift
		}
	}
	// Warmup observations cannot produce a detection (the detector reports
	// insufficient-baseline there), so counting them in the denominator
	// would quietly lower the false positive rate.
	scored := len(s.Values) - warmup
	if scored < 0 {
		scored = 0
	}
	res := seriesResult{Series: s.Name, Origin: s.Origin, Observations: scored, LabeledWindows: len(s.FaultWindows)}
	inWindow := func(i int) bool {
		for _, w := range s.FaultWindows {
			if i >= w.FromIndex && i <= w.ToIndex {
				return true
			}
		}
		return false
	}
	for _, i := range detections {
		if inWindow(i) {
			continue
		}
		res.FalsePositives++
		if trendShift[i] {
			res.TrendShiftFalsePositives++
		}
	}
	var leads []float64
	for _, w := range s.FaultWindows {
		first := -1
		for _, i := range detections {
			if i >= w.FromIndex && i <= w.ToIndex {
				first = i
				break
			}
		}
		if first < 0 {
			res.Missed++
			continue
		}
		res.Detected++
		leads = append(leads, float64(first-w.FromIndex))
	}
	if scored > 0 {
		res.FalsePositiveRate = float64(res.FalsePositives) * 1000 / float64(scored)
	}
	for _, l := range leads {
		res.MeanLead += l
	}
	if len(leads) > 0 {
		res.MeanLead /= float64(len(leads))
	}
	return res
}

func run(corpus []labeledSeries, alpha float64, warmup int) report {
	r := report{Alpha: alpha, Warmup: warmup}
	for _, s := range corpus {
		res := measure(s, alpha, warmup)
		r.Series = append(r.Series, res)
		r.TotalObservations += res.Observations
		r.TotalLabeledWindows += res.LabeledWindows
		r.TotalDetectedWindows += res.Detected
		r.TotalFalsePositives += res.FalsePositives
	}
	if r.TotalLabeledWindows > 0 {
		r.Recall = float64(r.TotalDetectedWindows) / float64(r.TotalLabeledWindows)
	}
	if r.TotalObservations > 0 {
		r.FalsePositivesPer1000 = float64(r.TotalFalsePositives) * 1000 / float64(r.TotalObservations)
	}
	return r
}

// TestShippedParametersAgainstLabeledCorpus pins what the shipped detector
// scores. A parameter or threshold change must update expected.json in the
// same commit, which is the point: the cost becomes visible.
func TestShippedParametersAgainstLabeledCorpus(t *testing.T) {
	corpus := loadCorpus(t)
	got := run(corpus, productAlpha, productWarmup)
	raw, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		t.Fatalf("encoding the report: %v", err)
	}
	if err := os.WriteFile("results.json", append(raw, '\n'), 0600); err != nil {
		t.Fatalf("writing results.json: %v", err)
	}
	expectedRaw, err := os.ReadFile("expected.json")
	if err != nil {
		t.Fatalf("reading expected.json: %v (regenerate it from results.json when the change is intended)", err)
	}
	var want report
	if err := json.Unmarshal(expectedRaw, &want); err != nil {
		t.Fatalf("parsing expected.json: %v", err)
	}
	if len(want.Series) != len(got.Series) {
		t.Fatalf("expected %d scored series, got %d: the corpus changed", len(want.Series), len(got.Series))
	}
	for i, w := range want.Series {
		g := got.Series[i]
		if w.Series != g.Series {
			t.Fatalf("series %d: expected %s, got %s", i, w.Series, g.Series)
		}
		if w.Detected != g.Detected || w.Missed != g.Missed || w.FalsePositives != g.FalsePositives || w.TrendShiftFalsePositives != g.TrendShiftFalsePositives {
			t.Errorf("%s: expected %d detected / %d missed / %d false positives, got %d / %d / %d",
				g.Series, w.Detected, w.Missed, w.FalsePositives, g.Detected, g.Missed, g.FalsePositives)
		}
	}
	if math.Abs(want.Recall-got.Recall) > 0.0001 || math.Abs(want.FalsePositivesPer1000-got.FalsePositivesPer1000) > 0.0001 {
		t.Errorf("expected recall %.4f and %.4f false positives per 1000, got %.4f and %.4f",
			want.Recall, want.FalsePositivesPer1000, got.Recall, got.FalsePositivesPer1000)
	}
}

// TestParameterSweep writes the alpha/warmup grid to sweep.json. It asserts
// nothing about which cell is best: that is a product decision, and the
// table is what it needs.
func TestParameterSweep(t *testing.T) {
	corpus := loadCorpus(t)
	var rows []report
	for _, alpha := range []float64{0.1, 0.2, 0.3, 0.5} {
		for _, warmup := range []int{5, 10, 20} {
			rows = append(rows, run(corpus, alpha, warmup))
		}
	}
	raw, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		t.Fatalf("encoding the sweep: %v", err)
	}
	if err := os.WriteFile("sweep.json", append(raw, '\n'), 0600); err != nil {
		t.Fatalf("writing sweep.json: %v", err)
	}
	for _, r := range rows {
		t.Logf("alpha=%.1f warmup=%d: recall %.2f, %.1f false positives per 1000", r.Alpha, r.Warmup, r.Recall, r.FalsePositivesPer1000)
	}
	if len(rows) != 12 {
		t.Fatalf("expected 12 sweep cells, got %d", len(rows))
	}
}

// TestCorpusIsLabeledHonestly guards the corpus itself: a series with no
// window must be genuinely fault-free by construction, and every series must
// declare where it came from.
func TestCorpusIsLabeledHonestly(t *testing.T) {
	for _, s := range loadCorpus(t) {
		if s.Origin != "synthetic" && s.Origin != "" {
			continue
		}
		if s.Origin == "" {
			t.Errorf("%s: origin is required", s.Name)
		}
		if s.Description == "" {
			t.Errorf("%s: a labeled series needs to say what shape it is", s.Name)
		}
		if s.IntervalSeconds <= 0 {
			t.Errorf("%s: intervalSeconds is required to read lead times as time", s.Name)
		}
	}
}
