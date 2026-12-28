// Package anomaly implements an explainable, deterministic baseline for one
// numeric series: EWMA mean and mean absolute deviation for spikes, plus a
// two-sided CUSUM for sustained drift. tests/calibration measures what it
// costs: against the labeled corpus there, recall is 1.00 per fault window
// at 29.8 detections per 1000 observations outside any window, down from
// 171.6 before the scaling, confirmation and re-anchoring below. What is
// left is concentrated in the two series that cycle: this detector has no
// seasonality model, and a routine hour is what 'k8g learn' marks. A Detector lives in memory; callers
// may persist it across restarts with Capture and Restore.
package anomaly

import "math"

// cusumDriftK and cusumThreshold are in z-score units, so they are
// scale-invariant. They are the common two-sided CUSUM defaults (allowance
// of half a standard deviation, decision interval of five).
const cusumDriftK = 0.5
const cusumThreshold = 5.0

// referenceAlpha smooths the deviation the CUSUM reference uses. The
// spike check needs a responsive scale (it compares one step against the
// recent past), while CUSUM needs a stable one: an estimate that swings
// with every excursion makes ordinary noise cross the decision interval.
// Measured on tests/calibration, separating the two lowered the false
// positives the trend check raises.
const referenceAlpha = 0.1

// cusumConfirm is how many consecutive observations must keep the decision
// interval crossed before a trend shift is reported. A crossing that falls
// back on the next observation is a transient, not a sustained drift, and
// reporting it on sight was the largest single source of false positives
// measured by tests/calibration: 229 of the 405 detections outside a
// labeled window were trend shifts. The accumulated sums are not reset while waiting, so a real
// shift is reported cusumConfirm-1 observations later and never lost.
const cusumConfirm = 3

// madToSigma converts the mean absolute deviation this detector tracks into
// a standard deviation: for a normal distribution E|X-mean| = sigma *
// sqrt(2/pi), so sigma = mad * sqrt(pi/2). Without it the reported ZScore
// is not a z-score: a |z| >= 3 test against the raw deviation fires at
// 2.39 sigma, which is 7 times more often on normal noise.
var madToSigma = math.Sqrt(math.Pi / 2)

// DefaultAlpha and DefaultWarmup are the shipped parameters. Alpha is the
// cell tests/calibration measures lowest: at 0.3 the baseline absorbs an
// excursion fast enough that the scale estimate swings with it, which cost
// 42.9 detections per 1000 observations outside a labeled window against
// 29.8 at 0.1, with per-window recall 1.00 in both. They are the product's
// parameters, not a baseline file's: a restored file supplies learned
// state, never the smoothing.
const (
	DefaultAlpha  = 0.1
	DefaultWarmup = 5
)

// Detector tracks one numeric series incrementally.
type Detector struct {
	alpha     float64
	warmup    int
	mean      float64
	deviation float64
	// slowDeviation is the same mean absolute deviation smoothed with
	// referenceAlpha, used only as the CUSUM reference scale. slowCount is
	// how many observations it has absorbed: its first updates use 1/n
	// instead, so the estimate is an average of what it has actually seen.
	// A plain EWMA starting at zero reads far too low for its first
	// observations, and an under-read scale makes ordinary noise cross the
	// decision interval.
	slowDeviation       float64
	slowCount           int
	cusumHigh, cusumLow float64
	// referenceMean/referenceDeviation are the CUSUM target, set when
	// warmup completes and re-anchored to the current baseline whenever a
	// trend shift is reported. CUSUM needs a target that does not move with
	// every observation, or the adapting EWMA mean absorbs a sustained
	// small shift within a few observations; but a target that never moves
	// re-reports the same deviation forever on a series that cycles, which
	// tests/calibration showed is where most trend-shift false positives
	// came from.
	referenceMean, referenceDeviation float64
	referenceSet                      bool
	count                             int
	initialized                       bool
	// consecutiveAnomalous is the current run of Anomalous results (see
	// Observe).
	consecutiveAnomalous int
	// cusumAbove is the current run of observations with the decision
	// interval crossed (see cusumConfirm).
	cusumAbove int
}

// New creates a detector. alpha is the EWMA smoothing factor (0,1),
// DefaultAlpha if out of range; warmup is the minimum number of
// observations before any classification other than
// "insufficient-baseline" is returned, DefaultWarmup if less than 1.
func New(alpha float64, warmup int) *Detector {
	if alpha <= 0 || alpha >= 1 {
		alpha = DefaultAlpha
	}
	if warmup < 1 {
		warmup = DefaultWarmup
	}
	return &Detector{alpha: alpha, warmup: warmup}
}

type Observation struct {
	Status    string  `json:"status"`
	Value     float64 `json:"value"`
	Mean      float64 `json:"mean"`
	Deviation float64 `json:"deviation"`
	// ZScore is (value - mean) / sigma, with sigma estimated from the
	// tracked mean absolute deviation (see madToSigma). Deviation stays
	// the mean absolute deviation itself.
	ZScore float64 `json:"zScore,omitempty"`
	// TrendShift is set when CUSUM detects a sustained small drift that
	// no single step's |z| >= 3 spike check would catch.
	TrendShift bool `json:"trendShift,omitempty"`
	// Recalibrated is true on the observation that triggered a baseline
	// reset after a sustained anomalous run (see Observe).
	Recalibrated bool `json:"recalibrated,omitempty"`
}

const (
	StatusInsufficientBaseline = "insufficient-baseline"
	StatusNormal               = "normal"
	StatusAnomalous            = "anomalous"
)

// Observe classifies value against the baseline as it stood before this
// observation, then updates the baseline, so a value cannot normalize
// itself.
//
// Anomalous observations do not update the baseline, so an incident is not
// absorbed as the new normal. Only after warmup consecutive anomalous
// observations is the run treated as a regime change: the baseline is
// reset, Recalibrated is set, and a fresh warmup period follows.
func (d *Detector) Observe(value float64) Observation {
	d.count++
	result := Observation{Value: value}
	if !d.initialized {
		d.mean = value
		d.deviation = 0
		d.slowDeviation = 0
		d.slowCount = 0
		d.initialized = true
		result.Status = StatusInsufficientBaseline
		result.Mean = value
		return result
	}
	priorMean, priorDeviation, priorSlow := d.mean, d.deviation, d.slowDeviation
	result.Mean, result.Deviation = priorMean, priorDeviation
	switch {
	case d.count <= d.warmup:
		result.Status = StatusInsufficientBaseline
	case priorDeviation > 0:
		z := (value - priorMean) / (priorDeviation * madToSigma)
		result.ZScore = z
		if math.Abs(z) >= 3 {
			result.Status = StatusAnomalous
		} else {
			result.Status = StatusNormal
		}
	case value != priorMean:
		result.Status = StatusAnomalous
	default:
		result.Status = StatusNormal
	}
	if !d.referenceSet && d.count > d.warmup {
		d.referenceMean, d.referenceDeviation = priorMean, priorSlow
		d.referenceSet = true
	}
	if d.referenceSet && d.referenceDeviation > 0 {
		rz := (value - d.referenceMean) / (d.referenceDeviation * madToSigma)
		d.cusumHigh = math.Max(0, d.cusumHigh+rz-cusumDriftK)
		d.cusumLow = math.Max(0, d.cusumLow-rz-cusumDriftK)
		if d.cusumHigh > cusumThreshold || d.cusumLow > cusumThreshold {
			d.cusumAbove++
			if d.cusumAbove >= cusumConfirm {
				result.TrendShift = true
				result.Status = StatusAnomalous
				d.cusumHigh, d.cusumLow = 0, 0
				d.cusumAbove = 0
				// The shift is now the baseline to compare against: this
				// deviation has been reported once and must not be
				// reported again every time the series returns to it.
				d.referenceMean = priorMean
				if priorSlow > 0 {
					d.referenceDeviation = priorSlow
				}
			}
		} else {
			d.cusumAbove = 0
		}
	}

	if result.Status != StatusAnomalous || d.count <= d.warmup {
		// Not anomalous (or still warming up): learn, and end any anomalous run.
		d.consecutiveAnomalous = 0
		diff := value - d.mean
		d.mean += d.alpha * diff
		d.deviation += d.alpha * (math.Abs(diff) - d.deviation)
		d.slowCount++
		a := referenceAlpha
		if n := 1 / float64(d.slowCount); n > a {
			a = n
		}
		d.slowDeviation += a * (math.Abs(diff) - d.slowDeviation)
		return result
	}

	d.consecutiveAnomalous++
	if d.consecutiveAnomalous >= d.warmup {
		d.mean = value
		d.deviation = 0
		d.slowDeviation = 0
		d.slowCount = 0
		d.cusumHigh, d.cusumLow = 0, 0
		d.cusumAbove = 0
		d.referenceSet = false
		d.consecutiveAnomalous = 0
		d.count = 1
		result.Recalibrated = true
	}
	return result
}

// State is a serializable snapshot of a Detector, persisted by
// internal/monitor (--baseline-file) so a restart does not re-warm.
type State struct {
	Alpha     float64 `json:"alpha"`
	Warmup    int     `json:"warmup"`
	Mean      float64 `json:"mean"`
	Deviation float64 `json:"deviation"`
	// SlowDeviation may be absent from older files; zero then leaves the
	// stored reference scale in place until the next re-anchor.
	SlowDeviation float64 `json:"slowDeviation,omitempty"`
	// SlowCount may be absent from older files; zero then makes the next
	// observations re-average the reference scale instead of trusting a
	// value whose sample size is unknown.
	SlowCount          int     `json:"slowCount,omitempty"`
	CusumHigh          float64 `json:"cusumHigh"`
	CusumLow           float64 `json:"cusumLow"`
	ReferenceMean      float64 `json:"referenceMean"`
	ReferenceDeviation float64 `json:"referenceDeviation"`
	ReferenceSet       bool    `json:"referenceSet"`
	Count              int     `json:"count"`
	Initialized        bool    `json:"initialized"`
	// ConsecutiveAnomalous may be absent from older files; zero only delays
	// a recalibration, never triggers one early.
	ConsecutiveAnomalous int `json:"consecutiveAnomalous,omitempty"`
	// CusumAbove may be absent from older files; zero only delays a trend
	// shift by at most cusumConfirm-1 observations, never reports one early.
	CusumAbove int `json:"cusumAbove,omitempty"`
}

// Capture returns a serializable snapshot of the detector's current state.
func (d *Detector) Capture() State {
	return State{
		Alpha: d.alpha, Warmup: d.warmup, Mean: d.mean, Deviation: d.deviation,
		SlowDeviation: d.slowDeviation, SlowCount: d.slowCount,
		CusumHigh: d.cusumHigh, CusumLow: d.cusumLow,
		ReferenceMean: d.referenceMean, ReferenceDeviation: d.referenceDeviation,
		ReferenceSet: d.referenceSet, Count: d.count, Initialized: d.initialized,
		ConsecutiveAnomalous: d.consecutiveAnomalous,
		CusumAbove:           d.cusumAbove,
	}
}

// Restore builds a Detector from a captured State. Alpha and Warmup go
// through New's validation because the State may come from an edited file.
func Restore(s State) *Detector {
	d := New(s.Alpha, s.Warmup)
	d.mean, d.deviation = s.Mean, s.Deviation
	d.slowDeviation, d.slowCount = s.SlowDeviation, s.SlowCount
	if d.slowCount < 0 {
		d.slowCount = 0
	}
	d.cusumHigh, d.cusumLow = s.CusumHigh, s.CusumLow
	d.referenceMean, d.referenceDeviation = s.ReferenceMean, s.ReferenceDeviation
	d.referenceSet = s.ReferenceSet
	d.count = s.Count
	d.initialized = s.Initialized
	d.consecutiveAnomalous = s.ConsecutiveAnomalous
	d.cusumAbove = s.CusumAbove
	if d.cusumAbove < 0 || d.cusumAbove >= cusumConfirm {
		// An edited file cannot arm the next observation's trend shift.
		d.cusumAbove = 0
	}
	return d
}
