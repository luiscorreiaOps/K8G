// Package anomaly implements an explainable, deterministic baseline for one
// numeric series: EWMA mean and mean absolute deviation for spikes, plus a
// two-sided CUSUM for sustained drift. A Detector lives in memory; callers
// may persist it across restarts with Capture and Restore.
package anomaly

import "math"

// cusumDriftK and cusumThreshold are in z-score units, so they are
// scale-invariant. They are the common two-sided CUSUM defaults (allowance
// of half a standard deviation, decision interval of five).
const cusumDriftK = 0.5
const cusumThreshold = 5.0

// Detector tracks one numeric series incrementally.
type Detector struct {
	alpha               float64
	warmup              int
	mean                float64
	deviation           float64
	cusumHigh, cusumLow float64
	// referenceMean/referenceDeviation are frozen when warmup completes.
	// CUSUM needs a fixed target; the adapting EWMA mean would absorb a
	// sustained small shift within a few observations.
	referenceMean, referenceDeviation float64
	referenceSet                      bool
	count                             int
	initialized                       bool
	// consecutiveAnomalous is the current run of Anomalous results (see
	// Observe).
	consecutiveAnomalous int
}

// New creates a detector. alpha is the EWMA smoothing factor (0,1), default
// 0.3 if out of range; warmup is the minimum number of observations before
// any classification other than "insufficient-baseline" is returned,
// default 5 if less than 1.
func New(alpha float64, warmup int) *Detector {
	if alpha <= 0 || alpha >= 1 {
		alpha = 0.3
	}
	if warmup < 1 {
		warmup = 5
	}
	return &Detector{alpha: alpha, warmup: warmup}
}

type Observation struct {
	Status    string  `json:"status"`
	Value     float64 `json:"value"`
	Mean      float64 `json:"mean"`
	Deviation float64 `json:"deviation"`
	ZScore    float64 `json:"zScore,omitempty"`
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
		d.initialized = true
		result.Status = StatusInsufficientBaseline
		result.Mean = value
		return result
	}
	priorMean, priorDeviation := d.mean, d.deviation
	result.Mean, result.Deviation = priorMean, priorDeviation
	switch {
	case d.count <= d.warmup:
		result.Status = StatusInsufficientBaseline
	case priorDeviation > 0:
		z := (value - priorMean) / priorDeviation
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
		d.referenceMean, d.referenceDeviation = priorMean, priorDeviation
		d.referenceSet = true
	}
	if d.referenceSet && d.referenceDeviation > 0 {
		rz := (value - d.referenceMean) / d.referenceDeviation
		d.cusumHigh = math.Max(0, d.cusumHigh+rz-cusumDriftK)
		d.cusumLow = math.Max(0, d.cusumLow-rz-cusumDriftK)
		if d.cusumHigh > cusumThreshold || d.cusumLow > cusumThreshold {
			result.TrendShift = true
			result.Status = StatusAnomalous
			d.cusumHigh, d.cusumLow = 0, 0
		}
	}

	if result.Status != StatusAnomalous || d.count <= d.warmup {
		// Not anomalous (or still warming up): learn, and end any anomalous run.
		d.consecutiveAnomalous = 0
		diff := value - d.mean
		d.mean += d.alpha * diff
		d.deviation += d.alpha * (math.Abs(diff) - d.deviation)
		return result
	}

	d.consecutiveAnomalous++
	if d.consecutiveAnomalous >= d.warmup {
		d.mean = value
		d.deviation = 0
		d.cusumHigh, d.cusumLow = 0, 0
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
	Alpha              float64 `json:"alpha"`
	Warmup             int     `json:"warmup"`
	Mean               float64 `json:"mean"`
	Deviation          float64 `json:"deviation"`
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
}

// Capture returns a serializable snapshot of the detector's current state.
func (d *Detector) Capture() State {
	return State{
		Alpha: d.alpha, Warmup: d.warmup, Mean: d.mean, Deviation: d.deviation,
		CusumHigh: d.cusumHigh, CusumLow: d.cusumLow,
		ReferenceMean: d.referenceMean, ReferenceDeviation: d.referenceDeviation,
		ReferenceSet: d.referenceSet, Count: d.count, Initialized: d.initialized,
		ConsecutiveAnomalous: d.consecutiveAnomalous,
	}
}

// Restore builds a Detector from a captured State. Alpha and Warmup go
// through New's validation because the State may come from an edited file.
func Restore(s State) *Detector {
	d := New(s.Alpha, s.Warmup)
	d.mean, d.deviation = s.Mean, s.Deviation
	d.cusumHigh, d.cusumLow = s.CusumHigh, s.CusumLow
	d.referenceMean, d.referenceDeviation = s.ReferenceMean, s.ReferenceDeviation
	d.referenceSet = s.ReferenceSet
	d.count = s.Count
	d.initialized = s.Initialized
	d.consecutiveAnomalous = s.ConsecutiveAnomalous
	return d
}
