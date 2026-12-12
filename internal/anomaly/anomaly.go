// Package anomaly implements explainable, non-ML behavioral baselines (EWMA
// mean and mean-absolute-deviation, i.e. an exponentially weighted analogue
// of a rolling median/MAD), preferring
// robust deterministic methods over mandatory model training. State is
// in-memory, scoped to one Detector instance for the lifetime of one process
// run -- there is no persistent, cross-run anomaly baseline or poisoning
// resistance beyond that.
package anomaly

import "math"

// cusumDriftK and cusumThreshold are expressed in standardized (z-score)
// units, so they stay scale-invariant across different series. These are the
// commonly cited defaults for a two-sided CUSUM control chart (an allowance
// of half a standard deviation, triggering at five).
const cusumDriftK = 0.5
const cusumThreshold = 5.0

// Detector tracks one numeric series incrementally.
type Detector struct {
	alpha               float64
	warmup              int
	mean                float64
	deviation           float64
	cusumHigh, cusumLow float64
	// referenceMean/referenceDeviation are frozen once, right as warmup
	// completes, and never updated again (unlike mean/deviation, which keep
	// adapting). CUSUM needs a fixed target to detect slow drift AWAY from
	// the originally learned baseline -- comparing against the continuously
	// adapting EWMA mean instead would let the baseline simply absorb a
	// sustained small shift within a few observations, defeating the point.
	referenceMean, referenceDeviation float64
	referenceSet                      bool
	count                             int
	initialized                       bool
	// consecutiveAnomalous counts the current unbroken run of Anomalous
	// classifications. It resets to 0 on any Normal/insufficient-baseline
	// observation. See Observe's own comment for why this exists.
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
	// TrendShift is a CUSUM signal: true when a sustained small drift has
	// accumulated past the trigger threshold, even though no single step's
	// |z| reached the spike detector's own 3-sigma bar. Complements the
	// spike check rather than replacing it -- a gradual degradation that
	// never has one big jump still shows up here.
	TrendShift bool `json:"trendShift,omitempty"`
	// Recalibrated is true exactly on the observation that triggered a
	// controlled baseline reset after a sustained anomalous run (see
	// Observe) -- a one-off incident spike never sets this, since the
	// mean/deviation/CUSUM state is left untouched for any anomalous run
	// shorter than a full warmup's worth of consecutive observations.
	Recalibrated bool `json:"recalibrated,omitempty"`
}

const (
	StatusInsufficientBaseline = "insufficient-baseline"
	StatusNormal               = "normal"
	StatusAnomalous            = "anomalous"
)

// Observe classifies value against the baseline as it stood BEFORE this
// observation, then updates the baseline. A value can never normalize
// itself into looking fine by shifting the mean first.
//
// The baseline is deliberately NOT updated from an Anomalous observation,
// unless an unbroken run of them has persisted for a full warmup's worth
// of consecutive observations: a single incident sample (a real spike, or
// a sustained-drift tick CUSUM just flagged) must never quietly shift the
// mean/deviation/CUSUM reference toward itself one observation at a time,
// which would let the very incident this detector exists to catch get
// silently absorbed as the new normal. A run that persists that long IS
// treated as genuine evidence of a real, sustained regime change -- but
// even then the recalibration is a deliberate, visible reset (Recalibrated
// becomes true on the observation that triggers it, and classification
// returns to insufficient-baseline for a fresh warmup period after it),
// never a quiet drift.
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
		// Normal, insufficient-baseline, or still within initial warmup:
		// learn as usual. This observation's own non-anomalous status is
		// also proof that any prior anomalous run did not pan out into a
		// sustained shift.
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

// State is a serializable snapshot of a Detector's internal baseline, so it
// can be persisted across process restarts (see internal/monitor's
// --baseline-file) and restored later to resume classifying against the
// exact same learned mean/deviation/CUSUM state rather than re-warming up
// from scratch every time a watch process happens to restart.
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
	// ConsecutiveAnomalous is omitted (zero) in a file written before this
	// field existed, which only ever under-counts a run already in
	// progress at save time -- it can delay a controlled recalibration by
	// a few observations after a restart, never cause one to trigger
	// early or spuriously.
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

// Restore builds a Detector from a previously Captured State. Alpha/Warmup
// are passed back through New's own validation (rather than trusted
// verbatim) since a State may have been round-tripped through a file an
// operator can edit -- an out-of-range value there must fall back to the
// same defaults a fresh New call would pick, not silently misclassify every
// subsequent observation.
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
