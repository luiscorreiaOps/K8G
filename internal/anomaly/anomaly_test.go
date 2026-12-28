package anomaly

import (
	"math"
	"testing"
)

func TestWarmupNeverReportsNormalOrAnomalous(t *testing.T) {
	d := New(0.3, 5)
	for i := 0; i < 5; i++ {
		obs := d.Observe(10)
		if obs.Status != StatusInsufficientBaseline {
			t.Fatalf("observation %d: expected insufficient-baseline, got %s", i, obs.Status)
		}
	}
}

func TestStableSeriesClassifiesNormalAfterWarmup(t *testing.T) {
	d := New(0.3, 5)
	for i := 0; i < 6; i++ {
		d.Observe(10)
	}
	obs := d.Observe(10)
	if obs.Status != StatusNormal {
		t.Fatalf("expected normal for a flat series, got %s (z=%v)", obs.Status, obs.ZScore)
	}
}

func TestSpikeAfterWarmupIsAnomalous(t *testing.T) {
	d := New(0.3, 5)
	for _, v := range []float64{10, 11, 9, 10, 10, 10, 10} {
		d.Observe(v)
	}
	obs := d.Observe(50)
	if obs.Status != StatusAnomalous {
		t.Fatalf("expected a large spike to be anomalous, got %s", obs.Status)
	}
	if math.Abs(obs.ZScore) < 3 {
		t.Fatalf("expected |z| >= 3 for an anomalous classification, got %v", obs.ZScore)
	}
}

func TestClassificationUsesBaselineBeforeThisObservation(t *testing.T) {
	// The jump must be judged against the baseline before it, or a spike
	// could normalize itself.
	d := New(0.3, 5)
	for i := 0; i < 6; i++ {
		d.Observe(10)
	}
	first := d.Observe(1000)
	if first.Status != StatusAnomalous {
		t.Fatalf("first large jump must be anomalous against the old baseline, got %s", first.Status)
	}
	if first.Mean > 100 {
		t.Fatalf("reported mean must reflect the PRIOR baseline, not already include the jump: got %v", first.Mean)
	}
}

func TestFlatZeroDeviationBaselineDetectsAnyChange(t *testing.T) {
	// Before any observed variance, deviation is 0 and a z-score divide is
	// skipped; any change from the flat baseline must still be flagged.
	d := New(0.3, 5)
	for i := 0; i < 6; i++ {
		d.Observe(0)
	}
	obs := d.Observe(1)
	if obs.Status != StatusAnomalous {
		t.Fatalf("expected any change from a zero-deviation flat baseline to be anomalous, got %s", obs.Status)
	}
}

func TestCUSUMDetectsSustainedDriftWithoutAnySingleSpike(t *testing.T) {
	d := New(0.3, 5)
	// Noisy but stable baseline around 10, so deviation is nonzero.
	for _, v := range []float64{10, 11, 9, 10, 11, 9, 10, 11, 9} {
		d.Observe(v)
	}
	triggered := false
	for i := 0; i < 50; i++ {
		obs := d.Observe(12) // a small, sustained shift -- never alone a 3-sigma spike
		if math.Abs(obs.ZScore) >= 3 {
			t.Fatalf("step %d: a single-step spike defeats this test's premise (z=%v)", i, obs.ZScore)
		}
		if obs.TrendShift {
			triggered = true
			if obs.Status != StatusAnomalous {
				t.Fatalf("expected TrendShift to also classify as anomalous, got %s", obs.Status)
			}
			break
		}
	}
	if !triggered {
		t.Fatal("expected CUSUM to eventually flag a sustained small drift as a trend shift")
	}
}

func TestCUSUMDoesNotTriggerOnStableNoisySeries(t *testing.T) {
	d := New(0.3, 5)
	values := []float64{10, 11, 9, 10, 11, 9, 10, 11, 9, 10, 11, 9, 10, 11, 9, 10, 11, 9, 10, 11, 9, 10, 11, 9, 10}
	for _, v := range values {
		d.Observe(v)
	}
	for i := 0; i < 30; i++ {
		v := values[i%len(values)]
		obs := d.Observe(v)
		if obs.TrendShift {
			t.Fatalf("step %d: a repeating, zero-drift noisy series must never trigger a trend shift", i)
		}
	}
}

// TestSingleIncidentSpikeNeverMovesTheBaseline: an anomalous observation
// must not drag the baseline toward itself.
func TestSingleIncidentSpikeNeverMovesTheBaseline(t *testing.T) {
	d := New(0.3, 5)
	for _, v := range []float64{10, 11, 9, 10, 10, 10, 10} {
		d.Observe(v)
	}
	meanBefore := d.mean
	spike := d.Observe(50)
	if spike.Status != StatusAnomalous {
		t.Fatalf("expected the spike itself to be anomalous, got %s", spike.Status)
	}
	if spike.Recalibrated {
		t.Fatal("a single anomalous observation must never trigger recalibration")
	}
	if d.mean != meanBefore {
		t.Fatalf("expected the baseline mean to be untouched by a single incident spike: before=%v after=%v", meanBefore, d.mean)
	}
	normal := d.Observe(10)
	if normal.Status != StatusNormal {
		t.Fatalf("expected a return to the real baseline to classify as normal once the one-off spike passed, got %s", normal.Status)
	}
}

// TestSustainedShiftTriggersControlledRecalibration: warmup consecutive
// anomalous observations set Recalibrated and restart the warmup.
func TestSustainedShiftTriggersControlledRecalibration(t *testing.T) {
	d := New(0.3, 5)
	for i := 0; i < 6; i++ {
		d.Observe(10)
	}
	var recalibratedAt int = -1
	for i := 0; i < 5; i++ {
		obs := d.Observe(100)
		if obs.Recalibrated {
			recalibratedAt = i
			break
		}
	}
	if recalibratedAt == -1 {
		t.Fatal("expected a sustained shift lasting a full warmup's worth of observations to trigger a controlled recalibration")
	}
	obs := d.Observe(100)
	if obs.Status != StatusInsufficientBaseline {
		t.Fatalf("expected classification to restart at insufficient-baseline right after recalibration, got %s", obs.Status)
	}
}

// TestPartiallyAnomalousRunResetsWithoutRecalibrating: one normal
// observation resets the anomalous run, so separate incidents never add up
// to a recalibration.
func TestPartiallyAnomalousRunResetsWithoutRecalibrating(t *testing.T) {
	d := New(0.3, 5)
	for i := 0; i < 6; i++ {
		d.Observe(10)
	}
	for i := 0; i < 4; i++ {
		obs := d.Observe(100)
		if obs.Recalibrated {
			t.Fatalf("step %d: recalibrated before a full warmup-length run completed", i)
		}
	}
	// Normal relative to the untouched baseline; breaks the run.
	if obs := d.Observe(10); obs.Status != StatusNormal {
		t.Fatalf("expected the interrupting observation to read as normal against the untouched baseline, got %s", obs.Status)
	}
	for i := 0; i < 4; i++ {
		obs := d.Observe(100)
		if obs.Recalibrated {
			t.Fatalf("step %d after the reset: recalibrated before a fresh full warmup-length run completed", i)
		}
	}
}

func TestNewClampsInvalidParameters(t *testing.T) {
	d := New(-1, -5)
	// Should not panic and should still behave like a sane default detector.
	obs := d.Observe(1)
	if obs.Status != StatusInsufficientBaseline {
		t.Fatalf("expected insufficient-baseline on first observation, got %s", obs.Status)
	}
}

// TestZScoreIsScaledToSigmaNotToMeanAbsoluteDeviation pins both sides of
// the spike test with the conversion factor written out here rather than
// read from the package: the detector tracks a mean absolute deviation, and
// a |z| >= 3 threshold is a 3-sigma threshold only once that deviation is
// multiplied by sqrt(pi/2). Comparing against the raw deviation instead
// fires at 2.39 sigma, so the 2.6-sigma value below would be flagged.
func TestZScoreIsScaledToSigmaNotToMeanAbsoluteDeviation(t *testing.T) {
	const sqrtPiOver2 = 1.2533141373155003
	prefix := []float64{10, 12, 10, 12, 10, 12, 10, 12, 10, 12, 10, 12}
	build := func() (*Detector, float64, float64) {
		d := New(0.3, 5)
		for _, v := range prefix {
			d.Observe(v)
		}
		st := d.Capture()
		return d, st.Mean, st.Deviation * sqrtPiOver2
	}
	d, mean, sigma := build()
	if sigma <= 0 {
		t.Fatal("the prefix must leave a positive deviation, or neither side of this test means anything")
	}
	if obs := d.Observe(mean + 2.6*sigma); obs.Status != StatusNormal {
		t.Errorf("2.6 sigma must stay normal, got %s (z=%.2f)", obs.Status, obs.ZScore)
	}
	d, mean, sigma = build()
	if obs := d.Observe(mean + 3.4*sigma); obs.Status != StatusAnomalous {
		t.Errorf("3.4 sigma must be anomalous, got %s (z=%.2f)", obs.Status, obs.ZScore)
	}
}

// TestTrendShiftNeedsTheDecisionIntervalToHold pins cusumConfirm from both
// sides: the observation that first crosses the decision interval reports
// nothing and leaves the sums standing, and the crossing is reported once
// it has held cusumConfirm observations.
func TestTrendShiftNeedsTheDecisionIntervalToHold(t *testing.T) {
	d := New(0.3, 5)
	for _, v := range []float64{10, 11, 9, 10, 11, 9, 10, 11, 9, 10} {
		d.Observe(v)
	}
	crossed, reported := -1, -1
	for i := 0; i < 60 && crossed < 0; i++ {
		if d.Observe(14).TrendShift && reported < 0 {
			reported = i
		}
		if d.cusumHigh > cusumThreshold || d.cusumLow > cusumThreshold {
			crossed = i
		}
	}
	if crossed < 0 {
		t.Fatalf("no observation left the decision interval crossed (a trend shift was reported at step %d instead): a crossing must be counted, not reported on sight", reported)
	}
	if reported >= 0 {
		t.Fatalf("step %d reported a trend shift before the crossing held %d observations", reported, cusumConfirm)
	}
	for i := 1; i < cusumConfirm; i++ {
		obs := d.Observe(14)
		switch {
		case i == cusumConfirm-1 && !obs.TrendShift:
			t.Fatalf("a crossing held %d observations must report a trend shift", cusumConfirm)
		case i < cusumConfirm-1 && obs.TrendShift:
			t.Fatalf("observation %d after the crossing is still short of %d", i+1, cusumConfirm)
		}
	}
}

// TestReportedTrendShiftBecomesTheNewReference: a level that was already
// reported must not be reported again for as long as the series stays
// there, which is what a cycling series does on every pass.
func TestReportedTrendShiftBecomesTheNewReference(t *testing.T) {
	d := New(0.3, 5)
	for _, v := range []float64{10, 11, 9, 10, 11, 9, 10, 11, 9, 10} {
		d.Observe(v)
	}
	shifted := false
	for i := 0; i < 60 && !shifted; i++ {
		shifted = d.Observe(14).TrendShift
	}
	if !shifted {
		t.Fatal("expected a sustained step to be reported as a trend shift")
	}
	for i := 0; i < 60; i++ {
		if obs := d.Observe(14); obs.TrendShift {
			t.Fatalf("step %d: the same level must not be reported as a trend shift twice", i)
		}
	}
}

// TestRestoreCannotArmATrendShift: a hand-edited baseline file must not be
// able to make the next observation report a trend shift it did not earn.
func TestRestoreCannotArmATrendShift(t *testing.T) {
	for _, above := range []int{-3, cusumConfirm, cusumConfirm + 10} {
		d := Restore(State{Alpha: 0.3, Warmup: 5, Mean: 10, Deviation: 1, Initialized: true, Count: 50, CusumAbove: above})
		if d.cusumAbove != 0 {
			t.Errorf("CusumAbove %d must be refused, got %d", above, d.cusumAbove)
		}
	}
	d := Restore(State{Alpha: 0.3, Warmup: 5, Mean: 10, Deviation: 1, Initialized: true, Count: 50, CusumAbove: cusumConfirm - 1})
	if d.cusumAbove != cusumConfirm-1 {
		t.Errorf("a valid CusumAbove must survive a restore, got %d", d.cusumAbove)
	}
}
