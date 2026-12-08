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
	// A single huge jump must be judged against the OLD baseline, not a
	// baseline the jump itself just shifted -- otherwise a spike could
	// "normalize itself" by updating the mean first.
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

func TestNewClampsInvalidParameters(t *testing.T) {
	d := New(-1, -5)
	// Should not panic and should still behave like a sane default detector.
	obs := d.Observe(1)
	if obs.Status != StatusInsufficientBaseline {
		t.Fatalf("expected insufficient-baseline on first observation, got %s", obs.Status)
	}
}
