package mlforest

import "testing"

// stableVector is a healthy Pod sample: all dimensions zero.
func stableVector() Vector { return Vector{0, 0, 0, 0} }

func TestObserveReportsInsufficientBaselineDuringTheFirstWindow(t *testing.T) {
	f := newForest(1, DefaultTrees, DefaultDepth, 10)
	for i := 0; i < 10; i++ {
		obs := f.Observe(stableVector())
		if obs.Status != StatusInsufficientBaseline {
			t.Fatalf("sample %d: expected StatusInsufficientBaseline before the first window completes, got %v", i, obs)
		}
	}
}

// TestStableMultivariateBehaviorIsNeverFlagged: once warmed up, stable
// observations must never classify as anomalous.
func TestStableMultivariateBehaviorIsNeverFlagged(t *testing.T) {
	f := newForest(1, DefaultTrees, DefaultDepth, 10)
	for i := 0; i < 500; i++ {
		obs := f.Observe(stableVector())
		if obs.Status == StatusAnomalous {
			t.Fatalf("sample %d: stable repeated behavior flagged anomalous: %v", i, obs)
		}
	}
}

// TestARealOutlierIsFlaggedAndClassifiedByItsDrivingDimension checks both
// detection and attribution to the dimension that moved.
func TestARealOutlierIsFlaggedAndClassifiedByItsDrivingDimension(t *testing.T) {
	f := newForest(1, DefaultTrees, DefaultDepth, 10)
	for i := 0; i < 200; i++ {
		f.Observe(stableVector())
	}
	// Only OOM kills move.
	outlier := Vector{0, 5, 0, 0}
	obs := f.Observe(outlier)
	if obs.Status != StatusAnomalous {
		t.Fatalf("expected a sharp, isolated OOM-kill burst to be flagged anomalous, got %v", obs)
	}
	if obs.TopDimension != DimOOMKills.Name() {
		t.Fatalf("expected the oom-kills dimension classified as the cause, got %q (full: %v)", obs.TopDimension, obs)
	}
}

// TestARealOutlierOnADifferentDimensionIsClassifiedCorrectly repeats the
// previous test with restart-rate as the sole mover, ruling out a
// coincidental match.
func TestARealOutlierOnADifferentDimensionIsClassifiedCorrectly(t *testing.T) {
	f := newForest(2, DefaultTrees, DefaultDepth, 10)
	for i := 0; i < 200; i++ {
		f.Observe(stableVector())
	}
	outlier := Vector{15, 0, 0, 0}
	obs := f.Observe(outlier)
	if obs.Status != StatusAnomalous {
		t.Fatalf("expected a sharp restart-rate burst to be flagged anomalous, got %v", obs)
	}
	if obs.TopDimension != DimRestartRate.Name() {
		t.Fatalf("expected the restart-rate dimension classified as the cause, got %q (full: %v)", obs.TopDimension, obs)
	}
}

// TestGradualMultiDimensionalDriftIsEventuallyFlagged: a moderate shift in
// two dimensions at once (restarts and not-ready) must be flagged.
func TestGradualMultiDimensionalDriftIsEventuallyFlagged(t *testing.T) {
	f := newForest(3, DefaultTrees, DefaultDepth, 10)
	for i := 0; i < 200; i++ {
		f.Observe(stableVector())
	}
	var sawAnomalous bool
	for i := 0; i < 30; i++ {
		obs := f.Observe(Vector{3, 0, 2, 0})
		if obs.Status == StatusAnomalous {
			sawAnomalous = true
		}
	}
	if !sawAnomalous {
		t.Fatal("expected a sustained, multi-dimension behavioral drift to eventually classify as anomalous")
	}
}

func TestRestoreReproducesIdenticalClassificationAfterCapture(t *testing.T) {
	f := newForest(7, DefaultTrees, DefaultDepth, 10)
	for i := 0; i < 250; i++ {
		f.Observe(stableVector())
	}
	st := f.Capture()
	restored := Restore(st)

	outlier := Vector{0, 5, 0, 0}
	want := f.Observe(outlier)
	got := restored.Observe(outlier)
	if got.Status != want.Status || got.TopDimension != want.TopDimension {
		t.Fatalf("restored forest classified differently: want %v, got %v", want, got)
	}
	if want.Score-got.Score > 1e-9 || got.Score-want.Score > 1e-9 {
		t.Fatalf("restored forest scored differently: want %v, got %v", want.Score, got.Score)
	}
}

func TestRestoreFallsBackToAFreshForestOnShapeMismatch(t *testing.T) {
	st := State{Seed: 1, NumTrees: DefaultTrees, Depth: DefaultDepth, Window: DefaultWindow, RefMass: [][]int32{{1, 2, 3}}}
	f := Restore(st)
	obs := f.Observe(stableVector())
	if obs.Status != StatusInsufficientBaseline {
		t.Fatalf("expected a mismatched State to fall back to a cold forest, got %v", obs)
	}
}

func TestDimensionValuesOutsideTheirRangeAreClampedNotRejected(t *testing.T) {
	f := newForest(1, DefaultTrees, DefaultDepth, 10)
	for i := 0; i < 200; i++ {
		f.Observe(stableVector())
	}
	obs := f.Observe(Vector{1000, 0, 0, 0})
	if obs.Status != StatusAnomalous {
		t.Fatalf("expected an out-of-range burst to still classify (clamped), got %v", obs)
	}
}
