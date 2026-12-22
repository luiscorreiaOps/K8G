// Package mlforest implements a small, explainable, streaming multivariate
// anomaly classifier for a Pod's behavior across several signals at once
// (restart rate, OOM kills, not-ready and waiting containers). It
// complements internal/anomaly.Detector, which tracks one univariate series
// per resource.
//
// It is inspired by Isolation Forest (Liu, Ting & Zhou 2008) and Half-Space
// Trees (Tan, Ting & Liu 2011): an ensemble of random binary trees
// partitions the feature space and a point is scored by how sparsely its
// leaf was populated in the reference window. Unlike those algorithms, tree
// structure is fixed at construction from the seed and dimensionRanges;
// only node masses are learned online. That keeps state reproducible (a seed
// plus persisted masses rebuilds identical trees), at the cost of not
// adapting split points to the data, which is acceptable because every
// dimension has a small, known range.
//
// Findings from this package are advisory, like every anomaly signal;
// internal/monitor runs it alongside the univariate detector, not instead
// of it.
package mlforest

import (
	"fmt"
	"math"
	"math/rand"
)

// Dimension identifies one of the fixed signal dimensions of a Vector.
type Dimension int

const (
	DimRestartRate Dimension = iota
	DimOOMKills
	DimNotReady
	DimWaiting
	NumDimensions
)

// Name returns the stable name used in a Finding's classification text.
func (d Dimension) Name() string {
	switch d {
	case DimRestartRate:
		return "restart-rate"
	case DimOOMKills:
		return "oom-kills"
	case DimNotReady:
		return "not-ready-containers"
	case DimWaiting:
		return "waiting-containers"
	default:
		return "unknown"
	}
}

// dimensionRanges bounds each dimension in log1p space (see featureValue)
// and lays out the fixed tree structure. Out-of-range observations are
// clamped, so a large burst lands in the extreme leaf.
var dimensionRanges = [NumDimensions][2]float64{
	DimRestartRate: {0, math.Log1p(20)},
	DimOOMKills:    {0, math.Log1p(5)},
	DimNotReady:    {0, math.Log1p(5)},
	DimWaiting:     {0, math.Log1p(5)},
}

// featureValue maps a raw value for dim into clamped log1p space. Nearly all
// samples are small (0-5 per interval); log1p puts split resolution near
// zero, where linear bisection of a [0,20] range would leave small drifts
// invisible.
func featureValue(dim Dimension, raw float64) float64 {
	return clamp(math.Log1p(raw), dimensionRanges[dim])
}

// Vector is one observation of a Pod across all dimensions, in raw units
// (restart and container counts). The package applies featureValue itself.
type Vector [NumDimensions]float64

// DefaultTrees, DefaultDepth and DefaultWindow are the tuning knobs. 20
// trees of depth 6 (64 leaves each) keep persisted state around 10KB per
// resource. With only four split dimensions, fewer trees risk too few of
// them splitting on the dimension that moved. The 30-sample window is short
// because a watch loop samples sparsely.
const (
	DefaultTrees  = 20
	DefaultDepth  = 6
	DefaultWindow = 30
)

type box [NumDimensions][2]float64

type node struct {
	dim     Dimension
	split   float64
	left    *node
	right   *node
	refMass int32
	latMass int32
}

func (n *node) isLeaf() bool { return n.left == nil }

type tree struct {
	root *node
}

func buildTree(rng *rand.Rand, depth int) *tree {
	var b box
	copy(b[:], dimensionRanges[:])
	return &tree{root: buildNode(rng, b, depth)}
}

func buildNode(rng *rand.Rand, b box, depthRemaining int) *node {
	if depthRemaining <= 0 {
		return &node{}
	}
	dim := Dimension(rng.Intn(int(NumDimensions)))
	lo, hi := b[dim][0], b[dim][1]
	mid := lo + (hi-lo)/2
	n := &node{dim: dim, split: mid}
	left := b
	left[dim] = [2]float64{lo, mid}
	right := b
	right[dim] = [2]float64{mid, hi}
	n.left = buildNode(rng, left, depthRemaining-1)
	n.right = buildNode(rng, right, depthRemaining-1)
	return n
}

// path returns the nodes visited from root to leaf for v, leaf last
// (depth+1 nodes).
func path(n *node, v Vector) []*node {
	var p []*node
	for !n.isLeaf() {
		p = append(p, n)
		val := featureValue(n.dim, v[n.dim])
		if val < n.split {
			n = n.left
		} else {
			n = n.right
		}
	}
	return append(p, n)
}

func clamp(v float64, r [2]float64) float64 {
	if v < r[0] {
		return r[0]
	}
	if v > r[1] {
		return r[1]
	}
	return v
}

// Status mirrors internal/anomaly.Status. A Forest reports
// StatusInsufficientBaseline until one full reference window has completed.
type Status int

const (
	StatusInsufficientBaseline Status = iota
	StatusNormal
	StatusAnomalous
)

// Observation is one Observe call's result.
type Observation struct {
	Status Status
	// Score is in (0, 1]: near 0 when the Vector lands in well-populated
	// leaves (normal), near 1 when its leaves were nearly empty in the
	// reference window (anomalous).
	Score float64
	// TopDimension is the dimension whose splits most sent this Vector
	// toward the less-populated side. Empty unless Status is
	// StatusAnomalous and some dimension shows an imbalance.
	TopDimension string
}

// Forest is the online classifier for one resource. It is not safe for
// concurrent use.
type Forest struct {
	seed      int64
	numTrees  int
	depth     int
	window    int
	trees     []*tree
	sinceSwap int
	warmedUp  bool
	threshold float64
}

// New builds a Forest with zero-mass trees structured deterministically from
// seed, so Restore can rebuild the trees from the seed and persisted masses.
func New(seed int64) *Forest {
	return newForest(seed, DefaultTrees, DefaultDepth, DefaultWindow)
}

func newForest(seed int64, numTrees, depth, window int) *Forest {
	// #nosec G404 -- not security-sensitive: the generator sequence for a seed
	// is part of the persisted format.
	rng := rand.New(rand.NewSource(seed))
	f := &Forest{seed: seed, numTrees: numTrees, depth: depth, window: window, threshold: 0.75}
	f.trees = make([]*tree, numTrees)
	for i := range f.trees {
		f.trees[i] = buildTree(rng, depth)
	}
	return f
}

// Observe classifies v against the previous reference window, if any, and
// adds it to the current window's mass. When the window fills, current
// masses become the new reference.
func (f *Forest) Observe(v Vector) Observation {
	var imbalance [NumDimensions]float64
	var scoreSum float64
	anyRef := f.warmedUp
	for _, t := range f.trees {
		p := path(t.root, v)
		// Internal nodes accumulate mass too; the sibling comparison below
		// (TopDimension attribution) depends on it.
		for _, n := range p {
			n.latMass++
		}
		leaf := p[len(p)-1]
		if f.warmedUp {
			// Score is the mean across trees, not the minimum: a tree has
			// about an 18% chance ((3/4)^6) of never splitting on the
			// dimension that moved, and one such tree must not mask the
			// others' verdict.
			scoreSum += 1.0 / float64(1+leaf.refMass)
			for _, n := range p[:len(p)-1] {
				val := featureValue(n.dim, v[n.dim])
				var chosen, sibling *node
				if val < n.split {
					chosen, sibling = n.left, n.right
				} else {
					chosen, sibling = n.right, n.left
				}
				if sibling.refMass > chosen.refMass {
					imbalance[n.dim] += float64(sibling.refMass - chosen.refMass)
				}
			}
		}
	}
	f.sinceSwap++
	if f.sinceSwap >= f.window {
		for _, t := range f.trees {
			swapMasses(t.root)
		}
		f.sinceSwap = 0
		f.warmedUp = true
	}
	if !anyRef {
		return Observation{Status: StatusInsufficientBaseline}
	}
	score := scoreSum / float64(len(f.trees))
	obs := Observation{Score: score}
	if score >= f.threshold {
		obs.Status = StatusAnomalous
		obs.TopDimension = topDimension(imbalance)
	} else {
		obs.Status = StatusNormal
	}
	return obs
}

func topDimension(imbalance [NumDimensions]float64) string {
	best := -1.0
	var dim Dimension
	for d, v := range imbalance {
		if v > best {
			best = v
			dim = Dimension(d)
		}
	}
	if best <= 0 {
		return ""
	}
	return dim.Name()
}

func swapMasses(n *node) {
	if n == nil {
		return
	}
	n.refMass = n.latMass
	n.latMass = 0
	swapMasses(n.left)
	swapMasses(n.right)
}

// State is a Forest's serializable snapshot, stored in monitor.Baseline.
// Masses are flattened per tree in pre-order, matching the tree Restore
// rebuilds from the same seed and depth.
type State struct {
	Seed      int64     `json:"seed"`
	NumTrees  int       `json:"numTrees"`
	Depth     int       `json:"depth"`
	Window    int       `json:"window"`
	SinceSwap int       `json:"sinceSwap"`
	WarmedUp  bool      `json:"warmedUp"`
	RefMass   [][]int32 `json:"refMass"`
	LatMass   [][]int32 `json:"latMass"`
}

// Capture returns a snapshot of f's current masses, ready to persist.
func (f *Forest) Capture() State {
	st := State{
		Seed: f.seed, NumTrees: f.numTrees, Depth: f.depth, Window: f.window,
		SinceSwap: f.sinceSwap, WarmedUp: f.warmedUp,
		RefMass: make([][]int32, len(f.trees)),
		LatMass: make([][]int32, len(f.trees)),
	}
	for i, t := range f.trees {
		var ref, lat []int32
		collectMasses(t.root, &ref, &lat)
		st.RefMass[i] = ref
		st.LatMass[i] = lat
	}
	return st
}

func collectMasses(n *node, ref, lat *[]int32) {
	if n == nil {
		return
	}
	*ref = append(*ref, n.refMass)
	*lat = append(*lat, n.latMass)
	collectMasses(n.left, ref, lat)
	collectMasses(n.right, ref, lat)
}

// Restore rebuilds a Forest from a captured State: trees are rebuilt from
// the seed and depth, then masses are applied in pre-order. A State whose
// shape does not match the rebuilt trees yields a fresh, cold Forest rather
// than masses on the wrong nodes.
func Restore(st State) *Forest {
	f := newForest(st.Seed, st.NumTrees, st.Depth, st.Window)
	f.sinceSwap = st.SinceSwap
	f.warmedUp = st.WarmedUp
	if len(st.RefMass) != len(f.trees) || len(st.LatMass) != len(f.trees) {
		return newForest(st.Seed, st.NumTrees, st.Depth, st.Window)
	}
	for i, t := range f.trees {
		ri, li := 0, 0
		ok := applyMasses(t.root, st.RefMass[i], st.LatMass[i], &ri, &li)
		if !ok || ri != len(st.RefMass[i]) || li != len(st.LatMass[i]) {
			return newForest(st.Seed, st.NumTrees, st.Depth, st.Window)
		}
	}
	return f
}

func applyMasses(n *node, ref, lat []int32, ri, li *int) bool {
	if n == nil {
		return true
	}
	if *ri >= len(ref) || *li >= len(lat) {
		return false
	}
	n.refMass = ref[*ri]
	n.latMass = lat[*li]
	*ri++
	*li++
	if !applyMasses(n.left, ref, lat, ri, li) {
		return false
	}
	return applyMasses(n.right, ref, lat, ri, li)
}

// String is a compact debug form, not used in Finding text.
func (o Observation) String() string {
	return fmt.Sprintf("status=%d score=%.3f top=%q", o.Status, o.Score, o.TopDimension)
}
