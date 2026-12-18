// Package mlforest implements a small, explainable, streaming multivariate
// anomaly classifier for a Pod's behavior over several signal dimensions at
// once (restart rate, OOM kills, not-ready containers, waiting containers),
// as opposed to internal/anomaly.Detector, which tracks exactly one
// univariate series (restart count) per resource with EWMA/MAD/CUSUM.
//
// This is deliberately NOT a literal implementation of Isolation Forest
// (Liu, Ting & Zhou 2008) or Half-Space Trees (Tan, Ting & Liu 2011),
// though it is directly inspired by both: like those methods it partitions
// the feature space with an ensemble of random binary trees and scores a
// point by how sparsely populated its leaf has been historically, which is
// what makes it "learn" normal multivariate behavior rather than apply a
// fixed rule. The simplification that makes a from-scratch, dependency-free
// Go implementation tractable and easy to test is: tree STRUCTURE (which
// dimension each node splits on, and where) is fixed at construction time
// from the Forest's seed and configured per-dimension ranges, independent
// of any observed data -- only each leaf's observation MASS is learned
// online. This trades the classic algorithms' fully data-driven partitioning
// for a simpler, fully reproducible structure (restoring a Forest from a
// seed plus persisted masses reconstructs byte-identical trees), at the
// cost of not adapting the partition boundaries themselves to the data's
// actual scale -- acceptable here because the four dimensions below have a
// known, bounded, small range (see DimensionRanges).
//
// Per the project's own anomaly-detection posture (see internal/anomaly
// and K8G-MASTER-SPEC.md): this is optional, explainable, and never the
// only signal -- internal/monitor.Classifier runs this alongside, never
// instead of, the existing per-dimension EWMA/CUSUM detector, and a
// mlforest Finding is exactly as advisory (never authoritative) as any
// other anomaly Finding in this project.
package mlforest

import (
	"fmt"
	"math"
	"math/rand"
)

// Dimension identifies one of the four fixed signal dimensions this
// package's feature vectors carry. Fixed (not a variable-length slice) so
// Vector, tree structure, and persisted masses never need a length/name
// to be carried alongside them -- the dimension's meaning is this constant.
type Dimension int

const (
	DimRestartRate Dimension = iota
	DimOOMKills
	DimNotReady
	DimWaiting
	NumDimensions
)

// Name returns the human-readable, stable name used in a Finding's
// classification text -- never an array index, which would be meaningless
// to an operator reading a report.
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

// dimensionRanges bounds each dimension's expected value, in log1p space
// (see featureValue), at construction time -- used only to lay out the
// fixed tree structure (see package doc). A real observation outside its
// raw dimension's range is clamped, not rejected -- an unusually large
// burst should still land in the extreme leaf of its dimension rather
// than panic or be silently dropped.
var dimensionRanges = [NumDimensions][2]float64{
	DimRestartRate: {0, math.Log1p(20)},
	DimOOMKills:    {0, math.Log1p(5)},
	DimNotReady:    {0, math.Log1p(5)},
	DimWaiting:     {0, math.Log1p(5)},
}

// featureValue maps a Vector's raw value for dim into the log1p-compressed
// space dimensionRanges and the tree partition actually operate in. Nearly
// every real sample is small (0-5 restarts/containers per interval); a
// plain linear bisection of a [0,20]-style range would spend most of its
// split budget distinguishing bursts nobody will ever see while a single
// fixed-width band covers the entire 0-5 "normal" neighborhood, making a
// small but real multi-dimension drift invisible until it happens to cross
// one of the few coarse linear thresholds. log1p concentrates resolution
// near zero instead, so even DefaultDepth=6 levels resolve small, gradual
// changes clustered where almost all legitimate traffic actually lives.
func featureValue(dim Dimension, raw float64) float64 {
	return clamp(math.Log1p(raw), dimensionRanges[dim])
}

// Vector is one observation: a Pod's behavior this sample, across every
// dimension at once, in RAW units (restart counts, container counts) --
// never pre-transformed by the caller. This package applies featureValue
// itself wherever a Vector is consulted.
type Vector [NumDimensions]float64

// DefaultTrees, DefaultDepth and DefaultWindow are this package's only
// tuning knobs. 20 trees of depth 6 (64 leaves each) keeps a Forest's
// persisted state to roughly 10KB (see State), well within the per-
// resource budget internal/monitor.maxTrackedResources already assumes;
// windowSize of 30 samples is a deliberately short reference period,
// since a watch loop already samples far more sparsely than a stream a
// classic HST deployment would see. 20 trees (rather than literature's
// more common 10-25 range's low end) is a deliberate choice: with only
// NumDimensions=4 possible split dimensions, a smaller ensemble has a
// real chance that too few trees ever split on the one dimension that
// actually moved, diluting the cross-tree average toward "normal" even
// for a genuine, large, single-dimension burst (see Observe's own
// comment on why the score is an average, not a minimum).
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

// path returns the sequence of nodes visited from root to leaf for v,
// deepest (the leaf itself) last. Returned slice length is always exactly
// the tree's depth plus one (every internal node on the way down, plus
// the leaf it ends at).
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

// Status mirrors internal/anomaly.Status's three-way shape: a Forest that
// has not yet completed one full reference window has no learned "normal"
// to compare against yet, and must say so rather than silently score every
// early observation as either normal or anomalous.
type Status int

const (
	StatusInsufficientBaseline Status = iota
	StatusNormal
	StatusAnomalous
)

// Observation is one Observe call's result.
type Observation struct {
	Status Status
	// Score is in (0, 1]: close to 0 means this Vector landed in regions
	// every tree has seen a lot of historically (normal), close to 1 means
	// every tree found it in a historically near-empty region (anomalous).
	Score float64
	// TopDimension is the single dimension that most explains why Score is
	// high -- the dimension whose split, somewhere along the ensemble's
	// paths, most often sent this Vector toward the less-populated side.
	// Empty when Status is not StatusAnomalous, or when no dimension shows
	// a clear imbalance (a genuinely diffuse, no-single-cause anomaly).
	TopDimension string
}

// Forest is the full online classifier for one resource's multivariate
// behavior. Not safe for concurrent use -- callers (internal/monitor)
// already serialize all Classify calls for a given sample.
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

// New builds a Forest with fresh (zero-mass) trees, deterministically
// structured from seed -- the same seed always reconstructs identical tree
// shapes, which is what lets Restore rebuild structure from persisted
// masses alone rather than needing to serialize the trees themselves.
func New(seed int64) *Forest {
	return newForest(seed, DefaultTrees, DefaultDepth, DefaultWindow)
}

func newForest(seed int64, numTrees, depth, window int) *Forest {
	rng := rand.New(rand.NewSource(seed))
	f := &Forest{seed: seed, numTrees: numTrees, depth: depth, window: window, threshold: 0.75}
	f.trees = make([]*tree, numTrees)
	for i := range f.trees {
		f.trees[i] = buildTree(rng, depth)
	}
	return f
}

// Observe inserts v into the current window and returns this sample's
// classification against whatever reference window (if any) came before
// it. Every Observe call -- whether or not it triggers a window swap --
// first increments every visited leaf's latent (current-window) mass, so
// the very next window's reference reflects this observation too.
func (f *Forest) Observe(v Vector) Observation {
	var imbalance [NumDimensions]float64
	var scoreSum float64
	anyRef := f.warmedUp
	for _, t := range f.trees {
		p := path(t.root, v)
		// Every node on the path -- not just the leaf -- accumulates mass:
		// an internal node's mass is "how many observations passed through
		// this subtree", which is what makes the sibling/chosen comparison
		// below (per-dimension imbalance, i.e. classification) meaningful.
		// Leaving internal nodes at a permanent zero mass (an earlier bug
		// here) made every such comparison vacuous (0 vs 0) and silently
		// broke TopDimension attribution while leaving Score unaffected.
		for _, n := range p {
			n.latMass++
		}
		leaf := p[len(p)-1]
		if f.warmedUp {
			// Averaged across trees, not the minimum: with only
			// NumDimensions=4 possible split choices and DefaultDepth=6
			// levels, a given tree has a non-trivial chance ((3/4)^6 ≈
			// 18%) of never once splitting on the one dimension that
			// actually moved, and so scoring that lone outlier as if it
			// were routine. A single such tree dominating a min() would
			// mask an otherwise unanimous anomalous verdict from the
			// other nine; the mean stays robust to one tree "missing"
			// the relevant dimension by chance, exactly the way
			// Isolation Forest's own ensemble score already averages
			// path length across its trees rather than taking an
			// extremum.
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
	// Each per-tree term is large (near 1) exactly when a leaf's
	// reference mass is small (rarely visited historically, i.e.
	// anomalous) and small (near 0) when refMass is large (well-
	// populated, i.e. normal); averaging across trees is what Score
	// actually is.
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

// State is a Forest's serializable snapshot (see Capture/Restore), stored
// in monitor.Baseline the same way internal/anomaly.State already is.
// Masses are flattened per tree in a fixed, deterministic traversal order
// (pre-order), so the same seed/depth always lines Restore's masses back
// up with the freshly rebuilt tree it belongs to.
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

// Restore rebuilds a Forest from a previously Captured State: tree
// structure is rebuilt fresh from st's own seed/depth (see package doc),
// then masses are replayed back onto it in the same pre-order traversal
// Capture used. A State whose shape does not match what st.Seed/Depth/
// NumTrees would freshly build (e.g. hand-edited or from an incompatible
// package version) falls back to a fresh, cold Forest rather than
// mismatching masses onto the wrong nodes.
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

// String is a compact debug form, never used in a Finding's own text.
func (o Observation) String() string {
	return fmt.Sprintf("status=%d score=%.3f top=%q", o.Status, o.Score, o.TopDimension)
}
