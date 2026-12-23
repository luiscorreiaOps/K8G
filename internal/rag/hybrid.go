package rag

import (
	"errors"
	"sort"
)

// RRFK is the Reciprocal Rank Fusion constant from Cormack et al. (2009).
// It damps the advantage of the very top ranks so one list cannot dominate.
const RRFK = 60

// ListDepth is how many entries of each ranked list take part in fusion.
const ListDepth = 100

// Item is one retrievable unit: a runbook chunk or a past-incident record.
type Item struct {
	ID string
	// Group is the unit diversity is applied to (the document ID for a
	// chunk) and the unit entity boosts name.
	Group string
	Text  string
	// Vector is the normalized embedding of Text, or nil when the item has
	// none for the query's model.
	Vector []float32
}

// Index holds a bounded set of items with their lexical index. Vector
// search is exact: at MaxChunks items a brute-force scan is a few
// milliseconds, and an approximate index would add a dependency, build
// time and recall loss without a measurable benefit at this size.
type Index struct {
	items      []Item
	bm25       *BM25
	dimensions int
}

// NewIndex tokenizes and indexes items. Every non-nil vector must have the
// same dimensions; mixing models in one index is rejected.
func NewIndex(items []Item) (*Index, error) {
	if len(items) > MaxChunks {
		return nil, errors.New("rag: index exceeds the item bound")
	}
	tokens := make([][]string, len(items))
	dims := 0
	for i, it := range items {
		tokens[i] = Tokenize(it.Text)
		if it.Vector == nil {
			continue
		}
		if dims == 0 {
			dims = len(it.Vector)
		} else if len(it.Vector) != dims {
			return nil, errors.New("rag: index mixes vector dimensions")
		}
	}
	return &Index{items: items, bm25: NewBM25(tokens), dimensions: dims}, nil
}

// Items returns the indexed items in index order.
func (ix *Index) Items() []Item { return ix.items }

// Dimensions returns the vector dimensions of the index, or 0 when no item
// has a vector.
func (ix *Index) Dimensions() int { return ix.dimensions }

// Query describes one retrieval.
type Query struct {
	Text string
	// Vector is the normalized query embedding; nil means lexical only.
	Vector []float32
	// BoostGroups lists groups in rank order (for example documents that
	// link the investigated Kubernetes resource). Every item of the group
	// at position i takes rank i+1 in an extra fused list.
	BoostGroups []string
	Limit       int
	// MaxPerGroup caps results per group so one long document cannot fill
	// every slot; 0 means 2.
	MaxPerGroup int
}

// Result is one fused hit with the evidence for its rank. A rank of 0
// means the item was not in that list.
type Result struct {
	Item        Item    `json:"-"`
	Position    int     `json:"-"`
	Score       float64 `json:"fusedScore"`
	BM25Rank    int     `json:"bm25Rank,omitempty"`
	BM25Score   float64 `json:"bm25Score,omitempty"`
	VectorRank  int     `json:"vectorRank,omitempty"`
	VectorScore float64 `json:"vectorScore,omitempty"`
	BoostRank   int     `json:"entityRank,omitempty"`
}

// Search fuses the BM25 ranking, the cosine ranking (when the query has a
// vector) and the boost list with Reciprocal Rank Fusion:
//
//	score(d) = sum over lists L containing d of 1 / (RRFK + rank_L(d))
//
// RRF uses ranks only, so BM25 scores and cosine similarities need no
// calibration against each other. Ties break by index order, which callers
// keep deterministic.
func (ix *Index) Search(q Query) []Result {
	limit := q.Limit
	if limit <= 0 {
		limit = 5
	}
	perGroup := q.MaxPerGroup
	if perGroup <= 0 {
		perGroup = 2
	}
	byPos := make(map[int]*Result)
	get := func(pos int) *Result {
		r, ok := byPos[pos]
		if !ok {
			r = &Result{Item: ix.items[pos], Position: pos}
			byPos[pos] = r
		}
		return r
	}

	lexical := ix.bm25.Scores(Tokenize(q.Text))
	for rank, pos := range topPositive(lexical, ListDepth) {
		r := get(pos)
		r.BM25Rank, r.BM25Score = rank+1, lexical[pos]
		r.Score += 1.0 / float64(RRFK+rank+1)
	}

	if q.Vector != nil && len(q.Vector) == ix.dimensions {
		cosine := make([]float64, len(ix.items))
		has := make([]bool, len(ix.items))
		for i, it := range ix.items {
			if it.Vector != nil {
				cosine[i], has[i] = Dot(q.Vector, it.Vector), true
			}
		}
		for rank, pos := range topPresent(cosine, has, ListDepth) {
			r := get(pos)
			r.VectorRank, r.VectorScore = rank+1, cosine[pos]
			r.Score += 1.0 / float64(RRFK+rank+1)
		}
	}

	if len(q.BoostGroups) > 0 {
		boost := make(map[string]int, len(q.BoostGroups))
		for i, g := range q.BoostGroups {
			if _, dup := boost[g]; !dup {
				boost[g] = i + 1
			}
		}
		for pos, it := range ix.items {
			if rank, ok := boost[it.Group]; ok {
				r := get(pos)
				r.BoostRank = rank
				r.Score += 1.0 / float64(RRFK+rank)
			}
		}
	}

	fused := make([]*Result, 0, len(byPos))
	for _, r := range byPos {
		fused = append(fused, r)
	}
	sort.Slice(fused, func(i, j int) bool {
		if fused[i].Score != fused[j].Score {
			return fused[i].Score > fused[j].Score
		}
		return fused[i].Position < fused[j].Position
	})
	perGroupCount := make(map[string]int)
	out := make([]Result, 0, limit)
	for _, r := range fused {
		if perGroupCount[r.Item.Group] >= perGroup {
			continue
		}
		perGroupCount[r.Item.Group]++
		out = append(out, *r)
		if len(out) == limit {
			break
		}
	}
	return out
}

// HasVectors reports whether any item carries a vector.
func (ix *Index) HasVectors() bool { return ix.dimensions > 0 }

// topPositive returns the positions of the n largest strictly positive
// scores, best first, ties by position.
func topPositive(scores []float64, n int) []int {
	positions := make([]int, 0)
	for i, s := range scores {
		if s > 0 {
			positions = append(positions, i)
		}
	}
	return topOf(positions, scores, n)
}

func topPresent(scores []float64, present []bool, n int) []int {
	positions := make([]int, 0)
	for i := range scores {
		if present[i] {
			positions = append(positions, i)
		}
	}
	return topOf(positions, scores, n)
}

func topOf(positions []int, scores []float64, n int) []int {
	sort.SliceStable(positions, func(i, j int) bool {
		return scores[positions[i]] > scores[positions[j]]
	})
	if len(positions) > n {
		positions = positions[:n]
	}
	return positions
}

// Groups returns the distinct groups of results in rank order; evaluation
// ranks documents, not chunks.
func Groups(results []Result) []string {
	seen := make(map[string]bool, len(results))
	out := make([]string, 0, len(results))
	for _, r := range results {
		if !seen[r.Item.Group] {
			seen[r.Item.Group] = true
			out = append(out, r.Item.Group)
		}
	}
	return out
}
