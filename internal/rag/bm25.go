package rag

import (
	"math"
	"sort"
)

// Okapi BM25 parameters: the common defaults, which need no tuning data.
const (
	BM25K1 = 1.2
	BM25B  = 0.75
)

type posting struct {
	doc int
	tf  int
}

// BM25 is an in-memory inverted index over a bounded corpus. It is rebuilt
// per query process from stored chunks; at the corpus bound (MaxChunks)
// that costs milliseconds and avoids persisting a second copy of the text.
type BM25 struct {
	postings map[string][]posting
	docLen   []int
	avgLen   float64
}

// NewBM25 indexes one token list per document; index positions are the
// document identifiers used by Scores.
func NewBM25(docs [][]string) *BM25 {
	idx := &BM25{postings: make(map[string][]posting), docLen: make([]int, len(docs))}
	total := 0
	for i, tokens := range docs {
		idx.docLen[i] = len(tokens)
		total += len(tokens)
		counts := make(map[string]int, len(tokens))
		for _, t := range tokens {
			counts[t]++
		}
		terms := make([]string, 0, len(counts))
		for t := range counts {
			terms = append(terms, t)
		}
		sort.Strings(terms)
		for _, t := range terms {
			idx.postings[t] = append(idx.postings[t], posting{doc: i, tf: counts[t]})
		}
	}
	if len(docs) > 0 {
		idx.avgLen = float64(total) / float64(len(docs))
	}
	return idx
}

// Len returns the number of indexed documents.
func (idx *BM25) Len() int { return len(idx.docLen) }

// Scores returns the BM25 score of every document for the unique terms of
// query; documents that share no term score 0.
//
//	idf(t)   = ln(1 + (N - df + 0.5) / (df + 0.5))
//	score(d) = sum idf(t) * tf * (k1 + 1) / (tf + k1 * (1 - b + b * |d| / avgdl))
func (idx *BM25) Scores(query []string) []float64 {
	scores := make([]float64, len(idx.docLen))
	if len(idx.docLen) == 0 || idx.avgLen == 0 {
		return scores
	}
	n := float64(len(idx.docLen))
	seen := make(map[string]bool, len(query))
	for _, term := range query {
		if seen[term] {
			continue
		}
		seen[term] = true
		list := idx.postings[term]
		if len(list) == 0 {
			continue
		}
		df := float64(len(list))
		idf := math.Log(1 + (n-df+0.5)/(df+0.5))
		for _, p := range list {
			tf := float64(p.tf)
			norm := BM25K1 * (1 - BM25B + BM25B*float64(idx.docLen[p.doc])/idx.avgLen)
			scores[p.doc] += idf * tf * (BM25K1 + 1) / (tf + norm)
		}
	}
	return scores
}
