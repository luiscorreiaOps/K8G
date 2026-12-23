package rag

import "math"

// Metrics are mean retrieval-quality scores over a query set, with binary
// relevance.
type Metrics struct {
	Queries   int     `json:"queries"`
	K         int     `json:"k"`
	RecallAtK float64 `json:"recallAtK"`
	MRR       float64 `json:"mrr"`
	NDCGAtK   float64 `json:"ndcgAtK"`
}

// RecallAtK is the fraction of relevant items found in the first k ranked.
func RecallAtK(ranked []string, relevant map[string]bool, k int) float64 {
	if len(relevant) == 0 || k <= 0 {
		return 0
	}
	found := 0
	for i, id := range ranked {
		if i == k {
			break
		}
		if relevant[id] {
			found++
		}
	}
	return float64(found) / float64(len(relevant))
}

// ReciprocalRank is 1/rank of the first relevant item, or 0 when none is
// ranked.
func ReciprocalRank(ranked []string, relevant map[string]bool) float64 {
	for i, id := range ranked {
		if relevant[id] {
			return 1 / float64(i+1)
		}
	}
	return 0
}

// NDCGAtK is DCG@k divided by the ideal DCG@k:
//
//	DCG@k = sum_{i=1..k} rel_i / log2(i + 1)
func NDCGAtK(ranked []string, relevant map[string]bool, k int) float64 {
	if len(relevant) == 0 || k <= 0 {
		return 0
	}
	dcg := 0.0
	for i, id := range ranked {
		if i == k {
			break
		}
		if relevant[id] {
			dcg += 1 / math.Log2(float64(i+2))
		}
	}
	ideal := 0.0
	for i := 0; i < min(k, len(relevant)); i++ {
		ideal += 1 / math.Log2(float64(i+2))
	}
	return dcg / ideal
}

// Evaluate averages the three metrics over aligned rankings and relevance
// sets.
func Evaluate(rankings [][]string, relevant []map[string]bool, k int) Metrics {
	m := Metrics{Queries: len(rankings), K: k}
	if len(rankings) == 0 || len(rankings) != len(relevant) {
		return m
	}
	for i, ranked := range rankings {
		m.RecallAtK += RecallAtK(ranked, relevant[i], k)
		m.MRR += ReciprocalRank(ranked, relevant[i])
		m.NDCGAtK += NDCGAtK(ranked, relevant[i], k)
	}
	n := float64(len(rankings))
	m.RecallAtK /= n
	m.MRR /= n
	m.NDCGAtK /= n
	return m
}
