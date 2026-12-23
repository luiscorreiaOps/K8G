package ranking

import (
	"math"
	"sort"
)

// Metrics summarizes a model on a set of labels. Every label counts once,
// whatever its training weight.
type Metrics struct {
	Examples   int     `json:"examples"`
	Positives  int     `json:"positives"`
	AUC        float64 `json:"auc"`
	NDCG10     float64 `json:"ndcg10"`
	Precision5 float64 `json:"precision5"`
	LogLoss    float64 `json:"logLoss"`
	Brier      float64 `json:"brier"`
	// ECE is the expected calibration error over ten equal-width bins.
	ECE float64 `json:"ece"`
}

// Evaluate scores examples with m and computes Metrics. Items are ranked by
// score, ties in input order, so results are deterministic.
func Evaluate(m Model, examples []Example) Metrics {
	scores := make([]float64, len(examples))
	labels := make([]float64, len(examples))
	for i, e := range examples {
		scores[i] = m.Score(e.X)
		labels[i] = e.Y
	}
	return computeMetrics(scores, labels)
}

func computeMetrics(scores, labels []float64) Metrics {
	n := len(scores)
	out := Metrics{Examples: n}
	if n == 0 {
		return out
	}
	var logLoss, brier float64
	for i := range scores {
		if labels[i] == 1 {
			out.Positives++
		}
		p := math.Min(math.Max(scores[i], 1e-12), 1-1e-12)
		logLoss -= labels[i]*math.Log(p) + (1-labels[i])*math.Log(1-p)
		brier += (scores[i] - labels[i]) * (scores[i] - labels[i])
	}
	out.LogLoss = round6(logLoss / float64(n))
	out.Brier = round6(brier / float64(n))
	out.AUC = round6(AUC(scores, labels))
	out.NDCG10 = round6(NDCG(scores, labels, 10))
	out.Precision5 = round6(PrecisionAt(scores, labels, 5))
	out.ECE = round6(ECE(scores, labels, 10))
	return out
}

// AUC is the ROC AUC by the rank-sum (Mann-Whitney) statistic, with tied
// scores counting one half. It is 0.5 when either class is absent.
func AUC(scores, labels []float64) float64 {
	n := len(scores)
	idx := make([]int, n)
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool { return scores[idx[a]] < scores[idx[b]] })
	var positives, rankSum float64
	for i := 0; i < n; {
		j := i
		for j < n && scores[idx[j]] == scores[idx[i]] {
			j++
		}
		averageRank := float64(i+j+1) / 2 // 1-based ranks i+1..j
		for k := i; k < j; k++ {
			if labels[idx[k]] == 1 {
				positives++
				rankSum += averageRank
			}
		}
		i = j
	}
	negatives := float64(n) - positives
	if positives == 0 || negatives == 0 {
		return 0.5
	}
	return (rankSum - positives*(positives+1)/2) / (positives * negatives)
}

// rankedOrder returns indexes by descending score, ties in input order.
func rankedOrder(scores []float64) []int {
	idx := make([]int, len(scores))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool { return scores[idx[a]] > scores[idx[b]] })
	return idx
}

// NDCG is the normalized discounted cumulative gain of the top k with
// binary relevance. It is 0 when there is no positive label.
func NDCG(scores, labels []float64, k int) float64 {
	order := rankedOrder(scores)
	var dcg, ideal float64
	positives := 0
	for _, l := range labels {
		if l == 1 {
			positives++
		}
	}
	for i := 0; i < k && i < len(order); i++ {
		discount := 1 / math.Log2(float64(i)+2)
		dcg += labels[order[i]] * discount
		if i < positives {
			ideal += discount
		}
	}
	if ideal == 0 {
		return 0
	}
	return dcg / ideal
}

// PrecisionAt is the share of positives among the top k (or all, if fewer).
func PrecisionAt(scores, labels []float64, k int) float64 {
	order := rankedOrder(scores)
	if len(order) < k {
		k = len(order)
	}
	if k == 0 {
		return 0
	}
	var hits float64
	for _, i := range order[:k] {
		hits += labels[i]
	}
	return hits / float64(k)
}

// ECE is the expected calibration error with bins equal-width bins: the
// label-weighted gap between mean predicted probability and observed rate.
func ECE(scores, labels []float64, bins int) float64 {
	if len(scores) == 0 || bins < 1 {
		return 0
	}
	count := make([]float64, bins)
	sumP := make([]float64, bins)
	sumY := make([]float64, bins)
	for i, p := range scores {
		b := int(p * float64(bins))
		if b >= bins {
			b = bins - 1
		}
		if b < 0 {
			b = 0
		}
		count[b]++
		sumP[b] += p
		sumY[b] += labels[i]
	}
	var ece float64
	for b := range count {
		if count[b] == 0 {
			continue
		}
		ece += count[b] / float64(len(scores)) * math.Abs(sumP[b]/count[b]-sumY[b]/count[b])
	}
	return ece
}

// minHoldout is the smallest holdout TimeSplit produces, in incidents, so
// metrics are not computed on two or three of them.
const minHoldout = 6

// TimeSplit splits chronologically ordered examples by incident. Incidents
// are ordered by their first label and the newest 20% (at least minHoldout,
// at most half) form the holdout. Every label of an incident goes to the
// side of its first label: one incident can carry several labels (different
// actors or sources) with the same vector, and splitting them would score
// the holdout on vectors the model was trained on. No training incident was
// first labeled after a holdout incident. An example without an incident ID
// is its own incident. Both splits keep the input order.
func TimeSplit(examples []Example) (train, holdout []Example) {
	group := make([]int, len(examples))
	first := map[string]int{}
	n := 0
	for i, e := range examples {
		if e.IncidentID == "" {
			group[i] = n
			n++
			continue
		}
		g, ok := first[e.IncidentID]
		if !ok {
			g = n
			first[e.IncidentID] = g
			n++
		}
		group[i] = g
	}
	h := int(math.Ceil(float64(n) * 0.2))
	if h < minHoldout {
		h = minHoldout
	}
	if h > n/2 {
		h = n / 2
	}
	cut := n - h
	for i, e := range examples {
		if group[i] < cut {
			train = append(train, e)
		} else {
			holdout = append(holdout, e)
		}
	}
	return train, holdout
}
