package localrules

import (
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// RuleGate is one rule's replay result.
type RuleGate struct {
	ID string `json:"id"`
	// PositiveBundles is how many positive bundles (snapshots of the
	// problem the rule describes) it fired in, out of Positives.
	PositiveBundles int `json:"positiveBundles"`
	Positives       int `json:"positives"`
	// HealthyBundles is how many healthy bundles it fired in, out of
	// Healthy; any is a false alarm.
	HealthyBundles int    `json:"healthyBundles"`
	Healthy        int    `json:"healthy"`
	Findings       int    `json:"findings"`
	Passed         bool   `json:"passed"`
	Reason         string `json:"reason,omitempty"`
}

// Gate is the replay gate of a rules file.
type Gate struct {
	Digest      string     `json:"digest"`
	MinPositive int        `json:"minPositive"`
	Passed      bool       `json:"passed"`
	Rules       []RuleGate `json:"rules"`
}

// Check replays every rule over saved bundles. A rule passes when it is
// not expired, fires in at least minPositive positive bundles and in none
// of at least one healthy bundle. Without positive and healthy bundles the
// gate cannot pass: a rule is accepted only on evidence that it finds its
// problem and raises no false alarm. Every bundle must come from one
// cluster, and a pinned rule must be pinned to that cluster: otherwise the
// rule would never run on the bundles and "no false alarm" would prove
// nothing.
func (s *Set) Check(positives, healthy []domain.Bundle, minPositive int, now time.Time) Gate {
	if minPositive < 1 {
		minPositive = 1
	}
	g := Gate{Digest: s.Digest, MinPositive: minPositive, Passed: true}
	byID := map[string]*RuleGate{}
	for _, r := range s.rules {
		g.Rules = append(g.Rules, RuleGate{ID: r.ID, Positives: len(positives), Healthy: len(healthy)})
	}
	for i := range g.Rules {
		byID[g.Rules[i].ID] = &g.Rules[i]
	}
	clusters := map[string]bool{}
	var cluster string
	run := func(bundles []domain.Bundle, count func(*RuleGate)) {
		for _, b := range bundles {
			clusters[b.Cluster], cluster = true, b.Cluster
			res := s.Evaluate(b, "complete", now)
			for id, n := range res.Fired {
				if n > 0 {
					count(byID[id])
					byID[id].Findings += n
				}
			}
		}
	}
	run(positives, func(r *RuleGate) { r.PositiveBundles++ })
	run(healthy, func(r *RuleGate) { r.HealthyBundles++ })
	for i, r := range s.rules {
		rg := &g.Rules[i]
		switch {
		case !now.Before(r.expires):
			rg.Reason = "expired"
		case len(clusters) > 1:
			rg.Reason = "the bundles come from different clusters"
		case len(clusters) == 1 && r.cluster != "" && r.cluster != cluster:
			rg.Reason = "the rule is pinned to another cluster than the bundles"
		case len(positives) == 0:
			rg.Reason = "no positive bundle to show the rule finds its problem"
		case len(healthy) == 0:
			rg.Reason = "no healthy bundle to show the rule raises no false alarm"
		case rg.PositiveBundles < minPositive:
			rg.Reason = "fires in too few positive bundles"
		case rg.HealthyBundles > 0:
			rg.Reason = "fires in a healthy bundle (false alarm)"
		default:
			rg.Passed = true
		}
		g.Passed = g.Passed && rg.Passed
	}
	return g
}
