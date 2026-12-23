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
// not expired, fires in at least minPositive positive bundles and in no
// healthy bundle. Without any bundle the gate cannot pass: a rule is
// accepted only on evidence.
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
	other := false
	run := func(bundles []domain.Bundle, count func(*RuleGate)) {
		for _, b := range bundles {
			res := s.Evaluate(b, "complete", now)
			other = other || res.OtherCluster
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
		case other && rg.PositiveBundles == 0:
			rg.Reason = "the rules file names another cluster than the bundles"
		case len(positives) == 0:
			rg.Reason = "no positive bundle to show the rule finds its problem"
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
