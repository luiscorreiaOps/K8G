package monitor

import (
	"fmt"
	"hash/fnv"

	"github.com/luiscorreiaOps/K8G/internal/anomaly"
	"github.com/luiscorreiaOps/K8G/internal/anomaly/mlforest"
	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// mlForestSeed derives a deterministic Forest seed from a tracked
// resource's own "Kind/namespace/name" key, so the same resource always
// gets the same fixed tree structure (see mlforest's package doc) across
// process restarts, while different resources still get different trees
// rather than all sharing one global shape.
func mlForestSeed(key string) int64 {
	h := fnv.New64a()
	h.Write([]byte(key))
	return int64(h.Sum64())
}

// Classifier owns the per-resource restart-count anomaly.Detector pool
// (plus the three fixed global series) across however many Classify
// calls it is given -- one per watch sample, or exactly one for a single
// investigate scan loaded against a persisted --baseline-file. Extracted
// out of Run's own inline loop so both callers share the identical
// EWMA/MAD/CUSUM classification and Finding-shaping logic rather than a
// second copy of it ever drifting from the first.
type Classifier struct {
	global     map[string]*anomaly.Detector
	resources  map[string]*trackedResource
	exceptions map[string]string
}

// NewClassifier builds a Classifier, optionally restoring previously
// persisted detector state from loaded (see LoadBaseline) -- nil starts
// every series cold, identical to Run's own pre-baseline behavior.
// exceptions mirrors Run's own --anomaly-exclude map: a "kind/namespace/
// name" key excluded entirely from per-resource tracking; nil or empty
// excludes nothing.
func NewClassifier(loaded *Baseline, exceptions map[string]string) *Classifier {
	c := &Classifier{
		global:     map[string]*anomaly.Detector{},
		resources:  map[string]*trackedResource{},
		exceptions: exceptions,
	}
	for _, name := range [...]string{"findings.count", "incidents.count", "pods.restarts.total"} {
		c.global[name] = anomaly.New(0.3, 5)
	}
	if loaded != nil {
		for name, st := range loaded.Detectors {
			if _, ok := c.global[name]; ok {
				c.global[name] = anomaly.Restore(st)
			}
		}
		for key, rb := range loaded.Resources {
			if len(c.resources) >= maxTrackedResources {
				break
			}
			forest := mlforest.New(mlForestSeed(key))
			if rb.MLForest != nil {
				forest = mlforest.Restore(*rb.MLForest)
			}
			c.resources[key] = &trackedResource{uid: rb.UID, detector: anomaly.Restore(rb.State), forest: forest}
		}
	}
	return c
}

// Classify runs one per-resource classification pass over b/report: one
// Observe() call per tracked Pod restart-count series, appending a
// synthetic "behavior.restart-count-anomalous" Finding to report.Findings
// for every per-resource anomaly found (identical shape to Run's own
// prior inline logic). Returns those new Findings (for an optional AI
// explanation pass -- see internal/cli -- matched back to report.Findings
// by their own stable ID), the raw per-resource anomaly.Observation map
// (for Sample.ResourceAnomaly) and the total restart count across every
// observed Pod (for a later ClassifyGlobal call, which needs
// report.Findings/report.Incidents in their OWN final, already-sorted-
// and-grouped state -- see ClassifyGlobal's own doc comment for why that
// must happen strictly after this method, never inside it). Findings/
// observations are never computed from a "partial" sample -- its restart
// counts are themselves untrustworthy, the same reasoning baseline
// pruning below already relies on.
func (c *Classifier) Classify(report *domain.Report, b domain.Bundle) (anomalyFindings []domain.Finding, resourceAnomaly map[string]anomaly.Observation, totalRestarts int) {
	resourceAnomaly = map[string]anomaly.Observation{}
	seen := map[string]bool{}
	mlAnomaly := map[string]mlforest.Observation{}
	for _, e := range b.Evidence {
		var podRestarts, oomKills, notReady, waiting int
		for _, ctr := range e.Observation.Containers {
			totalRestarts += int(ctr.Restarts)
			podRestarts += int(ctr.Restarts)
			if ctr.Terminated == "OOMKilled" || ctr.PreviousTermination == "OOMKilled" {
				oomKills++
			}
			if ctr.Ready == "False" {
				notReady++
			}
			if ctr.Waiting != "" {
				waiting++
			}
		}
		if e.Observation.Ref.Kind != "Pod" {
			continue
		}
		key := e.Observation.Ref.Kind + "/" + e.Observation.Ref.Namespace + "/" + e.Observation.Ref.Name
		seen[key] = true
		if _, excluded := c.exceptions[key]; excluded {
			continue
		}
		tracked, exists := c.resources[key]
		switch {
		case !exists:
			if len(c.resources) >= maxTrackedResources {
				continue
			}
			tracked = &trackedResource{uid: e.Observation.Ref.UID, detector: anomaly.New(0.3, 5), forest: mlforest.New(mlForestSeed(key))}
			c.resources[key] = tracked
		case tracked.uid != e.Observation.Ref.UID:
			// Same "Kind/namespace/name" key but a different UID: this is
			// a recreated resource, not a continuation of the one the
			// baseline was built from. Reset rather than silently inherit
			// stale history.
			tracked.uid = e.Observation.Ref.UID
			tracked.detector = anomaly.New(0.3, 5)
			tracked.forest = mlforest.New(mlForestSeed(key))
		}
		if report.Status == "complete" {
			if obs := tracked.detector.Observe(float64(podRestarts)); obs.Status == anomaly.StatusAnomalous {
				resourceAnomaly[key] = obs
			}
			vector := mlforest.Vector{
				float64(podRestarts), float64(oomKills), float64(notReady), float64(waiting),
			}
			if obs := tracked.forest.Observe(vector); obs.Status == mlforest.StatusAnomalous {
				mlAnomaly[key] = obs
			}
		}
	}
	if report.Status == "complete" {
		// Only a COMPLETE sample's absence of a key is trustworthy proof
		// the underlying Pod is actually gone -- pruning here is also
		// what keeps maxTrackedResources from permanently saturating.
		for key := range c.resources {
			if !seen[key] {
				delete(c.resources, key)
			}
		}
	}
	for key, obs := range resourceAnomaly {
		for _, e := range b.Evidence {
			if e.Observation.Ref.Kind != "Pod" || e.Observation.Ref.Kind+"/"+e.Observation.Ref.Namespace+"/"+e.Observation.Ref.Name != key {
				continue
			}
			explanation := fmt.Sprintf("Pod restart count (%.0f) is a statistical anomaly relative to its own recent baseline (mean=%.2f, deviation=%.2f). This is a deviation signal, not a confirmed cause.", obs.Value, obs.Mean, obs.Deviation)
			if obs.TrendShift {
				explanation += " A sustained gradual drift was also detected (CUSUM trend shift), not just a single spike."
			}
			finding := domain.Finding{
				ID:              domain.Hash([]string{"behavior.restart-count-anomalous", e.Observation.Ref.Key(), explanation}),
				Analyzer:        "behavior.restart-count-anomalous",
				AnalyzerVersion: "1",
				Severity:        "warning",
				Resource:        e.Observation.Ref,
				EvidenceRefs:    []string{e.ID},
				Confidence:      "medium",
				Explanation:     explanation,
				NextSteps:       []string{"Correlate with recent deploys, node events or dependency changes before concluding a regression; a statistical deviation alone is not proof of one."},
				Completeness:    report.Status,
				GitOpsManaged:   domain.GitOpsManagedFromHashedLabels(e.Observation.Labels),
			}
			report.Findings = append(report.Findings, finding)
			anomalyFindings = append(anomalyFindings, finding)
			break
		}
	}
	for key, obs := range mlAnomaly {
		for _, e := range b.Evidence {
			if e.Observation.Ref.Kind != "Pod" || e.Observation.Ref.Kind+"/"+e.Observation.Ref.Namespace+"/"+e.Observation.Ref.Name != key {
				continue
			}
			explanation := fmt.Sprintf("Pod behavior across several signals at once (restart rate, OOM kills, not-ready containers, waiting containers) deviates from its own learned multivariate baseline (score=%.2f of 1.0). This is a combined-signal deviation, not a confirmed cause.", obs.Score)
			if obs.TopDimension != "" {
				explanation += fmt.Sprintf(" The %s dimension most explains the deviation.", obs.TopDimension)
			}
			finding := domain.Finding{
				ID:              domain.Hash([]string{"behavior.ml-anomaly", e.Observation.Ref.Key(), explanation}),
				Analyzer:        "behavior.ml-anomaly",
				AnalyzerVersion: "1",
				Severity:        "info",
				Resource:        e.Observation.Ref,
				EvidenceRefs:    []string{e.ID},
				Confidence:      "low",
				Explanation:     explanation,
				NextSteps:       []string{"Correlate with recent deploys, node events or dependency changes before concluding a regression; a learned multivariate deviation alone is not proof of one."},
				Completeness:    report.Status,
				GitOpsManaged:   domain.GitOpsManagedFromHashedLabels(e.Observation.Labels),
			}
			report.Findings = append(report.Findings, finding)
			anomalyFindings = append(anomalyFindings, finding)
			break
		}
	}
	return anomalyFindings, resourceAnomaly, totalRestarts
}

// ClassifyGlobal observes the three fixed global series (findings.count,
// incidents.count, pods.restarts.total) against report in its OWN final
// state -- called only once report.Findings has been fully sorted and
// report.Incidents (re)computed, exactly mirroring Run's original
// ordering: a sample's own Finding/incident totals must reflect every
// Finding this sample will ever report (its own synthetic anomaly
// Findings from Classify included), not a snapshot taken mid-assembly.
// totalRestarts is Classify's own return value, passed through rather
// than recomputed. Callers that never call this (e.g. a single
// investigate scan, which does not compute report.Incidents at all) simply
// never advance these three series -- their persisted State, if any, is
// left exactly as loaded.
func (c *Classifier) ClassifyGlobal(report *domain.Report, totalRestarts int) map[string]anomaly.Observation {
	return map[string]anomaly.Observation{
		"findings.count":      c.global["findings.count"].Observe(float64(len(report.Findings))),
		"incidents.count":     c.global["incidents.count"].Observe(float64(len(report.Incidents))),
		"pods.restarts.total": c.global["pods.restarts.total"].Observe(float64(totalRestarts)),
	}
}

// Capture returns a Baseline snapshot of every detector this Classifier
// currently maintains, ready for SaveBaseline -- identical shape to what
// Run itself used to build inline.
func (c *Classifier) Capture(cluster string) Baseline {
	b := Baseline{Cluster: cluster, Detectors: map[string]anomaly.State{}}
	for name, det := range c.global {
		b.Detectors[name] = det.Capture()
	}
	if len(c.resources) > 0 {
		b.Resources = map[string]ResourceBaseline{}
		for key, tracked := range c.resources {
			forestState := tracked.forest.Capture()
			b.Resources[key] = ResourceBaseline{UID: tracked.uid, State: tracked.detector.Capture(), MLForest: &forestState}
		}
	}
	return b
}
