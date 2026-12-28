package monitor

import (
	"fmt"
	"hash/fnv"

	"github.com/luiscorreiaOps/K8G/internal/anomaly"
	"github.com/luiscorreiaOps/K8G/internal/anomaly/mlforest"
	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// mlForestSeed derives a Forest seed from a resource key, so a resource
// keeps the same tree structure across restarts while different resources
// get different trees.
func mlForestSeed(key string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(key))
	return int64(h.Sum64()) // #nosec G115 -- wrap-around intended: the hash bits are the seed
}

// Classifier owns the per-resource detectors and the three global series
// across Classify calls: one per watch sample, or one for an investigate
// scan against a persisted --baseline-file.
type Classifier struct {
	global     map[string]*anomaly.Detector
	resources  map[string]*trackedResource
	exceptions map[string]string
	// signals maps the ID of each anomaly Finding from the latest Classify
	// call to its detector values (see Signals).
	signals map[string]domain.AnomalySignal
}

// NewClassifier builds a Classifier, restoring detector state from loaded
// if non-nil. exceptions lists "kind/namespace/name" keys excluded from
// per-resource tracking (see Run).
func NewClassifier(loaded *Baseline, exceptions map[string]string) *Classifier {
	c := &Classifier{
		global:     map[string]*anomaly.Detector{},
		resources:  map[string]*trackedResource{},
		exceptions: exceptions,
	}
	for _, name := range [...]string{"findings.count", "incidents.count", "pods.restarts.total"} {
		c.global[name] = anomaly.New(anomaly.DefaultAlpha, anomaly.DefaultWarmup)
	}
	if loaded != nil {
		for name, st := range loaded.Detectors {
			if _, ok := c.global[name]; ok {
				// The file carries learned state; the smoothing is this
				// build's (see anomaly.DefaultAlpha), so an old baseline
				// does not keep an old parameter forever.
				st.Alpha, st.Warmup = anomaly.DefaultAlpha, anomaly.DefaultWarmup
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
			st := rb.State
			st.Alpha, st.Warmup = anomaly.DefaultAlpha, anomaly.DefaultWarmup
			c.resources[key] = &trackedResource{uid: rb.UID, detector: anomaly.Restore(st), forest: forest}
		}
	}
	return c
}

// Classify observes each tracked Pod and appends a Finding to
// report.Findings for every anomaly: "behavior.restart-count-anomalous"
// from the restart-count detector and "behavior.ml-anomaly" from the
// multivariate forest. It returns those Findings, the restart-count
// observations for Sample.ResourceAnomaly, and the total restart count for
// ClassifyGlobal. Partial samples are not observed, since their counts are
// unreliable.
func (c *Classifier) Classify(report *domain.Report, b domain.Bundle) (anomalyFindings []domain.Finding, resourceAnomaly map[string]anomaly.Observation, totalRestarts int) {
	resourceAnomaly = map[string]anomaly.Observation{}
	c.signals = map[string]domain.AnomalySignal{}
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
			tracked = &trackedResource{uid: e.Observation.Ref.UID, detector: anomaly.New(anomaly.DefaultAlpha, anomaly.DefaultWarmup), forest: mlforest.New(mlForestSeed(key))}
			c.resources[key] = tracked
		case tracked.uid != e.Observation.Ref.UID:
			// Same key, different UID: a recreated resource gets a fresh
			// baseline.
			tracked.uid = e.Observation.Ref.UID
			tracked.detector = anomaly.New(anomaly.DefaultAlpha, anomaly.DefaultWarmup)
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
		// Only a complete sample proves a missing Pod is gone. Pruning keeps
		// maxTrackedResources from saturating.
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
			c.signals[finding.ID] = domain.AnomalySignal{Detector: "ewma-mad-cusum", ZScore: obs.ZScore, TrendShift: obs.TrendShift}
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
			c.signals[finding.ID] = domain.AnomalySignal{Detector: "mlforest", Score: obs.Score, TopDimension: obs.TopDimension}
			break
		}
	}
	return anomalyFindings, resourceAnomaly, totalRestarts
}

// Signals returns the detector values of the anomaly Findings produced by
// the latest Classify call, keyed by Finding ID. They are kept out of the
// Findings themselves so output is unchanged unless a caller (learned
// ranking) attaches them.
func (c *Classifier) Signals() map[string]domain.AnomalySignal {
	out := make(map[string]domain.AnomalySignal, len(c.signals))
	for id, s := range c.signals {
		out[id] = s
	}
	return out
}

// ClassifyGlobal observes the global series (findings.count,
// incidents.count, pods.restarts.total). Call it after Classify, once
// report.Findings and report.Incidents are final, so the totals include the
// anomaly Findings. totalRestarts is Classify's return value. Callers that
// skip it (e.g. investigate) leave these series as loaded.
func (c *Classifier) ClassifyGlobal(report *domain.Report, totalRestarts int) map[string]anomaly.Observation {
	return map[string]anomaly.Observation{
		"findings.count":      c.global["findings.count"].Observe(float64(len(report.Findings))),
		"incidents.count":     c.global["incidents.count"].Observe(float64(len(report.Incidents))),
		"pods.restarts.total": c.global["pods.restarts.total"].Observe(float64(totalRestarts)),
	}
}

// Capture returns a Baseline snapshot of every detector, for SaveBaseline.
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
