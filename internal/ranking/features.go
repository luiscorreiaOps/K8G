// Package ranking learns an advisory priority for findings and incidents
// from anomaly signals, operational context and operator feedback. It is
// opt-in: scores reorder items only within the caller's chosen scope, never
// change severity, never suppress an item and never trigger remediation.
//
// See docs/ai/ranking.md for the feature set, model, labels and promotion
// gates.
package ranking

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// FeatureSet identifies the layout of Vector. A model or label recorded
// under another feature set is not mixed with this one.
const FeatureSet = "k8g.ranking.features/v1"

// Feature indexes. The order is part of FeatureSet: append new features at
// the end and bump FeatureSet when meaning changes.
const (
	FBias = iota
	FSeverityCritical
	FSeverityWarning
	FConfidence
	FCompletenessPartial
	FFamilyWorkload
	FFamilyNetwork
	FFamilyStorage
	FFamilyNode
	FFamilyPolicy
	FFamilyAnomaly
	FKindPod
	FKindController
	FKindNode
	FKindClusterScoped
	FAnomalyZ
	FAnomalyTrendShift
	FAnomalyForestScore
	FOccurrences
	FReopens
	FAge
	FBlastRadius
	FBlastRadiusUncertain
	FGitOpsManaged
	FRemediationHistory
	FRemediationSuccess
	FIncidentFindings
	NumFeatures
)

// FeatureNames are the stable names of each Vector index, used in stored
// vectors, model weights and explanations.
var FeatureNames = [NumFeatures]string{
	FBias:                 "bias",
	FSeverityCritical:     "severity.critical",
	FSeverityWarning:      "severity.warning",
	FConfidence:           "confidence",
	FCompletenessPartial:  "completeness.partial",
	FFamilyWorkload:       "family.workload",
	FFamilyNetwork:        "family.network",
	FFamilyStorage:        "family.storage",
	FFamilyNode:           "family.node",
	FFamilyPolicy:         "family.policy",
	FFamilyAnomaly:        "family.anomaly",
	FKindPod:              "kind.pod",
	FKindController:       "kind.controller",
	FKindNode:             "kind.node",
	FKindClusterScoped:    "kind.cluster-scoped",
	FAnomalyZ:             "anomaly.z",
	FAnomalyTrendShift:    "anomaly.trend-shift",
	FAnomalyForestScore:   "anomaly.forest-score",
	FOccurrences:          "recurrence.occurrences",
	FReopens:              "recurrence.reopens",
	FAge:                  "age.first-seen",
	FBlastRadius:          "blast-radius.size",
	FBlastRadiusUncertain: "blast-radius.uncertain",
	FGitOpsManaged:        "gitops-managed",
	FRemediationHistory:   "remediation.history",
	FRemediationSuccess:   "remediation.success-rate",
	FIncidentFindings:     "incident.findings",
}

// Vector is one item's features. Every value is in [-1, 1] (bias is 1), so
// weights are comparable and one feature cannot dominate by scale.
type Vector [NumFeatures]float64

// MarshalJSON writes the vector as a name -> value object (keys sorted by
// encoding/json), omitting zeros except bias.
func (v Vector) MarshalJSON() ([]byte, error) {
	m := make(map[string]float64, NumFeatures)
	for i, x := range v {
		if x != 0 || i == FBias {
			m[FeatureNames[i]] = x
		}
	}
	return json.Marshal(m)
}

// UnmarshalJSON reads a name -> value object. Unknown names are an error so
// a vector from another feature set is never silently misread; missing
// names are zero.
func (v *Vector) UnmarshalJSON(raw []byte) error {
	if err := evidence.RejectDuplicates(raw); err != nil {
		return fmt.Errorf("ranking: feature vector: %w", err)
	}
	var m map[string]float64
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	*v = Vector{}
	for name, x := range m {
		i, ok := featureIndex[name]
		if !ok {
			return fmt.Errorf("ranking: unknown feature %q", name)
		}
		if math.IsNaN(x) || math.IsInf(x, 0) || x < -1 || x > 1 {
			return fmt.Errorf("ranking: feature %q out of range", name)
		}
		v[i] = x
	}
	return nil
}

var featureIndex = func() map[string]int {
	m := make(map[string]int, NumFeatures)
	for i, name := range FeatureNames {
		m[name] = i
	}
	return m
}()

// History is the persisted context of an incident (internal/incidentstore).
// The zero value means no history.
type History struct {
	Occurrences         int
	Reopens             int
	FirstSeen           time.Time
	RemediationAttempts int
	RemediationVerified int
}

// Input is everything Extract needs for one finding or incident.
type Input struct {
	Severity      string
	Confidence    string
	Completeness  string
	Analyzer      string
	Resource      domain.ResourceRef
	GitOpsManaged bool
	// Anomaly is the strongest anomaly signal on the item, if any.
	Anomaly        *domain.AnomalySignal
	History        History
	BlastRadius    int
	BlastUncertain bool
	// IncidentFindings is the number of findings in the item's incident.
	IncidentFindings int
}

// Extract builds the feature vector of in at time now.
func Extract(in Input, now time.Time) Vector {
	var v Vector
	v[FBias] = 1
	switch in.Severity {
	case "critical":
		v[FSeverityCritical] = 1
	case "warning":
		v[FSeverityWarning] = 1
	}
	v[FConfidence] = confidenceValue(in.Confidence)
	if in.Completeness == "partial" {
		v[FCompletenessPartial] = 1
	}
	if f, ok := familyFeature(in.Analyzer); ok {
		v[f] = 1
	}
	switch in.Resource.Kind {
	case "Pod":
		v[FKindPod] = 1
	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob":
		v[FKindController] = 1
	case "Node":
		v[FKindNode] = 1
	}
	if in.Resource.Namespace == "" && in.Resource.Kind != "" {
		v[FKindClusterScoped] = 1
	}
	if a := in.Anomaly; a != nil {
		v[FAnomalyZ] = math.Min(math.Abs(a.ZScore), 10) / 10
		if a.TrendShift {
			v[FAnomalyTrendShift] = 1
		}
		v[FAnomalyForestScore] = clamp01(a.Score)
	}
	v[FOccurrences] = logScale(float64(in.History.Occurrences), 1000)
	v[FReopens] = logScale(float64(in.History.Reopens), 20)
	if !in.History.FirstSeen.IsZero() && now.After(in.History.FirstSeen) {
		v[FAge] = logScale(now.Sub(in.History.FirstSeen).Hours(), 720)
	}
	v[FBlastRadius] = logScale(float64(in.BlastRadius), 200)
	if in.BlastUncertain {
		v[FBlastRadiusUncertain] = 1
	}
	if in.GitOpsManaged {
		v[FGitOpsManaged] = 1
	}
	attempts := in.History.RemediationAttempts
	if attempts > 0 {
		v[FRemediationHistory] = math.Min(float64(attempts), 10) / 10
		verified := min(in.History.RemediationVerified, attempts)
		// Laplace-smoothed success rate, centered so no history is zero.
		v[FRemediationSuccess] = (float64(verified)+1)/(float64(attempts)+2) - 0.5
	}
	v[FIncidentFindings] = logScale(float64(in.IncidentFindings), 50)
	return v
}

func confidenceValue(c string) float64 {
	switch c {
	case "high":
		return 1
	case "medium":
		return 0.5
	default:
		return 0
	}
}

// familyFeature maps an analyzer ID's prefix to a family. Unknown prefixes
// (events, images, certificates and future analyzers) have no family
// feature and score from the remaining features.
func familyFeature(analyzer string) (int, bool) {
	prefix, _, _ := strings.Cut(analyzer, ".")
	switch prefix {
	case "pod", "workload", "deployment", "statefulset", "daemonset", "job", "cronjob", "hpa", "vpa", "poddisruptionbudget", "gpu":
		return FFamilyWorkload, true
	case "service", "ingress", "networkpolicy", "httproute", "grpcroute", "gateway", "gatewayclass", "coredns", "kuma":
		return FFamilyNetwork, true
	case "storage", "volume", "pv", "pvc":
		return FFamilyStorage, true
	case "node":
		return FFamilyNode, true
	case "policy", "gatekeeper", "rolebinding", "clusterrolebinding", "rbac", "quota", "gitops":
		return FFamilyPolicy, true
	case "behavior":
		return FFamilyAnomaly, true
	}
	return 0, false
}

// logScale maps x >= 0 to [0, 1] with log1p(x)/log1p(ceiling), saturating
// at ceiling.
func logScale(x, ceiling float64) float64 {
	if x <= 0 || math.IsNaN(x) {
		return 0
	}
	return math.Min(math.Log1p(x)/math.Log1p(ceiling), 1)
}

func clamp01(x float64) float64 {
	if math.IsNaN(x) || x < 0 {
		return 0
	}
	return math.Min(x, 1)
}

// strongerSignal returns whichever of a and b carries more anomaly evidence,
// merging the univariate and forest values when both exist.
func strongerSignal(a, b *domain.AnomalySignal) *domain.AnomalySignal {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	merged := *a
	if math.Abs(b.ZScore) > math.Abs(merged.ZScore) {
		merged.ZScore = b.ZScore
	}
	merged.TrendShift = merged.TrendShift || b.TrendShift
	if b.Score > merged.Score {
		merged.Score = b.Score
		merged.TopDimension = b.TopDimension
	}
	return &merged
}
