package ranking

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

func TestExtractNamedFeatures(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	in := Input{
		Severity:      "critical",
		Confidence:    "medium",
		Completeness:  "partial",
		Analyzer:      "behavior.ml-anomaly",
		Resource:      domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: "api"},
		GitOpsManaged: true,
		Anomaly:       &domain.AnomalySignal{Detector: "mlforest", ZScore: -4, TrendShift: true, Score: 0.8},
		History: History{
			Occurrences: 1000, Reopens: 2, FirstSeen: now.Add(-720 * time.Hour),
			RemediationAttempts: 3, RemediationVerified: 1,
		},
		BlastRadius:      200,
		BlastUncertain:   true,
		IncidentFindings: 4,
	}
	v := Extract(in, now)
	want := map[int]float64{
		FBias: 1, FSeverityCritical: 1, FConfidence: 0.5, FCompletenessPartial: 1,
		FFamilyAnomaly: 1, FKindPod: 1, FAnomalyZ: 0.4, FAnomalyTrendShift: 1, FAnomalyForestScore: 0.8,
		FOccurrences: 1, FReopens: math.Log1p(2) / math.Log1p(20), FAge: 1, FBlastRadius: 1, FBlastRadiusUncertain: 1,
		FGitOpsManaged: 1, FRemediationHistory: 0.3, FRemediationSuccess: 2.0/5 - 0.5,
		FIncidentFindings: math.Log1p(4) / math.Log1p(50),
	}
	for i := range v {
		if math.Abs(v[i]-want[i]) > 1e-12 {
			t.Errorf("%s = %v, want %v", FeatureNames[i], v[i], want[i])
		}
	}
}

func TestExtractBoundsEveryFeature(t *testing.T) {
	now := time.Now()
	extreme := Input{
		Severity: "warning", Confidence: "high", Analyzer: "node.not-ready", Resource: domain.ResourceRef{Kind: "Node", Name: "n"},
		Anomaly:     &domain.AnomalySignal{ZScore: 1e9, Score: 7},
		History:     History{Occurrences: 1 << 30, Reopens: 1 << 30, FirstSeen: now.Add(-1e6 * time.Hour), RemediationAttempts: 1 << 20, RemediationVerified: 1 << 30},
		BlastRadius: 1 << 30, IncidentFindings: 1 << 30,
	}
	for _, in := range []Input{{}, extreme} {
		v := Extract(in, now)
		for i, x := range v {
			if x < -1 || x > 1 || math.IsNaN(x) {
				t.Fatalf("%s out of [-1,1]: %v", FeatureNames[i], x)
			}
		}
	}
	v := Extract(extreme, now)
	if v[FKindNode] != 1 || v[FKindClusterScoped] != 1 || v[FFamilyNode] != 1 || v[FRemediationSuccess] >= 0.5 {
		t.Fatalf("unexpected node features: %v", v)
	}
	if empty := Extract(Input{}, now); empty[FBias] != 1 || empty[FRemediationSuccess] != 0 || empty[FAge] != 0 {
		t.Fatalf("an item with no history must only have the bias set: %v", empty)
	}
}

func TestVectorJSONRoundTripAndRejectsUnknownFeatures(t *testing.T) {
	v := Extract(Input{Severity: "warning", Confidence: "high", Analyzer: "pod.crash-loop", Resource: domain.ResourceRef{Kind: "Pod", Namespace: "a", Name: "b"}}, time.Now())
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"severity.warning":1`) || strings.Contains(string(raw), "severity.critical") {
		t.Fatalf("vector JSON must name non-zero features only: %s", raw)
	}
	var back Vector
	if err := json.Unmarshal(raw, &back); err != nil || back != v {
		t.Fatalf("round trip changed the vector: %v %v", back, err)
	}
	if err := json.Unmarshal([]byte(`{"bias":1,"made.up":1}`), &back); err == nil {
		t.Fatal("unknown feature accepted")
	}
	if err := json.Unmarshal([]byte(`{"bias":5}`), &back); err == nil {
		t.Fatal("out-of-range feature accepted")
	}
}

func TestFeatureNamesAreUniqueAndComplete(t *testing.T) {
	seen := map[string]bool{}
	for i, name := range FeatureNames {
		if name == "" || seen[name] {
			t.Fatalf("feature %d has an empty or duplicate name %q", i, name)
		}
		seen[name] = true
	}
}
