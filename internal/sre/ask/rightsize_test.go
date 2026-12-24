package ask

import (
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/sre/rightsize"
)

func rightsizeReport(containers int) rightsize.WorkloadReport {
	mn, mx, mean := 2, 4, 2.5
	w := rightsize.WorkloadReport{Workload: rightsize.Ref{Kind: "Deployment", Namespace: "shop", Name: "checkout"}, Status: rightsize.StatusOK,
		Replicas: rightsize.ReplicaFacts{ObservedMin: &mn, ObservedMax: &mx, ObservedMean: &mean},
		HPA:      &rightsize.HPA{Name: "checkout-hpa", MinReplicas: 2, MaxReplicas: 4},
		Risk:     rightsize.RiskSummary{Level: "high", Reasons: []string{"app: 2 OOM kill(s)"}},
		Autoscaling: &rightsize.AutoscalingAdvice{Advice: "tune-hpa", MinReplicas: 2, MaxReplicas: 6, TargetUtilization: 70, Confidence: "medium",
			Facts: []string{"HPA checkout-hpa: min 2, max 4"}},
	}
	for i := 0; i < containers; i++ {
		c := rightsize.ContainerReport{Name: "app" + strings.Repeat("x", i), Status: rightsize.StatusOK, Coverage: rightsize.Coverage{Points: 8000, Span: "13d 23h", Ratio: 1, Pods: 2}}
		for _, res := range []string{"cpu", "memory"} {
			for _, set := range []string{"request", "limit"} {
				c.Recommendations = append(c.Recommendations, rightsize.Recommendation{Resource: res, Setting: set, Action: "set", Recommended: &rightsize.Amount{Value: 0.25, Text: "250m"}, Confidence: "high", Reason: "13d 23h of data, 100.0% of steps present",
					Facts: []string{"CPU p95 210m, p50 200m, max 260m over 13d 23h (8064 points, 2 pods)", "current request 1: usage p95 is 21.0% of it"}})
			}
		}
		c.Risk = &rightsize.RecommendedRisk{OOM: "low", Throttling: "low"}
		w.Containers = append(w.Containers, c)
	}
	return w
}

func TestFromRightsize(t *testing.T) {
	s := FromRightsize(rightsizeReport(1), "14d")
	if s.Kind != KindWorkload || s.Target != "Deployment shop/checkout" || s.Facts["app cpu request"] == "" || s.Facts["autoscaling"] == "" {
		t.Fatalf("subject %+v", s)
	}
	if len(s.Refs) != 2 || s.Refs[0].Name != "checkout" || s.Refs[1].Name != "checkout-hpa" {
		t.Fatalf("refs %+v", s.Refs)
	}
	q, _ := Lookup("workload/rightsize")
	p, err := Build(q, s)
	if err != nil || !strings.Contains(p.User, "250m") || len(p.User) > MaxPromptBytes {
		t.Fatalf("prompt %v %d", err, len(p.User))
	}
	// Many containers still fit the bound.
	s = FromRightsize(rightsizeReport(12), "14d")
	if _, err := Build(q, s); err != nil {
		t.Fatalf("12 containers: %v", err)
	}
	if !strings.Contains(strings.Join(s.Lists, " "), "only the first 3 of 12") {
		t.Fatalf("lists %v", s.Lists)
	}
}
