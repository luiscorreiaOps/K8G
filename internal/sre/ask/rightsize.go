package ask

import (
	"fmt"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/sre/rightsize"
)

// FromRightsize is the data of one workload's rightsizing report
// (internal/sre/rightsize): only what was computed from it, never raw
// series, pod names or anything read from a cluster besides the
// workload's, its containers' and its HPA's names. Facts hold the
// recommended values with their confidence; Lists hold the facts each
// rests on, the coverage, the autoscaling and routine advice and the
// risk. The workload and its HPA are registered for pseudonymization, so
// a model outside this machine sees neither name.
//
// It is kept apart from the CLI so a read-only tool can build the same
// subject from rightsize.Run's report.
func FromRightsize(w rightsize.WorkloadReport, window string) Subject {
	ref := domain.ResourceRef{Kind: w.Workload.Kind, Namespace: w.Workload.Namespace, Name: w.Workload.Name}
	target := w.Workload.Kind + " " + w.Workload.Namespace + "/" + w.Workload.Name
	s := newSubject(KindWorkload, target, "rightsize:"+w.Workload.Namespace+"/"+w.Workload.Key(), domain.Bundle{})
	s.Refs = append(s.Refs, ref)
	if w.HPA != nil && w.HPA.Name != "" {
		s.Refs = append(s.Refs, domain.ResourceRef{Kind: "HorizontalPodAutoscaler", Namespace: w.Workload.Namespace, Name: w.HPA.Name})
	}
	s.fact("status", w.Status)
	s.fact("window", window)
	if w.Replicas.ObservedMin != nil && w.Replicas.ObservedMax != nil {
		s.fact("replicas seen", fmt.Sprintf("%d to %d, mean %.2f", *w.Replicas.ObservedMin, *w.Replicas.ObservedMax, *w.Replicas.ObservedMean))
	} else if w.Replicas.Desired != nil {
		s.fact("replicas desired", fmt.Sprint(*w.Replicas.Desired))
	}
	s.fact("savings", fmt.Sprintf("%.3f cores, %.3f GiB (negative: more is needed)", w.Savings.CPUCores, w.Savings.MemoryGiB))
	s.fact("current risk", w.Risk.Level)
	for _, reason := range w.Risk.Reasons {
		s.Lists = appendBounded(s.Lists, maxLists, "current risk: "+reason)
	}
	containers := w.Containers
	if len(containers) > maxRightsizeContainers {
		s.Lists = appendBounded(s.Lists, maxLists, fmt.Sprintf("only the first %d of %d containers are sent", maxRightsizeContainers, len(containers)))
		containers = containers[:maxRightsizeContainers]
	}
	for _, c := range containers {
		cov := c.Coverage
		s.Lists = appendBounded(s.Lists, maxLists, fmt.Sprintf("%s coverage: %d points over %s, %.1f%% of steps, %d gap(s), %d pod(s), %d invalid point(s) dropped", c.Name, cov.Points, cov.Span, cov.Ratio*100, cov.Gaps, cov.Pods, cov.Dropped))
		for _, m := range c.Missing {
			s.Lists = appendBounded(s.Lists, maxLists, c.Name+" missing: "+m)
		}
		for _, r := range c.Recommendations {
			name := c.Name + " " + r.Resource + " " + r.Setting
			s.fact(name, recText(r))
			for _, f := range r.Facts {
				s.Lists = appendBounded(s.Lists, maxLists, name+": "+f)
			}
		}
		if c.Risk != nil {
			s.fact(c.Name+" risk under the recommendation", fmt.Sprintf("OOM %s, throttling %s; samples above: CPU request %.1f%%, memory request %.1f%%, memory limit %.1f%%", c.Risk.OOM, c.Risk.Throttling, c.Risk.CPUAboveRequest*100, c.Risk.MemoryAboveRequest*100, c.Risk.MemoryAboveLimit*100))
		}
	}
	if a := w.Autoscaling; a != nil {
		s.fact("autoscaling", fmt.Sprintf("%s: min %d, max %d, target %d%% (%s confidence)", a.Advice, a.MinReplicas, a.MaxReplicas, a.TargetUtilization, a.Confidence))
		for _, f := range a.Facts {
			s.Lists = appendBounded(s.Lists, maxLists, "autoscaling: "+f)
		}
	}
	if r := w.Routine; r != nil {
		s.fact("routine", r.Advice)
		for _, f := range r.Facts {
			s.Lists = appendBounded(s.Lists, maxLists, "routine: "+f)
		}
	}
	for _, n := range w.Notes {
		s.Lists = appendBounded(s.Lists, maxLists, "note: "+n)
	}
	return *s
}

// maxRightsizeContainers bounds the containers one subject describes, so
// their facts fit the prompt bound.
const maxRightsizeContainers = 3

// recText is one recommendation in a line.
func recText(r rightsize.Recommendation) string {
	var b strings.Builder
	b.WriteString(r.Action)
	if r.Recommended != nil {
		b.WriteString(" " + r.Recommended.Text)
	}
	if r.Alternative != nil {
		b.WriteString(" (alternative " + r.Alternative.Text + ")")
	}
	cur := "unset"
	if r.Current != nil {
		cur = r.Current.Text
	}
	b.WriteString(", now " + cur + "; confidence " + r.Confidence + ": " + r.Reason)
	return b.String()
}
