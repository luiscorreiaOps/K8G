// Package metricsprobe runs PromQL instant queries against an
// operator-configured Prometheus for CPU, memory and PVC saturation,
// throttling and request sizing, and turns results past a threshold into
// Findings. Unlike internal/analyzers, which reasons over Kubernetes object
// state, this evidence is external: it may lag or have no data for a
// resource (no limit set, no PVC mounted).
package metricsprobe

import (
	"context"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
)

// DefaultThresholdPercent is the saturation percentage at which a probed
// resource is flagged, a common production threshold.
const DefaultThresholdPercent = 90.0

type spec struct {
	analyzer    string
	kind        string
	labelKey    string
	queryFmt    string
	description string
	severity    string
	explain     func(name string, pct float64) string
	// fixedThreshold, when non-zero, replaces the caller's
	// thresholdPercent for specs on a different scale than limit/capacity
	// saturation (throttling, usage vs request).
	fixedThreshold float64
	// invert fires at or below the threshold instead of at or above it,
	// for over-provisioning, where low usage is the problem.
	invert bool
}

// cpuThrottledThresholdPercent is the throttling threshold. Saturation is
// commonly tolerated near 90%, but 25% of CFS periods throttled is already
// a real performance problem.
const cpuThrottledThresholdPercent = 25.0

// overprovisionedThresholdPercent and underprovisionedThresholdPercent bound
// usage as a percentage of the Pod's request (not its limit). A well-sized
// request keeps usage between them.
const (
	overprovisionedThresholdPercent  = 10.0
	underprovisionedThresholdPercent = 150.0
)

var specs = []spec{
	{
		analyzer:    "pod.cpu-saturated",
		kind:        "Pod",
		labelKey:    "pod",
		queryFmt:    `100 * sum by (namespace, pod) (rate(container_cpu_usage_seconds_total{%scontainer!="", container!="POD"}[5m])) / sum by (namespace, pod) (kube_pod_container_resource_limits{%sresource="cpu"})`,
		description: "Live CPU usage as a percentage of this Pod's own configured CPU limit (requires cAdvisor and kube-state-metrics); a Pod with no CPU limit set has no result here, not a 0%.",
		severity:    "warning",
		explain: func(name string, pct float64) string {
			return fmt.Sprintf("Pod %s is using %.1f%% of its configured CPU limit, per a live Prometheus query (not the Kubernetes API itself). This reflects a point-in-time 5m rate, not a sustained trend.", name, pct)
		},
	},
	{
		analyzer:    "pod.memory-saturated",
		kind:        "Pod",
		labelKey:    "pod",
		queryFmt:    `100 * sum by (namespace, pod) (container_memory_working_set_bytes{%scontainer!="", container!="POD"}) / sum by (namespace, pod) (kube_pod_container_resource_limits{%sresource="memory"})`,
		description: "Live memory working set as a percentage of this Pod's own configured memory limit (requires cAdvisor and kube-state-metrics); a Pod with no memory limit set has no result here, not a 0%.",
		severity:    "warning",
		explain: func(name string, pct float64) string {
			return fmt.Sprintf("Pod %s is using %.1f%% of its configured memory limit, per a live Prometheus query (not the Kubernetes API itself). Memory approaching its limit risks an OOM kill.", name, pct)
		},
	},
	{
		analyzer:    "pod.cpu-throttled",
		kind:        "Pod",
		labelKey:    "pod",
		queryFmt:    `100 * sum by (namespace, pod) (rate(container_cpu_cfs_throttled_periods_total{%scontainer!="", container!="POD"}[5m])) / sum by (namespace, pod) (rate(container_cpu_cfs_periods_total{%scontainer!="", container!="POD"}[5m]))`,
		description: "Percentage of CPU scheduling periods (5m rate) this Pod spent CFS-throttled, per cAdvisor (requires a configured CPU limit -- without one there is no quota to be throttled against, so this is near-0%, not missing data). Distinct from pod.cpu-saturated: a Pod can be throttled well before its average usage looks saturated, because throttling reacts to short bursts within each 100ms accounting period, not the 5m average.",
		severity:    "warning",
		explain: func(name string, pct float64) string {
			return fmt.Sprintf("Pod %s spent %.1f%% of its CPU scheduling periods throttled by the CFS quota, per a live Prometheus query (not the Kubernetes API itself). This can cause real latency/slowness even while average CPU usage looks comfortably under the limit.", name, pct)
		},
		fixedThreshold: cpuThrottledThresholdPercent,
	},
	{
		analyzer:    "pvc.capacity-saturated",
		kind:        "PersistentVolumeClaim",
		labelKey:    "persistentvolumeclaim",
		queryFmt:    `100 * kubelet_volume_stats_used_bytes{%s} / kubelet_volume_stats_capacity_bytes{%s}`,
		description: "Live used-vs-capacity percentage for this PersistentVolumeClaim's bound volume (requires kubelet volume stats); a PVC with no mounting Pod currently scheduled has no result here, not a 0%.",
		severity:    "warning",
		explain: func(name string, pct float64) string {
			return fmt.Sprintf("PersistentVolumeClaim %s is %.1f%% full, per a live Prometheus query (not the Kubernetes API itself). Running out of space can crash whatever writes to it with no Kubernetes-level warning beforehand.", name, pct)
		},
	},
	{
		analyzer:    "pvc.inodes-saturated",
		kind:        "PersistentVolumeClaim",
		labelKey:    "persistentvolumeclaim",
		queryFmt:    `100 * kubelet_volume_stats_inodes_used{%s} / kubelet_volume_stats_inodes{%s}`,
		description: "Live used-vs-total inode percentage for this PersistentVolumeClaim's bound volume (requires kubelet volume stats). A volume can run out of inodes (many small files) while it still has free bytes, and writes then fail with \"no space left on device\".",
		severity:    "warning",
		explain: func(name string, pct float64) string {
			return fmt.Sprintf("PersistentVolumeClaim %s has used %.1f%% of its inodes, per a live Prometheus query (not the Kubernetes API itself). When none are left, creating a file fails with \"no space left on device\" even with free bytes.", name, pct)
		},
	},
	{
		analyzer:    "pod.cpu-overprovisioned",
		kind:        "Pod",
		labelKey:    "pod",
		queryFmt:    `100 * sum by (namespace, pod) (rate(container_cpu_usage_seconds_total{%scontainer!="", container!="POD"}[5m])) / sum by (namespace, pod) (kube_pod_container_resource_requests{%sresource="cpu"})`,
		description: "Live CPU usage as a percentage of this Pod's own configured CPU request (requires cAdvisor and kube-state-metrics); a Pod with no CPU request set has no result here, not a 0%. Distinct from pod.cpu-saturated: this is the same usage measured against the REQUEST (what the scheduler reserved on its node), not the LIMIT.",
		severity:    "info",
		explain: func(name string, pct float64) string {
			return fmt.Sprintf("Pod %s is using only %.1f%% of its configured CPU request, per a live Prometheus query (not the Kubernetes API itself). Its CPU request may be sized far above real usage, reserving schedulable node capacity it never uses.", name, pct)
		},
		fixedThreshold: overprovisionedThresholdPercent,
		invert:         true,
	},
	{
		analyzer:    "pod.cpu-underprovisioned",
		kind:        "Pod",
		labelKey:    "pod",
		queryFmt:    `100 * sum by (namespace, pod) (rate(container_cpu_usage_seconds_total{%scontainer!="", container!="POD"}[5m])) / sum by (namespace, pod) (kube_pod_container_resource_requests{%sresource="cpu"})`,
		description: "Live CPU usage as a percentage of this Pod's own configured CPU request (requires cAdvisor and kube-state-metrics); a Pod with no CPU request set has no result here, not a 0%. Distinct from pod.cpu-saturated: this is the same usage measured against the REQUEST (what the scheduler reserved on its node), not the LIMIT -- a Pod can run well under its limit while still using far more than it requested.",
		severity:    "warning",
		explain: func(name string, pct float64) string {
			return fmt.Sprintf("Pod %s is using %.1f%% of its configured CPU request, per a live Prometheus query (not the Kubernetes API itself). Its CPU request may be sized far below real usage, risking contention or eviction priority under node pressure even while its own CPU limit is not saturated.", name, pct)
		},
		fixedThreshold: underprovisionedThresholdPercent,
	},
	{
		analyzer:    "pod.memory-overprovisioned",
		kind:        "Pod",
		labelKey:    "pod",
		queryFmt:    `100 * sum by (namespace, pod) (container_memory_working_set_bytes{%scontainer!="", container!="POD"}) / sum by (namespace, pod) (kube_pod_container_resource_requests{%sresource="memory"})`,
		description: "Live memory working set as a percentage of this Pod's own configured memory request (requires cAdvisor and kube-state-metrics); a Pod with no memory request set has no result here, not a 0%. Distinct from pod.memory-saturated: this is the same usage measured against the REQUEST, not the LIMIT.",
		severity:    "info",
		explain: func(name string, pct float64) string {
			return fmt.Sprintf("Pod %s is using only %.1f%% of its configured memory request, per a live Prometheus query (not the Kubernetes API itself). Its memory request may be sized far above real usage, reserving schedulable node capacity it never uses.", name, pct)
		},
		fixedThreshold: overprovisionedThresholdPercent,
		invert:         true,
	},
	{
		analyzer:    "pod.memory-underprovisioned",
		kind:        "Pod",
		labelKey:    "pod",
		queryFmt:    `100 * sum by (namespace, pod) (container_memory_working_set_bytes{%scontainer!="", container!="POD"}) / sum by (namespace, pod) (kube_pod_container_resource_requests{%sresource="memory"})`,
		description: "Live memory working set as a percentage of this Pod's own configured memory request (requires cAdvisor and kube-state-metrics); a Pod with no memory request set has no result here, not a 0%. Distinct from pod.memory-saturated: this is the same usage measured against the REQUEST, not the LIMIT -- a Pod can run well under its limit while still using far more than it requested.",
		severity:    "warning",
		explain: func(name string, pct float64) string {
			return fmt.Sprintf("Pod %s is using %.1f%% of its configured memory request, per a live Prometheus query (not the Kubernetes API itself). Its memory request may be sized far below real usage, risking contention or eviction priority under node pressure even while its own memory limit is not saturated.", name, pct)
		},
		fixedThreshold: underprovisionedThresholdPercent,
	},
}

// Probe runs one instant query per spec and returns a Finding for each
// finite sample past the spec's threshold (thresholdPercent unless the spec
// fixes its own; inverted specs fire at or below it). An empty namespace
// queries cluster-wide, a comma-separated list queries those namespaces; each Finding takes its namespace from the result's
// label. cluster is the Report's cluster identity. A failing query returns
// an error, since the probe was explicitly enabled; a query with no data is
// not an error.
func Probe(ctx context.Context, client *prometheus.Client, cluster, namespace string, thresholdPercent float64, completeness string, at time.Time) ([]domain.Finding, error) {
	nsMatcher := ""
	if names := domain.SplitNamespaces(namespace); len(names) == 1 {
		nsMatcher = fmt.Sprintf("namespace=%q, ", names[0])
	} else if len(names) > 1 {
		quoted := make([]string, len(names))
		for i, n := range names {
			quoted[i] = regexp.QuoteMeta(n)
		}
		nsMatcher = fmt.Sprintf("namespace=~%q, ", strings.Join(quoted, "|"))
	}
	var findings []domain.Finding
	// Over- and under-provisioned specs share a query; run it once.
	results := map[string]*prometheus.Result{}
	for _, s := range specs {
		effectiveThreshold := thresholdPercent
		if s.fixedThreshold > 0 {
			effectiveThreshold = s.fixedThreshold
		}
		query := fmt.Sprintf(s.queryFmt, nsMatcher, nsMatcher)
		result, cached := results[query]
		if !cached {
			r, err := client.Query(ctx, query, at)
			if err != nil {
				return nil, fmt.Errorf("prometheus query for %s failed: %w", s.analyzer, err)
			}
			result = &r
			results[query] = result
		}
		for _, series := range result.Series {
			if len(series.Samples) == 0 {
				continue
			}
			sample := series.Samples[len(series.Samples)-1]
			if math.IsNaN(sample.Float) || math.IsInf(sample.Float, 0) {
				continue
			}
			if s.invert {
				if sample.Float > effectiveThreshold {
					continue
				}
			} else if sample.Float < effectiveThreshold {
				continue
			}
			name := evidence.Safe(series.Metric[s.labelKey])
			ns := evidence.Safe(series.Metric["namespace"])
			if name == "" || ns == "" {
				continue
			}
			ref := domain.ResourceRef{Cluster: cluster, APIVersion: "v1", Kind: s.kind, Namespace: ns, Name: name}
			explanation := s.explain(name, sample.Float)
			findings = append(findings, domain.Finding{
				ID:              domain.Hash([]string{s.analyzer, ref.Key(), explanation}),
				Analyzer:        s.analyzer,
				AnalyzerVersion: "1",
				Severity:        s.severity,
				Resource:        ref,
				Confidence:      "high",
				Explanation:     explanation,
				NextSteps:       []string{"Confirm against the cluster directly (kubectl top, describe) before acting -- this Finding's own evidence is an external metrics backend, not the Kubernetes API."},
				Completeness:    completeness,
				CorrelationQueries: []domain.CorrelationQuery{{
					Type:        "promql",
					Query:       query,
					Description: s.description,
				}},
			})
		}
	}
	return findings, nil
}
