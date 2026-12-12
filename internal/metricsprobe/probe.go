// Package metricsprobe queries an operator-configured Prometheus server for
// real CPU/memory/PVC saturation and turns any result past a threshold into
// a domain.Finding -- a different evidence class from internal/analyzers
// (which only ever reasons over already-collected Kubernetes object state):
// this one reflects live external numeric time series that may not be
// configured at all, may lag, or may simply have no data for a given
// resource (no limit set, no PVC present). Read-only: it only ever issues
// PromQL instant queries and never writes, alerts or executes anything a
// query returns.
package metricsprobe

import (
	"context"
	"fmt"
	"math"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
)

// DefaultThresholdPercent is the saturation percentage past which a probed
// resource is flagged -- matches a commonly used production threshold for
// exactly this kind of check (same reasoning as this project's other
// threshold constants, e.g. internal/analyzers' lingeringFailureThreshold).
const DefaultThresholdPercent = 90.0

type spec struct {
	analyzer    string
	kind        string
	labelKey    string
	queryFmt    string
	description string
	severity    string
	explain     func(name string, pct float64) string
	// fixedThreshold overrides the caller's thresholdPercent for this one
	// spec when non-zero. CPU throttling is a different metric on a
	// different severity scale than the saturation/capacity percentages
	// the other specs share (a CPU limit's own saturation and PVC
	// capacity are commonly tolerated right up near 90%; a Pod spending
	// even 25% of its CFS periods throttled is already a widely-cited
	// real performance problem, well below that), so forcing it onto the
	// same operator-configured --prometheus-saturation-threshold would
	// make this spec fire only in extreme cases or never at all,
	// depending on what that flag happens to be set to for the other
	// three.
	fixedThreshold float64
	// invert makes this spec fire when its sample is AT OR BELOW
	// fixedThreshold instead of at or above it -- used by the
	// over-provisioned specs below, where a LOW usage-vs-request
	// percentage (not a high one) is the problem being detected.
	invert bool
}

// cpuThrottledThresholdPercent is CPU throttling's own fixed severity
// threshold -- see spec.fixedThreshold's doc for why this does not share
// --prometheus-saturation-threshold with the other specs.
const cpuThrottledThresholdPercent = 25.0

// overprovisionedThresholdPercent and underprovisionedThresholdPercent are
// the request-vs-usage specs' own fixed thresholds -- same reasoning as
// cpuThrottledThresholdPercent above: these compare live usage against the
// Pod's own configured REQUEST (never probed anywhere else in this
// package), not its limit, so they share neither the operator-configured
// --prometheus-saturation-threshold nor each other's threshold. A request
// sized sanely usually leaves usage somewhere in the broad middle of these
// two values; drifting near either edge is the actual signal.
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

// Probe runs one instant PromQL query per spec above and returns one
// Finding per result whose value is a real, non-NaN/Inf number at or above
// thresholdPercent. An empty namespace means cluster-wide (no namespace
// matcher in the query, matching this project's own --all-namespaces
// convention elsewhere) -- every result's own "namespace" label (always
// present; queries explicitly group by it) becomes that Finding's
// Resource.Namespace, rather than trusting a single fixed value. cluster is
// this run's own domain.Report.Cluster (not a raw endpoint or credential),
// reused as-is for every Finding's Resource.Cluster to match every other
// Finding in the same Report. A query that errors (the endpoint is
// unreachable, wrong URL, etc.) is returned immediately -- this capability
// was explicitly opted into, so a connectivity failure is reported, not
// silently dropped; a query that simply returns no data (the metric does
// not exist, or no resource exceeds the threshold) is not an error.
func Probe(ctx context.Context, client *prometheus.Client, cluster, namespace string, thresholdPercent float64, completeness string, at time.Time) ([]domain.Finding, error) {
	nsMatcher := ""
	if namespace != "" {
		nsMatcher = fmt.Sprintf("namespace=%q, ", namespace)
	}
	var findings []domain.Finding
	// Cached by formatted query text: the over/under-provisioned pairs
	// above share the identical usage-vs-request query for a given
	// resource type, differing only in which direction of that same
	// result each fires on -- without this cache every probe run would
	// issue that query to the Prometheus endpoint twice for no reason.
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
