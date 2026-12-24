// Package usagehistory reads a workload's container usage history from an
// operator-configured Prometheus-compatible server, for rightsizing
// (internal/sre/rightsize): cAdvisor CPU, working set and CFS counters,
// kube-state-metrics requests, limits, restarts, last termination reasons
// and HorizontalPodAutoscalers.
//
// Every query is built from validated metric and label names (configurable,
// with the usual cAdvisor and kube-state-metrics names as defaults) and
// from validated object names, quoted as PromQL strings; no free text from
// a person or a cluster ever reaches a query. Ranges, steps, series and
// requests are bounded, each request has the client's timeout, and the
// server's answers are untrusted data: values that are not finite
// non-negative numbers are left to the analysis to drop and count.
package usagehistory

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Metrics are the metric names read.
type Metrics struct {
	CPUUsage             string
	MemoryWorkingSet     string
	CPUThrottledPeriods  string
	CPUPeriods           string
	Requests             string
	Limits               string
	LastTerminatedReason string
	Restarts             string
	HPAInfo              string
	HPAMinReplicas       string
	HPAMaxReplicas       string
	HPATargetMetric      string
}

// Labels are the label names read.
type Labels struct {
	Namespace        string
	Pod              string
	Container        string
	Resource         string
	Reason           string
	HPA              string
	ScaleTargetKind  string
	ScaleTargetName  string
	MetricName       string
	MetricTargetType string
}

// Names are the metric and label names of one Prometheus.
type Names struct {
	Metrics Metrics
	Labels  Labels
}

// DefaultNames are cAdvisor's and kube-state-metrics' (v2) names.
func DefaultNames() Names {
	return Names{
		Metrics: Metrics{
			CPUUsage:             "container_cpu_usage_seconds_total",
			MemoryWorkingSet:     "container_memory_working_set_bytes",
			CPUThrottledPeriods:  "container_cpu_cfs_throttled_periods_total",
			CPUPeriods:           "container_cpu_cfs_periods_total",
			Requests:             "kube_pod_container_resource_requests",
			Limits:               "kube_pod_container_resource_limits",
			LastTerminatedReason: "kube_pod_container_status_last_terminated_reason",
			Restarts:             "kube_pod_container_status_restarts_total",
			HPAInfo:              "kube_horizontalpodautoscaler_info",
			HPAMinReplicas:       "kube_horizontalpodautoscaler_spec_min_replicas",
			HPAMaxReplicas:       "kube_horizontalpodautoscaler_spec_max_replicas",
			HPATargetMetric:      "kube_horizontalpodautoscaler_spec_target_metric",
		},
		Labels: Labels{
			Namespace:        "namespace",
			Pod:              "pod",
			Container:        "container",
			Resource:         "resource",
			Reason:           "reason",
			HPA:              "horizontalpodautoscaler",
			ScaleTargetKind:  "scaletargetref_kind",
			ScaleTargetName:  "scaletargetref_name",
			MetricName:       "metric_name",
			MetricTargetType: "metric_target_type",
		},
	}
}

var (
	metricName = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]{0,199}$`)
	labelName  = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,99}$`)
)

func (n *Names) metricFields() map[string]*string {
	m := &n.Metrics
	return map[string]*string{
		"cpuUsage": &m.CPUUsage, "memoryWorkingSet": &m.MemoryWorkingSet,
		"cpuThrottledPeriods": &m.CPUThrottledPeriods, "cpuPeriods": &m.CPUPeriods,
		"requests": &m.Requests, "limits": &m.Limits,
		"lastTerminatedReason": &m.LastTerminatedReason, "restarts": &m.Restarts,
		"hpaInfo": &m.HPAInfo, "hpaMinReplicas": &m.HPAMinReplicas,
		"hpaMaxReplicas": &m.HPAMaxReplicas, "hpaTargetMetric": &m.HPATargetMetric,
	}
}

func (n *Names) labelFields() map[string]*string {
	l := &n.Labels
	return map[string]*string{
		"namespace": &l.Namespace, "pod": &l.Pod, "container": &l.Container,
		"resource": &l.Resource, "reason": &l.Reason, "hpa": &l.HPA,
		"scaleTargetKind": &l.ScaleTargetKind, "scaleTargetName": &l.ScaleTargetName,
		"metricName": &l.MetricName, "metricTargetType": &l.MetricTargetType,
	}
}

// MetricKeys and LabelKeys are the keys a configuration may override.
func MetricKeys() []string { n := DefaultNames(); return keys(n.metricFields()) }
func LabelKeys() []string  { n := DefaultNames(); return keys(n.labelFields()) }

func keys(m map[string]*string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Override returns n with the given metric and label names replaced, by
// key (MetricKeys, LabelKeys). An unknown key or an invalid name is an
// error.
func (n Names) Override(metrics, labels map[string]string) (Names, error) {
	set := func(fields map[string]*string, values map[string]string, what string, valid *regexp.Regexp) error {
		for k, v := range values {
			f, ok := fields[k]
			if !ok {
				return fmt.Errorf("unknown %s key %q (known: %s)", what, k, strings.Join(keys(fields), ", "))
			}
			if !valid.MatchString(v) {
				return fmt.Errorf("%s %s: %q is not a valid Prometheus %s name", what, k, v, what)
			}
			*f = v
		}
		return nil
	}
	if err := set(n.metricFields(), metrics, "metric", metricName); err != nil {
		return n, err
	}
	if err := set(n.labelFields(), labels, "label", labelName); err != nil {
		return n, err
	}
	return n, n.Validate()
}

// Validate checks every name, so a query never holds anything but names
// of the right shape.
func (n Names) Validate() error {
	for k, v := range n.metricFields() {
		if !metricName.MatchString(*v) {
			return fmt.Errorf("metric %s: %q is not a valid Prometheus metric name", k, *v)
		}
	}
	for k, v := range n.labelFields() {
		if !labelName.MatchString(*v) || strings.HasPrefix(*v, "__") {
			return fmt.Errorf("label %s: %q is not a valid Prometheus label name", k, *v)
		}
	}
	return nil
}
