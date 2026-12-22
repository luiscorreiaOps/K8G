// Package podnames derives, from Kubernetes' own Pod naming rules, which Pod
// names belong to a workload, so observability probes (metrics, traces) can
// find a workload target's Pods without listing them.
package podnames

import "regexp"

// suffix is the random suffix the API server appends to a generateName
// (apiserver's names.SimpleNameGenerator: 5 characters from a fixed
// lowercase alphanumeric alphabet). Matching exactly five characters keeps
// one workload's pattern from also matching a sibling workload whose name
// merely extends it (broker vs broker-dev).
const suffix = "[a-z0-9]{5}"

// Pattern returns an RE2 pattern (PromQL and TraceQL regex matchers
// are fully anchored) matching the names of the Pods a target of this kind
// owns, built from Kubernetes' own Pod naming rules:
//   - Deployment: <name>-<pod-template-hash>-<suffix>
//   - StatefulSet: <name>-<ordinal>
//   - CronJob: <name>-<scheduled-time>-<suffix> (its Job is <name>-<time>)
//   - ReplicaSet, DaemonSet, Job: <name>-<suffix>
//   - Pod (and any other kind): exactly <name>
//
// It lets a probe find a workload target's Pods instead of searching for a
// Pod literally named after the workload, which never exists.
func Pattern(kind, name string) string {
	quoted := regexp.QuoteMeta(name)
	switch kind {
	case "Deployment":
		return quoted + "-[a-z0-9]+-" + suffix
	case "StatefulSet":
		return quoted + "-[0-9]+"
	case "CronJob":
		return quoted + "-[0-9]+-" + suffix
	case "ReplicaSet", "DaemonSet", "Job":
		return quoted + "-" + suffix
	default:
		return quoted
	}
}

// otelAttributes maps a target kind to the OpenTelemetry semantic-
// convention resource attribute naming it, as the Collector's/Alloy's
// k8sattributes processor sets on every span.
var otelAttributes = map[string]string{
	"Pod":         "k8s.pod.name",
	"Deployment":  "k8s.deployment.name",
	"StatefulSet": "k8s.statefulset.name",
	"DaemonSet":   "k8s.daemonset.name",
	"ReplicaSet":  "k8s.replicaset.name",
	"Job":         "k8s.job.name",
	"CronJob":     "k8s.cronjob.name",
}

// OTelAttribute returns the span resource attribute (without TraceQL's
// "resource." scope) that names a target of this kind, or "" for kinds no
// semantic convention attribute names (e.g. Service).
func OTelAttribute(kind string) string { return otelAttributes[kind] }
