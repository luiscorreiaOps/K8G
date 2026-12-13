package remediation

import (
	"context"
	"errors"
	"time"

	collector "github.com/luiscorreiaOps/K8G/internal/collect/kubernetes"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
)

// coverageResourceNames mirrors internal/actionplan's own identically
// named, unexported map -- the plural API resource name actionplan.Build*
// (through its own validateSource/evidence.Validate) expects as a Bundle's
// Coverage.Resource for each supported target Kind. It is not derived from
// that package (unexported) but is not business logic either: it is the
// fixed, well-known REST resource name for each Kind, already pinned
// identically on both sides by Validate/ScopeForPlan's own resourceNames.
var coverageResourceNames = map[string]string{"Deployment": "deployments", "StatefulSet": "statefulsets", "DaemonSet": "daemonsets"}

// PodSelectorForMatchLabels returns the one canonical label-selector
// string a detection connection's TargetScope.PodSelector and the real
// Pods List call below both use verbatim -- computed once so the lab
// transport guard's exact-string match (see client.go) can never be
// tripped by two semantically equal but differently formatted selectors.
func PodSelectorForMatchLabels(matchLabels map[string]string) string {
	return labels.SelectorFromSet(labels.Set(matchLabels)).String()
}

// BundleForTarget builds the minimal, single-Evidence domain.Bundle
// actionplan.Build* needs as a baseline for exactly one already-scoped
// target workload (obj must be the live *appsv1.Deployment/StatefulSet/
// DaemonSet itself, e.g. already fetched the same way Execute's own
// precheck fetches it). It reuses internal/collect/kubernetes.Normalize --
// the exact same Observation construction the project's one full
// collector uses -- rather than re-deriving container/probe/memory-limit
// field mapping by hand, so this can never silently drift from what that
// collector (and so every analyzer and typed operation precondition built
// against it) actually means by those fields. The returned Bundle carries
// no Pod, Event or any other resource's evidence -- it is not a general
// detection Bundle, only a Build* baseline.
//
// kind is required explicitly (rather than read back off obj) because a
// typed client-go Get -- unlike the dynamic/unstructured client the
// project's one full collector always uses -- leaves TypeMeta (and so
// GetObjectKind) empty on the object it returns; Normalize switches on
// exactly that field, so relying on it here would silently misclassify
// every real caller.
func BundleForTarget(obj runtime.Object, kind, cluster, namespace string, now time.Time) (domain.Bundle, error) {
	resource := coverageResourceNames[kind]
	if resource == "" {
		return domain.Bundle{}, errors.New("unsupported target kind " + kind)
	}
	m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
	if err != nil {
		return domain.Bundle{}, err
	}
	u := unstructured.Unstructured{Object: m}
	u.SetKind(kind)
	u.SetAPIVersion("apps/v1")
	o := collector.Normalize(u, cluster)
	e := evidence.New(o, now)
	return domain.Bundle{
		SchemaVersion: domain.Version, Cluster: cluster, Namespace: namespace, CollectedAt: now,
		Evidence: []domain.Evidence{e},
		Coverage: []domain.Coverage{{Resource: resource, Namespace: namespace, Status: "complete"}},
	}, nil
}

// DetectOOMKilledContainer lists the Pods matching podSelector in
// namespace -- through an already-scoped Clients.Verifier, see
// TargetScope.PodSelector/PodSelectorForMatchLabels -- and looks for a
// container whose current or immediately prior termination reason is
// OOMKilled, using internal/collect/kubernetes.Normalize to read each
// Pod's own container statuses and then the exact same predicate
// internal/analyzers/analyze.go's "pod.oom-killed" rule checks -- never a
// separate reimplementation of that signal.
//
// It returns ("", "", nil) when no container currently qualifies: that is
// a real, common, non-error outcome (nothing to remediate right now), not
// a failure. It returns a non-nil error -- never a guess -- when more than
// one distinct container qualifies, across one or more Pods, since there
// is then no single unambiguous target for a bounded automatic
// memory-limit bump.
func DetectOOMKilledContainer(ctx context.Context, c Clients, namespace, podSelector, cluster string) (podName, containerName string, err error) {
	if podSelector == "" {
		return "", "", errors.New("pod selector required")
	}
	pods, err := c.Verifier.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{LabelSelector: podSelector, Limit: PodListLimit})
	if err != nil {
		return "", "", err
	}
	type hit struct{ pod, container string }
	var hits []hit
	for _, pod := range pods.Items {
		m, cerr := runtime.DefaultUnstructuredConverter.ToUnstructured(&pod)
		if cerr != nil {
			return "", "", cerr
		}
		u := unstructured.Unstructured{Object: m}
		u.SetKind("Pod")
		u.SetAPIVersion("v1")
		o := collector.Normalize(u, cluster)
		for _, ct := range o.Containers {
			if ct.Terminated == "OOMKilled" || ct.PreviousTermination == "OOMKilled" {
				hits = append(hits, hit{pod.Name, ct.Name})
			}
		}
	}
	if len(hits) == 0 {
		return "", "", nil
	}
	distinct := map[string]bool{}
	for _, h := range hits {
		distinct[h.container] = true
	}
	if len(hits) > 1 || len(distinct) > 1 {
		return "", "", errors.New("more than one container shows an OOMKilled termination; refusing to guess which one to remediate")
	}
	return hits[0].pod, hits[0].container, nil
}

// SuggestOperation is the entire "detect -> suggest a typed operation"
// glue this package adds on top of its own already-complete policy/
// approval/execution/audit machinery (AutoApprove, Execute): today it
// knows exactly one unambiguous, structurally verifiable signal -- an
// OOMKilled container, which "bump-memory-limit" directly addresses (see
// actionplan.BuildBumpMemoryLimit's own doc comment) -- deliberately
// narrow rather than reusing the general Finding pipeline (internal/
// analyzers), which also covers signals (crash-looping, unschedulable,
// probe-failing's own Event dependency, Prometheus-based saturation with
// no per-container attribution) that have no safe, unambiguous automatic
// fix today. It returns ("", "", nil) when nothing currently qualifies,
// never a guess.
func SuggestOperation(ctx context.Context, c Clients, namespace, podSelector, cluster string) (operation, container string, err error) {
	_, container, err = DetectOOMKilledContainer(ctx, c, namespace, podSelector, cluster)
	if err != nil || container == "" {
		return "", "", err
	}
	return "bump-memory-limit", container, nil
}
