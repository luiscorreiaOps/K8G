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

// coverageResourceNames maps each supported Kind to the plural resource
// name actionplan expects in Coverage.Resource. It duplicates an
// unexported map in internal/actionplan.
var coverageResourceNames = map[string]string{"Deployment": "deployments", "StatefulSet": "statefulsets", "DaemonSet": "daemonsets"}

// PodSelectorForMatchLabels returns the canonical selector string. Both
// TargetScope.PodSelector and the Pods List call must use it verbatim,
// because the transport guard (client.go) compares selectors as exact
// strings.
func PodSelectorForMatchLabels(matchLabels map[string]string) string {
	return labels.SelectorFromSet(labels.Set(matchLabels)).String()
}

// BundleForTarget builds a single-Evidence Bundle for the live target obj
// (a Deployment, StatefulSet or DaemonSet), to serve as the baseline for
// actionplan.Build*. It reuses collector.Normalize so field mapping matches
// the full collector. The Bundle holds no other resources.
//
// kind must be passed explicitly: typed client-go Gets return objects with
// empty TypeMeta, and Normalize switches on the kind.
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

// DetectOOMKilledContainer lists Pods matching podSelector through the
// scoped Clients.Verifier and returns the container whose current or last
// termination reason is OOMKilled, using the same predicate as the
// "pod.oom-killed" analyzer. It returns ("", "", nil) when none qualifies,
// and an error when more than one distinct container does, since there is
// then no single target. Replicas of one container that all OOM are one
// target: a memory bump patches that container in the Pod template once,
// so the first such Pod by name is returned. Only owner's own Pods count:
// another workload's Pods with the same labels are not this one's signal.
func DetectOOMKilledContainer(ctx context.Context, c Clients, namespace, podSelector string, owner PodOwner, cluster string) (podName, containerName string, err error) {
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
		if !owner.owns(&pod) {
			continue
		}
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
	if len(distinct) > 1 {
		return "", "", errors.New("more than one container shows an OOMKilled termination; refusing to guess which one to remediate")
	}
	first := hits[0]
	for _, h := range hits[1:] {
		if h.pod < first.pod {
			first = h
		}
	}
	return first.pod, first.container, nil
}

// SuggestOperation maps a live signal to a typed operation. It currently
// knows only one: an OOMKilled container, addressed by "bump-memory-limit".
// Other findings (crash loops, unschedulable pods, saturation) have no safe
// unambiguous automatic fix. It returns ("", "", nil) when nothing
// qualifies.
func SuggestOperation(ctx context.Context, c Clients, namespace, podSelector string, owner PodOwner, cluster string) (operation, container string, err error) {
	_, container, err = DetectOOMKilledContainer(ctx, c, namespace, podSelector, owner, cluster)
	if err != nil || container == "" {
		return "", "", err
	}
	return "bump-memory-limit", container, nil
}
