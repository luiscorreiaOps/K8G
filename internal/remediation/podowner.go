package remediation

import (
	"context"
	"errors"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// PodOwner names the workload whose Pods an OOM decision may count. A
// label selector alone can match Pods of another workload with the same
// labels; owns keeps only the workload's own Pods, from what each Pod
// carries, so the verifier needs no read beyond the selected Pods List.
type PodOwner struct {
	Kind string
	Name string
	UID  types.UID
}

// owns reports whether pod is controlled by o. A StatefulSet or DaemonSet
// controls its Pods directly, so the controller reference must name it
// and carry its UID. A Deployment controls them through a ReplicaSet that
// the Deployment controller names <deployment>-<pod-template-hash>, the
// hash every Pod of that ReplicaSet carries as a label; a ReplicaSet of
// that name is the Deployment's own, since names are unique in a
// namespace and the controller picks another hash on a collision.
func (o PodOwner) owns(pod *corev1.Pod) bool {
	ref := metav1.GetControllerOf(pod)
	if ref == nil || o.Name == "" {
		return false
	}
	switch o.Kind {
	case "Deployment":
		hash := pod.Labels[appsv1.DefaultDeploymentUniqueLabelKey]
		return hash != "" && ref.Kind == "ReplicaSet" && ref.APIVersion == "apps/v1" && ref.Name == o.Name+"-"+hash
	case "StatefulSet", "DaemonSet":
		return o.UID != "" && ref.Kind == o.Kind && ref.APIVersion == "apps/v1" && ref.Name == o.Name && ref.UID == o.UID
	}
	return false
}

// oomRestartWindow bounds how long after an OOM kill a container that is
// running again but not Ready still counts as down because of it: long
// enough for a restarted container to start and pass its readiness
// probe, short enough that a container stuck unready long after an old
// OOM is judged down for some other reason.
const oomRestartWindow = 10 * time.Minute

// downByOOM reports whether container status cs explains a Pod that is
// not Ready by an OOM kill: the container is terminated by one now, is
// waiting to restart after one (the crash loop's back-off), or restarted
// after one within oomRestartWindow of now.
func downByOOM(cs corev1.ContainerStatus, now time.Time) bool {
	if t := cs.State.Terminated; t != nil {
		return t.Reason == "OOMKilled"
	}
	last := cs.LastTerminationState.Terminated
	if last == nil || last.Reason != "OOMKilled" {
		return false
	}
	if cs.State.Waiting != nil {
		return true
	}
	return cs.State.Running != nil && !last.FinishedAt.IsZero() && now.Sub(last.FinishedAt.Time) <= oomRestartWindow
}

// LivePodSelector reads the live target through the verifier and returns
// the selector of its Pods and their owner, for a memory bump that is
// to name its Pods (actionplan.WithPodSelector). It returns an empty
// selector, and no error, when the target selects with expressions or
// selects nothing: the plan then keeps the healthy-baseline rule.
func LivePodSelector(ctx context.Context, c Clients, namespace, kind, name string) (string, PodOwner, error) {
	var (
		selector *metav1.LabelSelector
		uid      types.UID
	)
	switch kind {
	case "Deployment":
		d, err := c.Verifier.AppsV1().Deployments(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return "", PodOwner{}, err
		}
		selector, uid = d.Spec.Selector, d.UID
	case "StatefulSet":
		s, err := c.Verifier.AppsV1().StatefulSets(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return "", PodOwner{}, err
		}
		selector, uid = s.Spec.Selector, s.UID
	case "DaemonSet":
		d, err := c.Verifier.AppsV1().DaemonSets(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return "", PodOwner{}, err
		}
		selector, uid = d.Spec.Selector, d.UID
	default:
		return "", PodOwner{}, errors.New("unsupported target kind " + kind)
	}
	owner := PodOwner{Kind: kind, Name: name, UID: uid}
	if selector == nil || len(selector.MatchExpressions) != 0 || len(selector.MatchLabels) == 0 {
		return "", owner, nil
	}
	return PodSelectorForMatchLabels(selector.MatchLabels), owner, nil
}
