package remediation

import (
	"context"
	"errors"
	"fmt"

	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// checkDependentServices requires every Service in namespace that selects
// podLabels to have at least one ready EndpointSlice address. Rollout
// health alone does not catch a Service with no ready endpoints (failing
// readiness, label mismatch). Unlike SLOs, this check cannot be disabled.
//
// Slices are found by the kubernetes.io/service-name label, and a Service
// may have several, so readiness is OR'd across them.
func checkDependentServices(ctx context.Context, verifier kubernetes.Interface, namespace string, podLabels map[string]string) error {
	services, err := verifier.CoreV1().Services(namespace).List(ctx, metav1.ListOptions{Limit: DependencyListLimit})
	if err != nil {
		return fmt.Errorf("listing services: %w", err)
	}
	slices, err := verifier.DiscoveryV1().EndpointSlices(namespace).List(ctx, metav1.ListOptions{Limit: DependencyListLimit})
	if err != nil {
		return fmt.Errorf("listing endpointslices: %w", err)
	}
	readyByService := map[string]bool{}
	for _, slice := range slices.Items {
		svcName := slice.Labels[discoveryv1.LabelServiceName]
		if svcName == "" || readyByService[svcName] {
			continue
		}
		readyByService[svcName] = hasReadyAddress(slice)
	}
	for _, svc := range services.Items {
		if len(svc.Spec.Selector) == 0 || !selectorMatches(svc.Spec.Selector, podLabels) {
			continue
		}
		if !readyByService[svc.Name] {
			return fmt.Errorf("service %q selects this target but has no ready endpoint", svc.Name)
		}
	}
	return nil
}

// selectorMatches reports whether labels contain every key/value in
// selector. An empty selector never matches: a Service without a selector
// is not tied to any target.
func selectorMatches(selector, labels map[string]string) bool {
	if len(selector) == 0 {
		return false
	}
	for k, v := range selector {
		if labels[k] != v {
			return false
		}
	}
	return true
}

// hasReadyAddress reports whether slice carries at least one endpoint with
// an address and no explicit not-ready condition (a nil Ready means ready,
// per the EndpointSlice API).
func hasReadyAddress(slice discoveryv1.EndpointSlice) bool {
	for _, ep := range slice.Endpoints {
		if len(ep.Addresses) == 0 {
			continue
		}
		if ep.Conditions.Ready == nil || *ep.Conditions.Ready {
			return true
		}
	}
	return false
}

// targetPodLabels returns the live pod template labels of the target (for
// a HorizontalPodAutoscaler, of its scale target), used to match Services
// in checkDependentServices. It reads only the target's own path and its
// scale target's, which the transport guard allows.
func targetPodLabels(ctx context.Context, verifier kubernetes.Interface, namespace, kind, name string) (map[string]string, error) {
	switch kind {
	case "Deployment":
		d, err := verifier.AppsV1().Deployments(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		return d.Spec.Template.Labels, nil
	case "StatefulSet":
		s, err := verifier.AppsV1().StatefulSets(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		return s.Spec.Template.Labels, nil
	case "DaemonSet":
		ds, err := verifier.AppsV1().DaemonSets(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		return ds.Spec.Template.Labels, nil
	case hpaKind:
		h, err := verifier.AutoscalingV2().HorizontalPodAutoscalers(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		workload, err := readScaleTarget(ctx, verifier, namespace, h.Spec.ScaleTargetRef.Kind, h.Spec.ScaleTargetRef.Name)
		if err != nil {
			return nil, err
		}
		return workload.template.Labels, nil
	default:
		return nil, errors.New("unsupported target kind")
	}
}
