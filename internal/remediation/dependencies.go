package remediation

import (
	"context"
	"errors"
	"fmt"

	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// checkDependentServices proves that every Service in namespace selecting
// podLabels (i.e. a Service that routes traffic to this exact target) has
// at least one ready EndpointSlice address. Rollout health alone only
// proves Kubernetes reconciled the desired replica count -- a Service
// selecting an otherwise-"healthy" target with zero ready endpoints (e.g. a
// readiness probe that never passes, or a label mismatch) is a real outage.
// This check is unconditional: unlike SLOs, there is no opt-out, since a
// Service with no ready endpoint is never an acceptable "Verified" state.
//
// EndpointSlices (not the deprecated Endpoints API) are the source of
// truth: a Service's slices carry the kubernetes.io/service-name label
// rather than the Service's own name, and a Service can have more than one
// slice, so readiness is OR'd across every slice naming that Service.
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

// selectorMatches reports whether every key in selector is present in
// labels with the same value. An empty selector never matches here --
// callers must exclude it before calling, since a Service with no selector
// is unrelated to any specific target by definition.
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

// targetPodLabels fetches the live pod template labels for the already-
// verified target, used as the selector-match input for
// checkDependentServices. This is a plain Get on the same object run already
// fetched during rollout verification -- the guard already allows it (the
// target's own resourcePath, zero query params), so no guard change is
// needed for this half of the check.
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
	default:
		return nil, errors.New("unsupported target kind")
	}
}
