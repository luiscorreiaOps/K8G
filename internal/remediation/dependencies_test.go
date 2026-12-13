package remediation

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestSelectorMatchesRequiresEveryKey(t *testing.T) {
	labels := map[string]string{"app": "demo", "tier": "web"}
	if !selectorMatches(map[string]string{"app": "demo"}, labels) {
		t.Fatal("expected a subset selector to match")
	}
	if selectorMatches(map[string]string{"app": "other"}, labels) {
		t.Fatal("expected a mismatched value to fail")
	}
	if selectorMatches(map[string]string{"missing": "x"}, labels) {
		t.Fatal("expected a missing key to fail")
	}
	if selectorMatches(nil, labels) {
		t.Fatal("expected an empty selector to never match")
	}
}

func TestHasReadyAddress(t *testing.T) {
	notReady := false
	if hasReadyAddress(discoveryv1.EndpointSlice{}) {
		t.Fatal("expected no endpoints to mean not ready")
	}
	if hasReadyAddress(discoveryv1.EndpointSlice{Endpoints: []discoveryv1.Endpoint{{}}}) {
		t.Fatal("expected an endpoint with no addresses to mean not ready")
	}
	if hasReadyAddress(discoveryv1.EndpointSlice{Endpoints: []discoveryv1.Endpoint{{Addresses: []string{"10.0.0.1"}, Conditions: discoveryv1.EndpointConditions{Ready: &notReady}}}}) {
		t.Fatal("expected an endpoint with an address but Ready=false to mean not ready")
	}
	if !hasReadyAddress(discoveryv1.EndpointSlice{Endpoints: []discoveryv1.Endpoint{{Addresses: []string{"10.0.0.1"}}}}) {
		t.Fatal("expected an endpoint with an address and no Ready condition to mean ready")
	}
}

func TestCheckDependentServicesIgnoresServicesWithNoSelector(t *testing.T) {
	headless := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "headless", Namespace: testNamespace}}
	client := fake.NewSimpleClientset(headless)
	if err := checkDependentServices(context.Background(), client, testNamespace, map[string]string{"app": "demo"}); err != nil {
		t.Fatalf("expected a selector-less Service to be ignored, got %v", err)
	}
}

func TestCheckDependentServicesRejectsAMatchingServiceWithNoEndpointsObject(t *testing.T) {
	svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "demo", Namespace: testNamespace}, Spec: corev1.ServiceSpec{Selector: map[string]string{"app": "demo"}}}
	client := fake.NewSimpleClientset(svc)
	if err := checkDependentServices(context.Background(), client, testNamespace, map[string]string{"app": "demo"}); err == nil {
		t.Fatal("expected a matching Service with no Endpoints object at all to be rejected")
	}
}
