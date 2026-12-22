package kubernetes

import (
	"context"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	dynamicfake "k8s.io/client-go/dynamic/fake"
)

// testListKinds maps each GVR in Resources to its List Kind, which the fake
// dynamic client needs to serve List and Watch.
var testListKinds = map[schema.GroupVersionResource]string{
	{Version: "v1", Resource: "pods"}:                                      "PodList",
	{Group: "apps", Version: "v1", Resource: "deployments"}:                "DeploymentList",
	{Group: "apps", Version: "v1", Resource: "replicasets"}:                "ReplicaSetList",
	{Group: "apps", Version: "v1", Resource: "statefulsets"}:               "StatefulSetList",
	{Group: "apps", Version: "v1", Resource: "daemonsets"}:                 "DaemonSetList",
	{Version: "v1", Resource: "services"}:                                  "ServiceList",
	{Group: "discovery.k8s.io", Version: "v1", Resource: "endpointslices"}: "EndpointSliceList",
	{Version: "v1", Resource: "events"}:                                    "EventList",
	{Version: "v1", Resource: "persistentvolumeclaims"}:                    "PersistentVolumeClaimList",
}

func TestWatchTriggerFiresOnRealEvent(t *testing.T) {
	client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), testListKinds)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	trigger := make(chan struct{}, 1)
	WatchTrigger(ctx, client, "demo", false, trigger)
	// Give the watch goroutines time to start before creating the object.
	time.Sleep(100 * time.Millisecond)
	pod := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": "p1", "namespace": "demo"},
	}}
	if _, err := client.Resource(schema.GroupVersionResource{Version: "v1", Resource: "pods"}).Namespace("demo").Create(ctx, pod, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-trigger:
	case <-time.After(3 * time.Second):
		t.Fatal("expected a trigger signal after a real watch ADDED event")
	}
}

func TestWatchTriggerCoalescesBurstsIntoOnePendingSignal(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	trigger := make(chan struct{}, 1)
	events := make(chan watch.Event, 5)
	for i := 0; i < 5; i++ {
		events <- watch.Event{Type: watch.Added, Object: &unstructured.Unstructured{}}
	}
	close(events)
	// Drain the whole burst before reading the signal; reading
	// concurrently could let a later event signal again.
	if !drainWatch(ctx, watch.NewProxyWatcher(events), trigger) {
		t.Fatal("expected the finite event stream to finish draining")
	}

	select {
	case <-trigger:
	case <-time.After(3 * time.Second):
		t.Fatal("expected at least one trigger signal after a burst of real events")
	}
	// trigger has capacity 1 and sends are non-blocking, so one burst
	// must leave at most one pending signal.
	select {
	case <-trigger:
		t.Fatal("expected the burst to coalesce into a single pending signal, found a second one queued")
	default:
	}
}

func TestWatchTriggerToleratesAnUnavailableResourceType(t *testing.T) {
	// No list kinds are registered, so every watch fails and retries.
	// WatchTrigger must not panic or block, and ctx cancellation must
	// stop all watches.
	client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{})
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	trigger := make(chan struct{}, 1)
	WatchTrigger(ctx, client, "demo", false, trigger)
	<-ctx.Done()
	select {
	case <-trigger:
		t.Fatal("expected no trigger signal when every watch target is unavailable")
	default:
	}
}
