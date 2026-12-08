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

// testListKinds maps every GVR this project's bounded Collect already
// tracks to its List Kind, which the fake dynamic client needs to serve
// List/Watch for that resource type at all.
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
	// Let the per-GVR watch goroutines actually establish before creating
	// the object -- a fake client's Watch is effectively instant, but this
	// keeps the test robust against scheduling jitter instead of racing it.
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
	// Drain the entire finite burst before consuming its pending signal.
	// Concurrent consumption can legitimately allow a later event to signal again.
	if !drainWatch(ctx, watch.NewProxyWatcher(events), trigger) {
		t.Fatal("expected the finite event stream to finish draining")
	}

	select {
	case <-trigger:
	case <-time.After(3 * time.Second):
		t.Fatal("expected at least one trigger signal after a burst of real events")
	}
	// The channel is buffered to exactly 1 and every send is non-blocking
	// (coalescing): draining it must never find a second pending signal
	// queued up from the same burst.
	select {
	case <-trigger:
		t.Fatal("expected the burst to coalesce into a single pending signal, found a second one queued")
	default:
	}
}

func TestWatchTriggerToleratesAnUnavailableResourceType(t *testing.T) {
	// Deliberately register no list kinds at all: every one of the (up to
	// 9) per-GVR watches will fail immediately and retry with backoff. This
	// must never panic, block indefinitely, or prevent ctx cancellation
	// from stopping all of them cleanly -- the whole point of "best-effort,
	// never fatal" (see WatchTrigger's doc comment).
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
