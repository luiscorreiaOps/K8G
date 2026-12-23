package kubernetes

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	clienttesting "k8s.io/client-go/testing"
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
	if !drainWatch(ctx, watch.NewProxyWatcher(events), nil, trigger) {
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

// watchCalls counts the Watch calls a fake client receives, by namespace,
// passing each on to the default reactor unless refuse is set.
type watchCalls struct {
	mu     sync.Mutex
	byNS   map[string]int
	refuse bool
	// refuseAll refuses only cluster-wide watches, as RBAC granted per
	// namespace does.
	refuseAll bool
}

func (c *watchCalls) react(action clienttesting.Action) (bool, watch.Interface, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.byNS == nil {
		c.byNS = map[string]int{}
	}
	c.byNS[action.GetNamespace()]++
	if c.refuse || (c.refuseAll && action.GetNamespace() == "") {
		gvr := action.GetResource()
		return true, nil, apierrors.NewForbidden(gvr.GroupResource(), "", fmt.Errorf("cannot watch"))
	}
	return false, nil, nil
}

func (c *watchCalls) counts() map[string]int {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]int{}
	for k, v := range c.byNS {
		out[k] = v
	}
	return out
}

// TestWatchTriggerStopsAForbiddenWatch: without the watch verb every watch
// is refused with 403; each is tried once and reported once, not retried
// every few seconds for as long as the process runs.
func TestWatchTriggerStopsAForbiddenWatch(t *testing.T) {
	client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), testListKinds)
	calls := &watchCalls{refuse: true}
	client.PrependWatchReactor("*", calls.react)
	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	var mu sync.Mutex
	var notices []string
	WatchTriggerWithNotice(ctx, client, "demo", false, make(chan struct{}, 1), func(msg string) {
		mu.Lock()
		defer mu.Unlock()
		notices = append(notices, msg)
	})
	<-ctx.Done()
	if got := calls.counts()["demo"]; got != len(Resources) {
		t.Fatalf("%d watch calls in 2.5s, want one per resource (%d)", got, len(Resources))
	}
	mu.Lock()
	defer mu.Unlock()
	if len(notices) != len(Resources) || !strings.Contains(notices[0], "access-denied") || !strings.Contains(notices[0], "demo") {
		t.Fatalf("notices %q", notices)
	}
}

// TestWatchTriggerCapsALongNamespaceList: a long namespace list is watched
// once per resource across all namespaces, not once per resource and
// namespace, and only changes in a listed namespace signal.
func TestWatchTriggerCapsALongNamespaceList(t *testing.T) {
	client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), testListKinds)
	calls := &watchCalls{}
	client.PrependWatchReactor("*", calls.react)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var names []string
	for i := range 50 {
		names = append(names, fmt.Sprintf("team-%d", i))
	}
	trigger := make(chan struct{}, 1)
	WatchTrigger(ctx, client, strings.Join(names, ","), false, trigger)
	time.Sleep(200 * time.Millisecond)
	counts := calls.counts()
	if len(counts) != 1 || counts[""] != len(Resources) {
		t.Fatalf("watch calls by namespace %v: want %d cluster-wide watches only", counts, len(Resources))
	}
	pods := client.Resource(schema.GroupVersionResource{Version: "v1", Resource: "pods"})
	create := func(ns, name string) {
		pod := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": name, "namespace": ns}}}
		if _, err := pods.Namespace(ns).Create(ctx, pod, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	create("not-listed", "p0")
	select {
	case <-trigger:
		t.Fatal("a change outside the namespace list signalled")
	case <-time.After(300 * time.Millisecond):
	}
	create("team-7", "p1")
	select {
	case <-trigger:
	case <-time.After(3 * time.Second):
		t.Fatal("a change in a listed namespace did not signal")
	}
	// A short list keeps one watch per namespace.
	short := &watchCalls{}
	client2 := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), testListKinds)
	client2.PrependWatchReactor("*", short.react)
	WatchTrigger(ctx, client2, "a,b", false, make(chan struct{}, 1))
	time.Sleep(200 * time.Millisecond)
	if c := short.counts(); len(c) != 2 || c["a"] != len(Resources) || c["b"] != len(Resources) {
		t.Fatalf("short list watch calls %v", c)
	}
}

// With RBAC granted per namespace, a refused cluster-wide watch falls back
// to one watch per listed namespace instead of losing early samples.
func TestWatchTriggerFallsBackPerNamespace(t *testing.T) {
	client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), testListKinds)
	calls := &watchCalls{refuseAll: true}
	client.PrependWatchReactor("*", calls.react)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var names []string
	for i := range 10 {
		names = append(names, fmt.Sprintf("team-%d", i))
	}
	var notices []string
	var mu sync.Mutex
	WatchTriggerWithNotice(ctx, client, strings.Join(names, ","), false, make(chan struct{}, 1), func(s string) {
		mu.Lock()
		defer mu.Unlock()
		notices = append(notices, s)
	})
	time.Sleep(300 * time.Millisecond)
	c := calls.counts()
	if c[""] != len(Resources) || c["team-3"] != len(Resources) || len(c) != 11 {
		t.Fatalf("watch calls by namespace %v", c)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(notices) != 0 {
		t.Fatalf("the per-namespace fallback was reported as refused: %v", notices)
	}
}
