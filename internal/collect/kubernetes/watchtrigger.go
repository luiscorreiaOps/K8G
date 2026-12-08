package kubernetes

import (
	"context"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
)

// WatchTrigger opens one Kubernetes Watch per entry in Resources (the exact
// same bounded GVR list the ordinary List-based Collect already uses) and
// sends (non-blocking, coalesced) on trigger whenever a real ADDED/MODIFIED/
// DELETED event is observed -- so a caller like monitor.Run's periodic
// sampling loop can react to genuine cluster activity sooner than its next
// scheduled tick.
//
// This is deliberately NOT an informer/cache: it never builds or maintains
// its own view of cluster state from watch events, and the watch's own
// resourceVersion continuity is never relied on for anything. It is purely
// a low-latency "something changed" signal; the actual evidence for every
// triggered sample still comes from the same bounded, paginated, already-
// validated Collect used everywhere else in this project. This sidesteps
// the hard correctness problems a real informer has to solve (relist on a
// stale/expired resourceVersion, maintaining a consistent object cache)
// because this code never needs any of their guarantees.
//
// Bounded and best-effort: each of the (at most 9) resource watches
// reconnects on its own with capped exponential backoff on any error,
// including a 403 from a ServiceAccount that was never granted the `watch`
// verb (this project's default RBAC only grants get/list -- `watch` is an
// explicit, additional opt-in for whoever enables this feature). A watch
// failure here is never fatal and never surfaces to the caller: at worst,
// sampling simply falls back to the exact pure-interval-based behavior that
// existed before this feature, which is what happens if trigger is never
// signaled at all.
func WatchTrigger(ctx context.Context, client dynamic.Interface, namespace string, allNamespaces bool, trigger chan<- struct{}) {
	ns := namespace
	if allNamespaces {
		ns = ""
	}
	for _, gvr := range Resources {
		go watchOne(ctx, client, gvr, ns, trigger)
	}
}

const (
	watchMinBackoff = time.Second
	watchMaxBackoff = 30 * time.Second
)

func watchOne(ctx context.Context, client dynamic.Interface, gvr schema.GroupVersionResource, ns string, trigger chan<- struct{}) {
	backoff := watchMinBackoff
	for ctx.Err() == nil {
		w, err := client.Resource(gvr).Namespace(ns).Watch(ctx, metav1.ListOptions{})
		if err != nil {
			if !sleepOrDone(ctx, backoff) {
				return
			}
			backoff = nextBackoff(backoff)
			continue
		}
		backoff = watchMinBackoff
		drained := drainWatch(ctx, w, trigger)
		w.Stop()
		if !drained {
			return
		}
		if !sleepOrDone(ctx, watchMinBackoff) {
			return
		}
	}
}

// drainWatch consumes events until the channel closes (server-side
// disconnect/expiry, a normal and expected occurrence) or ctx is done.
// Returns false only when ctx is done, telling the caller to stop
// reconnecting entirely.
func drainWatch(ctx context.Context, w watch.Interface, trigger chan<- struct{}) bool {
	for {
		select {
		case <-ctx.Done():
			return false
		case event, ok := <-w.ResultChan():
			if !ok {
				return true
			}
			if event.Type == watch.Bookmark || event.Type == watch.Error {
				continue
			}
			select {
			case trigger <- struct{}{}:
			default:
			}
		}
	}
}

func sleepOrDone(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func nextBackoff(d time.Duration) time.Duration {
	d *= 2
	if d > watchMaxBackoff {
		return watchMaxBackoff
	}
	return d
}
