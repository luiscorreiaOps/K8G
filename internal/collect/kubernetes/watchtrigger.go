package kubernetes

import (
	"context"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
)

// WatchTrigger opens one Watch per entry in Resources and sends a
// non-blocking, coalesced signal on trigger for each event other than
// Bookmark and Error, so a caller such as monitor.Run can sample before its
// next tick.
//
// It is not an informer: no state is built from the events and
// resourceVersion continuity is not relied on. Evidence still comes from
// Collect, so relisting and cache consistency are not concerns here.
//
// Each watch reconnects with capped exponential backoff on any error,
// including 403 when the ServiceAccount lacks the watch verb (not granted
// by default). Failures never reach the caller; without signals, sampling
// stays interval-based.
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

// drainWatch consumes events until the server closes the channel (normal on
// timeout or expiry) or ctx is done. It returns false only when ctx is done.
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
