package kubernetes

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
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
// A namespace list of up to maxWatchedNamespaces is watched namespace by
// namespace; a longer one is watched once per resource across all
// namespaces, and events outside the list are ignored here, so the number
// of watches stays at len(Resources) however long the list is. When the
// cluster-wide watch is forbidden (RBAC granted per namespace), that
// resource falls back to one watch per listed namespace.
//
// Each watch reconnects with capped exponential backoff on a transient
// error. One the server refuses for good (403 when the ServiceAccount
// lacks the watch verb, not granted by default; 404 or 405 when the
// resource cannot be watched) is not retried. Failures never reach the
// caller; without signals, sampling stays interval-based.
func WatchTrigger(ctx context.Context, client dynamic.Interface, namespace string, allNamespaces bool, trigger chan<- struct{}) {
	WatchTriggerWithNotice(ctx, client, namespace, allNamespaces, trigger, nil)
}

// WatchTriggerWithNotice is WatchTrigger that also calls notice, if not
// nil, once for each watch stopped because the server refused it for good,
// so the caller can say once that its changes no longer trigger a sample.
// Calls to notice are serialized.
func WatchTriggerWithNotice(ctx context.Context, client dynamic.Interface, namespace string, allNamespaces bool, trigger chan<- struct{}, notice func(string)) {
	namespaces := domain.SplitNamespaces(namespace)
	var listed map[string]bool
	switch {
	case allNamespaces || len(namespaces) == 0:
		namespaces = []string{""}
	case len(namespaces) > maxWatchedNamespaces:
		listed = make(map[string]bool, len(namespaces))
		for _, ns := range namespaces {
			listed[ns] = true
		}
		namespaces = []string{""}
	}
	var mu sync.Mutex
	stopped := func(gvr schema.GroupVersionResource, ns string, err error) {
		if notice == nil {
			return
		}
		scope := "all namespaces"
		if ns != "" {
			scope = "namespace " + ns
		}
		mu.Lock()
		defer mu.Unlock()
		notice(fmt.Sprintf("watch on %s in %s refused (%s); changes there trigger no early sample", gvr.Resource, scope, ErrorReason(err)))
	}
	var fallback func(schema.GroupVersionResource)
	if listed != nil {
		perNamespace := domain.SplitNamespaces(namespace)
		fallback = func(gvr schema.GroupVersionResource) {
			for _, ns := range perNamespace {
				go watchOne(ctx, client, gvr, ns, nil, trigger, stopped, nil)
			}
		}
	}
	for _, ns := range namespaces {
		for _, gvr := range Resources {
			go watchOne(ctx, client, gvr, ns, listed, trigger, stopped, fallback)
		}
	}
}

// maxWatchedNamespaces is the longest namespace list watched namespace by
// namespace (len(Resources) watches each).
const maxWatchedNamespaces = 8

const (
	watchMinBackoff = time.Second
	watchMaxBackoff = 30 * time.Second
)

// refusedForGood reports whether a Watch error will not go away by
// retrying: access denied, or a resource that cannot be watched.
func refusedForGood(err error) bool {
	return apierrors.IsForbidden(err) || apierrors.IsNotFound(err) || apierrors.IsMethodNotSupported(err)
}

// watchOne watches gvr in ns ("" for all namespaces) until ctx is done or
// the server refuses the watch for good. listed, if not nil, keeps only
// events in those namespaces. fallback, if not nil, takes over when the
// cluster-wide watch is forbidden.
func watchOne(ctx context.Context, client dynamic.Interface, gvr schema.GroupVersionResource, ns string, listed map[string]bool, trigger chan<- struct{}, stopped func(schema.GroupVersionResource, string, error), fallback func(schema.GroupVersionResource)) {
	backoff := watchMinBackoff
	for ctx.Err() == nil {
		w, err := client.Resource(gvr).Namespace(ns).Watch(ctx, metav1.ListOptions{})
		if err != nil {
			if fallback != nil && apierrors.IsForbidden(err) {
				fallback(gvr)
				return
			}
			if refusedForGood(err) {
				stopped(gvr, ns, err)
				return
			}
			if !sleepOrDone(ctx, backoff) {
				return
			}
			backoff = nextBackoff(backoff)
			continue
		}
		backoff = watchMinBackoff
		drained := drainWatch(ctx, w, listed, trigger)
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
// listed, if not nil, ignores events of objects outside those namespaces.
func drainWatch(ctx context.Context, w watch.Interface, listed map[string]bool, trigger chan<- struct{}) bool {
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
			if listed != nil {
				obj, err := meta.Accessor(event.Object)
				if err != nil || !listed[obj.GetNamespace()] {
					continue
				}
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
