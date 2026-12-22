package operator

import "sigs.k8s.io/controller-runtime/pkg/controller"

// controllerOptions returns the controller.Options shared by every
// reconciler in this package. maxConcurrent <= 0 means one worker.
//
// No custom priority queue or Target-resource cache is built: there is no
// defined priority order, and each reconciler stops at its object's terminal
// Phase, so Target changes are not meant to retrigger work (a new object
// starts a new cycle). controller-runtime's workqueue already deduplicates by
// object key and rate-limits requeues with per-item exponential backoff.
func controllerOptions(maxConcurrent int) controller.Options {
	if maxConcurrent <= 0 {
		maxConcurrent = 1
	}
	return controller.Options{MaxConcurrentReconciles: maxConcurrent}
}
