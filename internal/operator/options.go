package operator

import "sigs.k8s.io/controller-runtime/pkg/controller"

// controllerOptions resolves the shared concurrency/backpressure knobs for
// every reconciler in this package into a controller.Options value ready to
// pass to ctrl.NewControllerManagedBy(mgr).WithOptions(...). maxConcurrent
// <= 0 keeps controller-runtime's own default of exactly one worker.
//
// Scope decision, made explicit here rather than left to guesswork: this
// package deliberately does NOT build a custom priority workqueue or a
// separate incremental cache of each CRD's own Target resource. Priority
// has no defined criterion anywhere in this project (which Incident,
// Investigation or RemediationPlan should run before another is a product
// decision nobody has made yet -- inventing one here would be a guess, not
// an implementation), and a hand-rolled object cache for Target resources
// would duplicate the correctness-sensitive relist/resourceVersion handling
// collect/kubernetes's own WatchTrigger deliberately avoids (see that
// file's doc comment) for no real benefit: every one of these three
// reconcilers already gates on its own object's terminal Phase (see each
// Reconcile), so a Target-resource change after that point is never
// supposed to re-trigger anything automatically -- a new Incident/
// RemediationPlan object is how a new investigation/remediation cycle is
// started, by design (see engine_types.go).
//
// What IS real and now explicit rather than an invisible, unconfigured
// default: MaxConcurrentReconciles below controls how many of this
// reconciler's workers run concurrently (default 1, serial), and
// controller-runtime's own workqueue -- used unconditionally by every
// controller built through ctrl.NewControllerManagedBy, with no opt-out --
// already deduplicates by object key (a key enqueued twice while already
// queued or being processed collapses to one pending reconcile) and already
// rate-limits requeues with its default MaxOfRateLimiter (an overall token
// bucket plus a real per-item exponential backoff) whenever Reconcile
// returns an error or a requeue -- genuine backpressure, not something this
// package needs to reimplement.
func controllerOptions(maxConcurrent int) controller.Options {
	if maxConcurrent <= 0 {
		maxConcurrent = 1
	}
	return controller.Options{MaxConcurrentReconciles: maxConcurrent}
}
