package kubernetes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/progress"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
)

var Resources = []schema.GroupVersionResource{
	{Version: "v1", Resource: "pods"}, {Group: "apps", Version: "v1", Resource: "deployments"},
	{Group: "apps", Version: "v1", Resource: "replicasets"}, {Group: "apps", Version: "v1", Resource: "statefulsets"}, {Group: "apps", Version: "v1", Resource: "daemonsets"},
	{Version: "v1", Resource: "services"}, {Group: "discovery.k8s.io", Version: "v1", Resource: "endpointslices"},
	{Version: "v1", Resource: "events"}, {Version: "v1", Resource: "persistentvolumeclaims"},
	{Group: "batch", Version: "v1", Resource: "jobs"}, {Group: "batch", Version: "v1", Resource: "cronjobs"},
	{Group: "autoscaling", Version: "v2", Resource: "horizontalpodautoscalers"},
	{Version: "v1", Resource: "resourcequotas"},
	{Group: "policy", Version: "v1", Resource: "poddisruptionbudgets"},
	{Group: "networking.k8s.io", Version: "v1", Resource: "ingresses"},
	{Group: "networking.k8s.io", Version: "v1", Resource: "networkpolicies"},
	{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "roles"},
	{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "rolebindings"},
}

// CertManagerCertificates is cert-manager's Certificate resource, whose
// status reports expiry and readiness without needing read access to TLS
// Secrets. Like the other third-party CRDs below it is opt-in
// (Options.CertManager): collecting a missing CRD unconditionally would mark
// every scan without it as partial.
var CertManagerCertificates = schema.GroupVersionResource{Group: "cert-manager.io", Version: "v1", Resource: "certificates"}

// PolicyReportsGVR is the Policy WG's namespaced PolicyReport
// (wgpolicyk8s.io/v1alpha2), populated by Kyverno and other policy engines.
// Normalize fans its results out to the resources they refer to.
var PolicyReportsGVR = schema.GroupVersionResource{Group: "wgpolicyk8s.io", Version: "v1alpha2", Resource: "policyreports"}

// ClusterPolicyReportsGVR holds policy results for cluster-scoped resources
// (Namespaces, ClusterRoles, and so on). It is a separate opt-in from
// PolicyReports because reading it needs a cluster-scoped grant.
var ClusterPolicyReportsGVR = schema.GroupVersionResource{Group: "wgpolicyk8s.io", Version: "v1alpha2", Resource: "clusterpolicyreports"}

// TrivyVulnerabilityReportsGVR is Trivy Operator's namespaced
// VulnerabilityReport, one per scanned image, attributed to its workload via
// trivy-operator.resource.* labels.
var TrivyVulnerabilityReportsGVR = schema.GroupVersionResource{Group: "aquasecurity.github.io", Version: "v1alpha1", Resource: "vulnerabilityreports"}

// GatewaysGVR and HTTPRoutesGVR are namespaced Gateway API resources.
// Normalize flattens a route's per-parent status.parents[].conditions into
// Conditions.
var GatewaysGVR = schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "gateways"}
var HTTPRoutesGVR = schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "httproutes"}

// GRPCRoutesGVR is the Gateway API gRPC route, normalized like HTTPRoute.
var GRPCRoutesGVR = schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "grpcroutes"}

// GatewayClassesGVR is the cluster-scoped Gateway API resource; it is added
// to the cluster-scoped list only when Options.GatewayAPI is set.
var GatewayClassesGVR = schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "gatewayclasses"}

// VerticalPodAutoscalersGVR is the VPA custom resource (autoscaling.k8s.io/v1).
// Its recommendations and status conditions are covered by Normalize's
// generic condition extraction.
var VerticalPodAutoscalersGVR = schema.GroupVersionResource{Group: "autoscaling.k8s.io", Version: "v1", Resource: "verticalpodautoscalers"}

// KustomizationsGVR and HelmReleasesGVR are Flux CD resources. Their Ready
// condition shows whether the controller is actually reconciling, which an
// ownership label alone cannot (see domain.GitOpsManagedFromHashedLabels).
// They are reported as separate findings; a workload is not linked to its
// owning Kustomization or HelmRelease because the label value is hashed. Argo
// CD Applications are not collected: their status.health/status.sync shape
// needs dedicated handling.
var KustomizationsGVR = schema.GroupVersionResource{Group: "kustomize.toolkit.fluxcd.io", Version: "v1", Resource: "kustomizations"}
var HelmReleasesGVR = schema.GroupVersionResource{Group: "helm.toolkit.fluxcd.io", Version: "v2", Resource: "helmreleases"}

// GatekeeperConstraintsGroupVersion is the OPA Gatekeeper Constraint
// group-version. Gatekeeper registers one cluster-scoped Kind per installed
// ConstraintTemplate, so Collect discovers the resources under this
// group-version before listing them.
var GatekeeperConstraintsGroupVersion = schema.GroupVersion{Group: "constraints.gatekeeper.sh", Version: "v1beta1"}

// CoreDNSConfigMapGVR is used only to Get the "coredns" ConfigMap holding
// the Corefile, never to list ConfigMaps, which would expose unrelated
// application configuration. Access is granted by coreDNSInsight.enabled in
// the chart; without it coverage degrades to access-denied. See
// collectCoreDNSInsight.
var CoreDNSConfigMapGVR = schema.GroupVersionResource{Version: "v1", Resource: "configmaps"}

// KumaDataplaneInsightsGVR is Kuma's namespaced DataplaneInsight
// (kuma.io/v1alpha1), carrying each sidecar's xDS and mTLS certificate state.
// Its CRD schema preserves unknown fields; the shape follows kumahq/kuma
// api/mesh/v1alpha1/dataplane_insight.proto.
var KumaDataplaneInsightsGVR = schema.GroupVersionResource{Group: "kuma.io", Version: "v1alpha1", Resource: "dataplaneinsights"}

// ClusterScopedResources are collected once per Collect call regardless of
// namespace scope. The chart grants read access to them only when
// nodeInsight, storageInsight or rbacInsight is enabled; without it coverage
// degrades to access-denied rather than failing.
var ClusterScopedResources = []schema.GroupVersionResource{
	{Version: "v1", Resource: "nodes"},
	{Version: "v1", Resource: "persistentvolumes"},
	{Group: "storage.k8s.io", Version: "v1", Resource: "storageclasses"},
	// ClusterRoles and ClusterRoleBindings (rbacInsight.enabled) enable
	// the dangling role reference findings.
	{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "clusterroles"},
	{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "clusterrolebindings"},
}

var eventsGVR = schema.GroupVersionResource{Version: "v1", Resource: "events"}

// budgetReason is the coverage reason when a list cannot start or continue:
// collection-deadline-exceeded (--timeout), object-budget-exhausted
// (--max-objects) or evidence-byte-budget-exhausted (fixed), or "".
func budgetReason(ctx context.Context, o Options, total, bytesUsed int) string {
	switch {
	case ctx.Err() != nil:
		return "collection-deadline-exceeded"
	case total >= o.MaxObjects:
		return "object-budget-exhausted"
	case bytesUsed >= evidence.MaxBundleBytes/2:
		return "evidence-byte-budget-exhausted"
	}
	return ""
}

// mergeNamespaceCoverage reports one resource listed in several namespaces
// as one coverage entry under scope: objects and pages add up, and any
// incomplete namespace makes the entry incomplete with its reason.
func mergeNamespaceCoverage(parts []domain.Coverage, scope string) domain.Coverage {
	if len(parts) == 1 {
		c := parts[0]
		c.Namespace = scope
		return c
	}
	merged, _ := mergeScopedCoverage(parts, scope)
	for _, c := range parts {
		if c.Status != "complete" {
			merged.IncompleteNamespaces = append(merged.IncompleteNamespaces, c.Namespace)
		}
		merged.ContinuationRemaining = merged.ContinuationRemaining || c.ContinuationRemaining
		// A namespace with a worse cut must not hide behind another's
		// Normal-Events-only cut.
		if merged.Reason == domain.NormalEventsDroppedReason && c.Status != "complete" && c.Reason != domain.NormalEventsDroppedReason {
			merged.Reason = c.Reason
		}
	}
	if merged.Status == "complete" {
		merged.ContinuationRemaining = false
	}
	return merged
}

// logListFailure reports the cause of a failed list. The caller's summary
// names every incomplete list by its reason code; this adds the underlying
// error (connection refused, TLS, an API server 5xx), rate limited per
// collection so a cluster that is down costs one line, not one per list.
// Denials and deadlines are left to that summary, which already says what
// to change.
func logListFailure(ctx context.Context, gvr schema.GroupVersionResource, ns string, namespaced bool, reason string, err error) {
	if reason != "request-failed-or-timeout" || ctx.Err() != nil {
		return
	}
	where := gvr.Resource
	if namespaced && ns != "" {
		where += " in " + ns
	}
	var uerr *url.Error
	if errors.As(err, &uerr) {
		err = uerr.Err
	}
	logx.From(ctx).Named("collect").WarnEvery("list-failed", "listing %s failed: %s", where, evidence.SafeText(err.Error(), 300))
}

func ErrorReason(err error) string {
	switch {
	case apierrors.IsForbidden(err):
		return "access-denied"
	case apierrors.IsUnauthorized(err):
		return "unauthenticated"
	case apierrors.IsNotFound(err):
		return "resource-unavailable"
	case apierrors.IsResourceExpired(err):
		return "expired-pagination"
	case apierrors.IsTooManyRequests(err):
		return "rate-limited"
	default:
		return "request-failed-or-timeout"
	}
}

// DefaultPageSize and DefaultMaxObjects are the CLI flag defaults. Collect
// applies them when a caller passes zero, since zero MaxObjects would stop
// before the first page and zero PageSize would request unbounded lists.
const (
	DefaultPageSize   int64 = 100
	DefaultMaxObjects int   = 10000
)

// Collect lists every resource in scope, paginating until a shared
// deadline, object or byte budget stops it. A nil cfg disables discovery and
// is meant only for in-process tests.
func Collect(ctx context.Context, client dynamic.Interface, cfg *rest.Config, cluster string, o Options) domain.Bundle {
	if o.PageSize <= 0 {
		o.PageSize = DefaultPageSize
	}
	if o.MaxObjects <= 0 {
		o.MaxObjects = DefaultMaxObjects
	}
	// A namespace list ("a,b") is listed one namespace at a time, so each
	// list keeps the per-namespace scope check, and reported under the list
	// as its scope.
	namespaces := domain.SplitNamespaces(o.Namespace)
	if len(namespaces) == 0 {
		namespaces = []string{o.Namespace}
	}
	ns := namespaces[0]
	scope := strings.Join(namespaces, ",")
	if o.AllNamespaces {
		ns = ""
		scope = "*"
		namespaces = []string{""}
	}
	now := time.Now().UTC()
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: cluster, ClusterIdentity: "endpoint-and-CA-sha256; not immutable cluster UID", Namespace: scope, CollectedAt: now, Evidence: []domain.Evidence{}, Coverage: []domain.Coverage{}}
	var discover *discovery.DiscoveryClient
	if cfg != nil {
		bounded := rest.CopyConfig(cfg)
		bounded.Wrap(func(next http.RoundTripper) http.RoundTripper { return contextTransport{ctx: ctx, next: next} })
		discover, _ = discovery.NewDiscoveryClientForConfig(bounded)
	}
	available := map[string]map[string]bool{}
	failed := map[string]string{}
	total, bytesUsed := 0, 0
	namespacedResources := Resources
	if o.CertManager {
		namespacedResources = append(append([]schema.GroupVersionResource{}, namespacedResources...), CertManagerCertificates)
	}
	if o.PolicyReports {
		namespacedResources = append(append([]schema.GroupVersionResource{}, namespacedResources...), PolicyReportsGVR)
	}
	if o.TrivyReports {
		namespacedResources = append(append([]schema.GroupVersionResource{}, namespacedResources...), TrivyVulnerabilityReportsGVR)
	}
	if o.GatewayAPI {
		namespacedResources = append(append([]schema.GroupVersionResource{}, namespacedResources...), GatewaysGVR, HTTPRoutesGVR, GRPCRoutesGVR)
	}
	if o.VPA {
		namespacedResources = append(append([]schema.GroupVersionResource{}, namespacedResources...), VerticalPodAutoscalersGVR)
	}
	if o.FluxCD {
		namespacedResources = append(append([]schema.GroupVersionResource{}, namespacedResources...), KustomizationsGVR, HelmReleasesGVR)
	}
	if o.KumaMeshInsight {
		namespacedResources = append(append([]schema.GroupVersionResource{}, namespacedResources...), KumaDataplaneInsightsGVR)
	}
	if o.CiliumPolicies {
		namespacedResources = append(append([]schema.GroupVersionResource{}, namespacedResources...), CiliumNetworkPoliciesGVR)
	}
	if o.CalicoPolicies {
		namespacedResources = append(append([]schema.GroupVersionResource{}, namespacedResources...), CalicoNetworkPoliciesGVR)
	}
	if o.AntreaPolicies {
		namespacedResources = append(append([]schema.GroupVersionResource{}, namespacedResources...), AntreaNetworkPoliciesGVR)
	}
	// Cluster-scoped lists (Nodes, volumes, cluster RBAC) are listed
	// first: they are few, and the namespaced lists of a large scope would
	// otherwise spend the object budget before them.
	clusterScopedResources := ClusterScopedResources
	if o.GatewayAPI {
		clusterScopedResources = append(append([]schema.GroupVersionResource{}, clusterScopedResources...), GatewayClassesGVR)
	}
	if o.ClusterPolicyReports {
		clusterScopedResources = append(append([]schema.GroupVersionResource{}, clusterScopedResources...), ClusterPolicyReportsGVR)
	}
	if o.CiliumPolicies {
		clusterScopedResources = append(append([]schema.GroupVersionResource{}, clusterScopedResources...), CiliumClusterwideNetworkPoliciesGVR)
	}
	if o.CalicoPolicies {
		clusterScopedResources = append(append([]schema.GroupVersionResource{}, clusterScopedResources...), CalicoGlobalNetworkPoliciesGVR, CalicoTiersGVR)
	}
	if o.AntreaPolicies {
		clusterScopedResources = append(append([]schema.GroupVersionResource{}, clusterScopedResources...), AntreaClusterNetworkPoliciesGVR, AntreaTiersGVR)
	}
	focused := len(o.Only) > 0
	if focused {
		namespacedResources, clusterScopedResources = o.Only, nil
		o.GatekeeperConstraints, o.SchedulingSimulation = false, false
	}
	steps := len(clusterScopedResources)
	if !focused {
		steps++ // CoreDNS
	}
	for _, gvr := range namespacedResources {
		if gvr == eventsGVR {
			steps++ // Events are one step over every namespace
		} else {
			steps += len(namespaces)
		}
	}
	if o.GatekeeperConstraints {
		steps++
	}
	if o.SchedulingSimulation {
		steps++
	}
	track := progress.Start(ctx, steps)
	defer track.Finish()
	for _, gvr := range clusterScopedResources {
		track.Begin("reading " + gvr.Resource)
		c, evs := collectResource(ctx, client, discover, available, failed, gvr, false, ns, o, cluster, &total, &bytesUsed)
		c.Namespace = scope
		b.Evidence = append(b.Evidence, evs...)
		b.Coverage = append(b.Coverage, c)
		track.Next()
	}
	if o.GatekeeperConstraints {
		track.Begin("reading Gatekeeper constraints")
		gvrs, groupCoverage := gatekeeperConstraintGVRs(discover, available, failed)
		if groupCoverage != nil {
			groupCoverage.Namespace = scope
			b.Coverage = append(b.Coverage, *groupCoverage)
		}
		for _, gvr := range gvrs {
			c, evs := collectResource(ctx, client, discover, available, failed, gvr, false, ns, o, cluster, &total, &bytesUsed)
			c.Namespace = scope
			b.Evidence = append(b.Evidence, evs...)
			b.Coverage = append(b.Coverage, c)
		}
		track.Next()
	}
	// Events are listed last: a busy cluster holds thousands of them, and
	// listing them earlier spent the shared budget before the workloads
	// they describe were read. A budget cut now drops Events, Normal ones
	// first, instead of the objects they describe.
	events := false
	for _, gvr := range namespacedResources {
		if gvr == eventsGVR {
			events = true
			continue
		}
		var parts []domain.Coverage
		for _, n := range namespaces {
			track.Begin(readingIn(gvr.Resource, n))
			c, evs := collectResource(ctx, client, discover, available, failed, gvr, true, n, o, cluster, &total, &bytesUsed)
			c.Namespace = n
			b.Evidence = append(b.Evidence, evs...)
			parts = append(parts, c)
			track.Next()
		}
		b.Coverage = append(b.Coverage, mergeNamespaceCoverage(parts, scope))
	}
	if !focused {
		track.Begin("reading CoreDNS")
		coreDNSEvs, coreDNSCoverage := collectCoreDNSInsight(ctx, client, b.Evidence, cluster, o, &total, &bytesUsed)
		b.Evidence = append(b.Evidence, coreDNSEvs...)
		if merged, ok := mergeScopedCoverage(coreDNSCoverage, scope); ok {
			b.Coverage = append(b.Coverage, merged)
		}
		track.Next()
	}
	if events {
		track.Begin("reading events")
		parts, evs := collectEvents(ctx, client, discover, available, failed, namespaces, o, cluster, &total, &bytesUsed)
		b.Evidence = append(b.Evidence, evs...)
		b.Coverage = append(b.Coverage, mergeNamespaceCoverage(parts, scope))
		track.Next()
	}
	if o.SchedulingSimulation {
		track.Begin("simulating scheduling")
		simulateScheduling(ctx, client, o, b.Evidence)
		track.Next()
	}
	for _, e := range b.Evidence {
		if domain.NetworkPolicyEngine(e.Observation.Ref) != "" {
			enforcement := DetectNetworkPolicyEnforcement(ctx, client)
			b.NetworkPolicyEnforcement = &enforcement
			break
		}
	}
	return b
}

// readingIn names a step: the resource, and the namespace when there is
// one.
func readingIn(resource, ns string) string {
	if ns == "" {
		return "reading " + resource
	}
	return "reading " + resource + " in " + ns
}

// collectResource lists one GVR page by page until done or until the context
// deadline, o.MaxObjects or half of evidence.MaxBundleBytes is reached; total
// and bytesUsed are shared across one Collect call. namespaced selects
// Namespace(ns).List and rejects objects outside the requested scope.
func collectResource(ctx context.Context, client dynamic.Interface, discover *discovery.DiscoveryClient, available map[string]map[string]bool, failed map[string]string, gvr schema.GroupVersionResource, namespaced bool, ns string, o Options, cluster string, total, bytesUsed *int) (domain.Coverage, []domain.Evidence) {
	return collectSelected(ctx, client, discover, available, failed, gvr, namespaced, ns, o, cluster, total, bytesUsed, "", map[string]bool{})
}

// collectEvents lists Events in two passes, Warning (any type other than
// Normal) first, so a budget cut drops routine Normal events before the
// failure signals the analyzers read. Each pass covers every namespace
// before the next starts, so one namespace's Normal Events never spend the
// budget another namespace's Warning Events need. It returns one coverage
// entry per namespace, in the order given. seen is shared so an API server
// that ignores the field selector does not yield duplicates.
func collectEvents(ctx context.Context, client dynamic.Interface, discover *discovery.DiscoveryClient, available map[string]map[string]bool, failed map[string]string, namespaces []string, o Options, cluster string, total, bytesUsed *int) ([]domain.Coverage, []domain.Evidence) {
	seen := map[string]bool{}
	passes := make([][]domain.Coverage, len(namespaces))
	var evs []domain.Evidence
	for _, selector := range []string{"type!=Normal", "type=Normal"} {
		for i, ns := range namespaces {
			if n := len(passes[i]); n > 0 && passes[i][n-1].Status == "unavailable" {
				continue
			}
			c, got := collectSelected(ctx, client, discover, available, failed, eventsGVR, true, ns, o, cluster, total, bytesUsed, selector, seen)
			passes[i] = append(passes[i], c)
			evs = append(evs, got...)
		}
	}
	parts := make([]domain.Coverage, len(namespaces))
	for i, ns := range namespaces {
		remaining := false
		for _, c := range passes[i] {
			remaining = remaining || c.ContinuationRemaining
		}
		merged, _ := mergeScopedCoverage(passes[i], "")
		merged.ContinuationRemaining = remaining && merged.Status != "complete"
		// Every Warning Event was read and only Normal ones were cut by a
		// budget: say so, since the findings built on Events are complete.
		if p := passes[i]; len(p) == 2 && p[0].Status == "complete" && p[1].Status == "partial" && budgetReasons[p[1].Reason] {
			merged.Reason = domain.NormalEventsDroppedReason
		}
		merged.Namespace = ns
		parts[i] = merged
	}
	return parts, evs
}

// budgetReasons are the coverage reasons of a list cut by a budget rather
// than by an error or access.
var budgetReasons = map[string]bool{"object-budget-exhausted": true, "evidence-byte-budget-exhausted": true, "collection-deadline-exceeded": true}

func collectSelected(ctx context.Context, client dynamic.Interface, discover *discovery.DiscoveryClient, available map[string]map[string]bool, failed map[string]string, gvr schema.GroupVersionResource, namespaced bool, ns string, o Options, cluster string, total, bytesUsed *int, fieldSelector string, seenObjects map[string]bool) (domain.Coverage, []domain.Evidence) {
	c := domain.Coverage{Resource: gvr.String(), Status: "complete"}
	gv := gvr.GroupVersion().String()
	if discover != nil {
		if _, ok := available[gv]; !ok && failed[gv] == "" {
			list, err := discover.ServerResourcesForGroupVersion(gv)
			if err != nil {
				failed[gv] = ErrorReason(err)
			} else {
				available[gv] = map[string]bool{}
				// The map records only which resources support list.
				// Scope is enforced by how each resource is listed, and the
				// cache is shared by group-version (pods and nodes are both
				// core/v1).
				for _, r := range list.APIResources {
					for _, v := range r.Verbs {
						if v == "list" {
							available[gv][r.Name] = true
						}
					}
				}
			}
		}
		if failed[gv] != "" {
			c.Status = "partial"
			c.Reason = "discovery-" + failed[gv]
		} else if !available[gv][gvr.Resource] {
			c.Status = "unavailable"
			c.Reason = "not-discovered"
			return c, nil
		}
	}
	var evs []domain.Evidence
	continuation := ""
	seenTokens := map[string]bool{}
	for {
		// The reason names the limit that stopped the list, so the hint
		// can say which flag (if any) raises it.
		if reason := budgetReason(ctx, o, *total, *bytesUsed); reason != "" {
			c.Status = "partial"
			c.Reason = reason
			break
		}
		var page *unstructured.UnstructuredList
		var err error
		if namespaced {
			page, err = client.Resource(gvr).Namespace(ns).List(ctx, metav1.ListOptions{Limit: o.PageSize, Continue: continuation, FieldSelector: fieldSelector})
		} else {
			page, err = client.Resource(gvr).List(ctx, metav1.ListOptions{Limit: o.PageSize, Continue: continuation, FieldSelector: fieldSelector})
		}
		if err != nil {
			c.Status = "partial"
			c.Reason = ErrorReason(err)
			logListFailure(ctx, gvr, ns, namespaced, c.Reason, err)
			break
		}
		c.Pages++
		for _, u := range page.Items {
			if *total >= o.MaxObjects {
				c.Status = "partial"
				c.Reason = "object-budget-exhausted"
				c.ContinuationRemaining = true
				break
			}
			// A namespaced list must return its namespace's objects, and a
			// cluster-scoped list only objects without a namespace.
			if (namespaced && ((!o.AllNamespaces && u.GetNamespace() != ns) || u.GetNamespace() == "")) || (!namespaced && u.GetNamespace() != "") {
				c.Status = "partial"
				c.Reason = "cross-scope-object-rejected"
				continue
			}
			ev := evidence.New(Normalize(u, cluster), time.Now().UTC())
			raw, _ := json.Marshal(ev)
			if *bytesUsed+len(raw) > evidence.MaxBundleBytes/2 {
				c.Status = "partial"
				c.Reason = "evidence-byte-budget-exhausted"
				*bytesUsed = evidence.MaxBundleBytes / 2
				c.ContinuationRemaining = true
				break
			}
			key := ev.Observation.Ref.Key()
			if seenObjects[key] {
				continue
			}
			seenObjects[key] = true
			evs = append(evs, ev)
			*total++
			c.Objects++
			*bytesUsed += len(raw)
		}
		continuation = page.GetContinue()
		c.ContinuationRemaining = c.ContinuationRemaining || continuation != ""
		if c.Reason == "object-budget-exhausted" || c.Reason == "evidence-byte-budget-exhausted" {
			break
		}
		if continuation == "" {
			break
		}
		if seenTokens[continuation] {
			c.Status = "partial"
			c.Reason = "repeated-pagination-token"
			break
		}
		seenTokens[continuation] = true
	}
	if c.Status == "complete" {
		c.ContinuationRemaining = false
	}
	return c, evs
}

// gatekeeperConstraintGVRs returns the listable resources under
// GatekeeperConstraintsGroupVersion, sorted for stable output. Discovery
// results are cached in available/failed for collectResource. Status
// subresources are excluded because they lack the list verb.
//
// The returned Coverage is non-nil only when there is nothing to list:
// "unavailable" without a discovery client, "partial" when discovery fails
// (Gatekeeper not installed), and "complete" with no objects when no
// ConstraintTemplate exists, so --require-complete does not fail on it.
func gatekeeperConstraintGVRs(discover *discovery.DiscoveryClient, available map[string]map[string]bool, failed map[string]string) ([]schema.GroupVersionResource, *domain.Coverage) {
	groupResource := GatekeeperConstraintsGroupVersion.WithResource("*").String()
	if discover == nil {
		return nil, &domain.Coverage{Resource: groupResource, Status: "unavailable", Reason: "discovery-unavailable"}
	}
	gv := GatekeeperConstraintsGroupVersion.String()
	if _, ok := available[gv]; !ok && failed[gv] == "" {
		list, err := discover.ServerResourcesForGroupVersion(gv)
		if err != nil {
			failed[gv] = ErrorReason(err)
		} else {
			available[gv] = map[string]bool{}
			for _, r := range list.APIResources {
				for _, v := range r.Verbs {
					if v == "list" {
						available[gv][r.Name] = true
					}
				}
			}
		}
	}
	if failed[gv] != "" {
		return nil, &domain.Coverage{Resource: groupResource, Status: "partial", Reason: "discovery-" + failed[gv]}
	}
	var names []string
	for resource := range available[gv] {
		names = append(names, resource)
	}
	if len(names) == 0 {
		return nil, &domain.Coverage{Resource: groupResource, Status: "complete", Reason: "no-constraint-kinds-registered"}
	}
	sort.Strings(names)
	var gvrs []schema.GroupVersionResource
	for _, resource := range names {
		gvrs = append(gvrs, GatekeeperConstraintsGroupVersion.WithResource(resource))
	}
	return gvrs, nil
}
func Complete(b domain.Bundle, resource string) bool {
	for _, c := range b.Coverage {
		for _, r := range Resources {
			if r.Resource == resource && c.Resource == r.String() {
				return c.Status == "complete"
			}
		}
		for _, r := range ClusterScopedResources {
			if r.Resource == resource && c.Resource == r.String() {
				return c.Status == "complete"
			}
		}
		if CertManagerCertificates.Resource == resource && c.Resource == CertManagerCertificates.String() {
			return c.Status == "complete"
		}
		if PolicyReportsGVR.Resource == resource && c.Resource == PolicyReportsGVR.String() {
			return c.Status == "complete"
		}
		if ClusterPolicyReportsGVR.Resource == resource && c.Resource == ClusterPolicyReportsGVR.String() {
			return c.Status == "complete"
		}
		if TrivyVulnerabilityReportsGVR.Resource == resource && c.Resource == TrivyVulnerabilityReportsGVR.String() {
			return c.Status == "complete"
		}
		for _, r := range []schema.GroupVersionResource{GatewaysGVR, HTTPRoutesGVR, GRPCRoutesGVR, GatewayClassesGVR} {
			if r.Resource == resource && c.Resource == r.String() {
				return c.Status == "complete"
			}
		}
		for _, r := range []schema.GroupVersionResource{KustomizationsGVR, HelmReleasesGVR} {
			if r.Resource == resource && c.Resource == r.String() {
				return c.Status == "complete"
			}
		}
		if KumaDataplaneInsightsGVR.Resource == resource && c.Resource == KumaDataplaneInsightsGVR.String() {
			return c.Status == "complete"
		}
		for _, r := range []schema.GroupVersionResource{CiliumNetworkPoliciesGVR, CiliumClusterwideNetworkPoliciesGVR} {
			if r.Resource == resource && c.Resource == r.String() {
				return c.Status == "complete"
			}
		}
		// Calico and Antrea reuse resource names such as networkpolicies, so
		// they are asked for by group-qualified name
		// (networkpolicies.crd.projectcalico.org).
		for _, r := range PolicyEngineGVRs() {
			if r.GroupResource().String() == resource && c.Resource == r.String() {
				return c.Status == "complete"
			}
		}
		// Gatekeeper Kinds are dynamic, so match on the group-version.
		if c.Resource == GatekeeperConstraintsGroupVersion.WithResource(resource).String() {
			return c.Status == "complete"
		}
		// The CoreDNS ConfigMap is fetched with Get but reports Coverage
		// the same way.
		if CoreDNSConfigMapGVR.Resource == resource && c.Resource == CoreDNSConfigMapGVR.String() {
			return c.Status == "complete"
		}
	}
	return false
}
func Summary(b domain.Bundle) string {
	n := 0
	for _, c := range b.Coverage {
		if c.Status != "complete" {
			n++
		}
	}
	return fmt.Sprintf("%d observations; %d incomplete resource scopes", len(b.Evidence), n)
}

// contextTransport binds discovery requests, whose API takes no context, to
// the scan deadline.
type contextTransport struct {
	ctx  context.Context
	next http.RoundTripper
}

func (t contextTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return t.next.RoundTrip(r.Clone(t.ctx))
}
