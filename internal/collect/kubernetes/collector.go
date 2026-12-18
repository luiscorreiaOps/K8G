package kubernetes

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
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

// CertManagerCertificates is cert-manager's own Certificate custom
// resource, which reports real expiry/readiness in its status subresource
// -- no Secret access needed at all (unlike parsing tls.crt directly out of
// a kubernetes.io/tls Secret, which would require RBAC read access to
// every Secret in the namespace, a materially larger and more sensitive
// permission grant this project deliberately avoids). Unlike every entry
// in Resources above (built-in or core-adjacent API groups present on any
// real cluster), cert-manager is a third-party CRD that may genuinely not
// be installed at all -- collecting it unconditionally would make
// Report.Status "partial" on every cluster without cert-manager, a real
// regression confirmed live (every scan of a cert-manager-less cluster
// started reporting "partial" the moment this was added to Resources
// unconditionally). So this is opt-in via Options.CertManager, appended to
// the per-call resource list only when requested, rather than always
// attempted and left to degrade to "unavailable."
var CertManagerCertificates = schema.GroupVersionResource{Group: "cert-manager.io", Version: "v1", Resource: "certificates"}

// PolicyReportsGVR is the Kubernetes Policy WG's own namespaced
// PolicyReport custom resource (wgpolicyk8s.io/v1alpha2), which Kyverno
// (and other policy engines implementing the same spec) populate with
// per-resource policy evaluation results -- see Normalize's "PolicyReport"
// case for how a single PolicyReport's own results[] fan out to the
// individual target resources they are each actually about. Same opt-in
// reasoning as CertManagerCertificates: a third-party CRD that may not be
// installed at all, so collecting it unconditionally would make
// Report.Status "partial" on every cluster without a policy engine.
var PolicyReportsGVR = schema.GroupVersionResource{Group: "wgpolicyk8s.io", Version: "v1alpha2", Resource: "policyreports"}

// TrivyVulnerabilityReportsGVR is Trivy Operator's own namespaced
// VulnerabilityReport custom resource (aquasecurity.github.io/v1alpha1),
// which carries one report per scanned container image, attributed to
// its real target workload via that report's own well-known
// trivy-operator.resource.* labels -- see Normalize's
// "VulnerabilityReport" case. Same opt-in reasoning as
// CertManagerCertificates/PolicyReportsGVR: a third-party CRD that may
// not be installed at all.
var TrivyVulnerabilityReportsGVR = schema.GroupVersionResource{Group: "aquasecurity.github.io", Version: "v1alpha1", Resource: "vulnerabilityreports"}

// GatewaysGVR/HTTPRoutesGVR are the Gateway API's (gateway.networking.k8s.io/v1)
// own namespaced resources -- see Normalize's "HTTPRoute" case for how a
// route's own per-parent-Gateway status.parents[].conditions are flattened
// into the one Conditions this project already extracts generically for
// every other Kind's top-level status.conditions (Gateway's own top-level
// conditions need no such case). Same opt-in reasoning as
// CertManagerCertificates/PolicyReportsGVR/TrivyVulnerabilityReportsGVR: a
// CRD-based API that may not be installed at all.
var GatewaysGVR = schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "gateways"}
var HTTPRoutesGVR = schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "httproutes"}

// GRPCRoutesGVR is the Gateway API's gRPC route Kind -- same opt-in
// reasoning and same status.parents[].conditions shape as HTTPRoutesGVR
// above (see Normalize's shared "HTTPRoute", "GRPCRoute" case).
var GRPCRoutesGVR = schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "grpcroutes"}

// GatewayClassesGVR is the Gateway API's one CLUSTER-SCOPED resource --
// unlike Gateway/HTTPRoute above, so it is appended to
// ClusterScopedResources only when Options.GatewayAPI opts in, never to
// the always-on Node that's genuinely a core, always-present schema in
// every real cluster (only its RBAC grant is opt-in there) -- a CRD that
// may not be INSTALLED at all gets the same opt-in-to-attempting-it
// treatment every other third-party CRD in this file already gets.
var GatewayClassesGVR = schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "gatewayclasses"}

// VerticalPodAutoscalersGVR is the VPA component's own namespaced custom
// resource (autoscaling.k8s.io/v1), which reports CPU/memory sizing
// recommendations and status conditions (RecommendationProvided,
// LowConfidence, NoPodsMatched, FetchingHistory, ConfigDeprecated,
// ConfigUnsupported) -- see Normalize's generic status.conditions
// extraction, which already covers this Kind with no special case needed.
// Unlike HorizontalPodAutoscaler (a built-in, always-present API on every
// real cluster), the VPA component is a separate installation that may
// genuinely not be present at all -- same opt-in reasoning as
// CertManagerCertificates/PolicyReportsGVR/TrivyVulnerabilityReportsGVR/
// GatewaysGVR above.
var VerticalPodAutoscalersGVR = schema.GroupVersionResource{Group: "autoscaling.k8s.io", Version: "v1", Resource: "verticalpodautoscalers"}

// KustomizationsGVR/HelmReleasesGVR are Flux CD's own namespaced custom
// resources (kustomize.toolkit.fluxcd.io/v1, helm.toolkit.fluxcd.io/v2)
// -- collecting them is how this project confirms GitOps reconciliation
// via the owning controller's OWN real status, not only the presence of
// a well-known ownership label key (see domain.GitOpsManagedFromHashedLabels's
// own doc comment: a label can be present even if the controller that
// set it is no longer running or has stopped reconciling). Both Kinds
// report a top-level "Ready" status.conditions entry per Flux's/
// kstatus's own convention, so Normalize's existing generic status.
// conditions extraction already covers them with no special case needed
// -- see Normalize's "VerticalPodAutoscaler" case's own comment for the
// precedent. This project deliberately never attempts to correlate a
// specific Deployment/StatefulSet back to the exact Kustomization/
// HelmRelease that owns it (that would require decoding the hashed
// label VALUE this project's evidence intentionally never keeps, see
// GitOpsManagedFromHashedLabels) -- it only ever surfaces the
// controller's OWN reconciliation health as its own, independent
// Finding in the same investigation bundle, for a human or LLM reader to
// correlate by hand alongside the resource(s) they are actually
// investigating. Same opt-in reasoning as CertManagerCertificates/
// PolicyReportsGVR/TrivyVulnerabilityReportsGVR/GatewaysGVR/
// VerticalPodAutoscalersGVR above: a third-party CRD that may not be
// installed at all. Argo CD's own Application CRD is deliberately NOT
// included here: its primary health/sync signal
// (status.health.status/status.sync.status) is a materially different,
// non-generic shape that would need its own dedicated Observation
// fields and Normalize case, not this same zero-special-casing
// generic-Conditions path.
var KustomizationsGVR = schema.GroupVersionResource{Group: "kustomize.toolkit.fluxcd.io", Version: "v1", Resource: "kustomizations"}
var HelmReleasesGVR = schema.GroupVersionResource{Group: "helm.toolkit.fluxcd.io", Version: "v2", Resource: "helmreleases"}

// GatekeeperConstraintsGroupVersion is OPA Gatekeeper's own Constraint
// group-version -- unlike every other GVR declared in this file,
// Gatekeeper registers one distinct, dynamically-named Kind per
// INSTALLED ConstraintTemplate (e.g. "k8srequiredlabels"), all under
// this one fixed group/version, so there is no single resource name to
// hardcode here the way CertManagerCertificates/PolicyReportsGVR/etc.
// each have one. See Collect's own discovery-then-list block (gated by
// Options.GatekeeperConstraints) for how every registered Kind under
// this group-version is enumerated via ServerResourcesForGroupVersion
// and then listed exactly like any other cluster-scoped resource
// (Gatekeeper's own Constraint CRs are cluster-scoped, confirmed live
// against a real Gatekeeper v3.17 install -- unlike PolicyReport/
// VulnerabilityReport above, both namespaced).
var GatekeeperConstraintsGroupVersion = schema.GroupVersion{Group: "constraints.gatekeeper.sh", Version: "v1beta1"}

// CoreDNSConfigMapGVR is the one, specifically-named core ConfigMap this
// project ever reads: CoreDNS's own "coredns" ConfigMap, holding its
// Corefile. Unlike every other opt-in integration above (CertManager/
// PolicyReports/TrivyReports/GatewayAPI/VPA/FluxCD/Gatekeeper), ConfigMap
// is a core, always-present API schema already in wide use -- what's new
// here is reading this ONE specifically-named object, never every
// ConfigMap in a namespace (that would need a materially broader, more
// sensitive "list all ConfigMaps" RBAC grant, exposing arbitrary
// application configuration this project has no use for). Same
// always-attempted-only-RBAC-is-opt-in trade-off as Node/PersistentVolume/
// StorageClass/ClusterRole/ClusterRoleBinding in ClusterScopedResources
// above (see charts/k8g/values.yaml's coreDNSInsight.enabled): an
// unprivileged ServiceAccount degrades to the usual "access-denied"
// partial coverage, never a hard error. See collectCoreDNSInsight's own
// doc comment for when this is even attempted at all.
var CoreDNSConfigMapGVR = schema.GroupVersionResource{Version: "v1", Resource: "configmaps"}

// KumaDataplaneInsightsGVR is Kuma service mesh's own namespaced
// DataplaneInsight custom resource (kuma.io/v1alpha1), which the Kuma
// control plane populates with each sidecar's real xDS subscription
// state and mTLS certificate rotation state. The CRD's own schema
// declares status as x-kubernetes-preserve-unknown-fields (Kuma manages
// the real shape via its own protobuf/JSON serialization, confirmed
// against kumahq/kuma's api/mesh/v1alpha1/dataplane_insight.proto) --
// see Normalize's "DataplaneInsight" case for the one field this
// project currently extracts (status.mTLS.certificateExpirationTime).
// Same opt-in reasoning as CertManagerCertificates: a third-party CRD
// that may not be installed at all, so collecting it unconditionally
// would make Report.Status "partial" on every cluster without Kuma.
var KumaDataplaneInsightsGVR = schema.GroupVersionResource{Group: "kuma.io", Version: "v1alpha1", Resource: "dataplaneinsights"}

// ClusterScopedResources are collected once per Collect call regardless of
// --namespace/--all-namespaces (none of these belong to any one namespace,
// so "scanning namespace demo" scoping them out would make no sense --
// Node/PV/StorageClass health affects every namespace equally). Unlike
// Resources, the chart's own RBAC does NOT grant read access to these by
// default (see charts/k8g/values.yaml's nodeInsight.enabled/
// storageInsight.enabled) since cluster-scoped read is a materially larger
// permission footprint than this project's otherwise strictly namespace-
// Role-scoped default; an unprivileged ServiceAccount degrades to the same
// "access-denied" partial coverage any other under-permissioned resource
// already produces, never a hard error. PersistentVolume/StorageClass are
// core, always-present API schema (same reasoning as Node), unlike the
// opt-in-to-ATTEMPTING-at-all third-party CRDs above (CertManager/
// PolicyReports/Trivy/Gateway API): only the RBAC grant is opt-in here.
var ClusterScopedResources = []schema.GroupVersionResource{
	{Version: "v1", Resource: "nodes"},
	{Version: "v1", Resource: "persistentvolumes"},
	{Group: "storage.k8s.io", Version: "v1", Resource: "storageclasses"},
	// ClusterRole/ClusterRoleBinding: same always-attempted-only-RBAC-is-
	// opt-in reasoning as Node/PersistentVolume/StorageClass above --
	// core, always-present API schema, cluster-scoped so read access
	// cannot be confined to one namespace. See charts/k8g/values.yaml's
	// rbacInsight.enabled: disabled by default so a fresh install's RBAC
	// footprint does not silently grow; enabling it trades that for
	// rolebinding.dangling-clusterrole-ref/clusterrolebinding.dangling-
	// role-ref findings (see internal/analyzers/analyze.go's
	// "RoleBinding"/"ClusterRoleBinding" cases).
	{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "clusterroles"},
	{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "clusterrolebindings"},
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

// Collect enumerates every page until a shared deadline/object/byte budget stops it.
// A nil config disables discovery only for in-process tests; production always supplies it.
func Collect(ctx context.Context, client dynamic.Interface, cfg *rest.Config, cluster string, o Options) domain.Bundle {
	ns := o.Namespace
	scope := ns
	if o.AllNamespaces {
		ns = ""
		scope = "*"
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
	for _, gvr := range namespacedResources {
		c, evs := collectResource(ctx, client, discover, available, failed, gvr, true, ns, o, cluster, &total, &bytesUsed)
		c.Namespace = scope
		b.Evidence = append(b.Evidence, evs...)
		b.Coverage = append(b.Coverage, c)
	}
	clusterScopedResources := ClusterScopedResources
	if o.GatewayAPI {
		clusterScopedResources = append(append([]schema.GroupVersionResource{}, clusterScopedResources...), GatewayClassesGVR)
	}
	for _, gvr := range clusterScopedResources {
		c, evs := collectResource(ctx, client, discover, available, failed, gvr, false, ns, o, cluster, &total, &bytesUsed)
		c.Namespace = scope
		b.Evidence = append(b.Evidence, evs...)
		b.Coverage = append(b.Coverage, c)
	}
	if o.GatekeeperConstraints {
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
	}
	coreDNSEvs, coreDNSCoverage := collectCoreDNSInsight(ctx, client, b.Evidence, cluster, o, &total, &bytesUsed)
	b.Evidence = append(b.Evidence, coreDNSEvs...)
	b.Coverage = append(b.Coverage, coreDNSCoverage...)
	if o.SchedulingSimulation {
		simulateScheduling(ctx, client, o, b.Evidence)
	}
	return b
}

// collectResource lists one GVR to completion -- paginating until the
// shared ctx deadline or o.MaxObjects/evidence.MaxBundleBytes budget
// (tracked via total/bytesUsed, shared across every call in one Collect)
// stops it -- including the discovery availability check every GVR in
// this file already needs. Shared by the namespaced-resources loop,
// cluster-scoped-resources loop, and the dynamically-discovered
// Gatekeeper constraint loop in Collect above; namespaced selects
// Namespace(ns).List and the cross-scope-object-rejected check, false
// selects a plain List (cluster-scoped, same as Gatekeeper's own
// cluster-scoped Constraint CRs).
func collectResource(ctx context.Context, client dynamic.Interface, discover *discovery.DiscoveryClient, available map[string]map[string]bool, failed map[string]string, gvr schema.GroupVersionResource, namespaced bool, ns string, o Options, cluster string, total, bytesUsed *int) (domain.Coverage, []domain.Evidence) {
	c := domain.Coverage{Resource: gvr.String(), Status: "complete"}
	gv := gvr.GroupVersion().String()
	if discover != nil {
		if _, ok := available[gv]; !ok && failed[gv] == "" {
			list, err := discover.ServerResourcesForGroupVersion(gv)
			if err != nil {
				failed[gv] = ErrorReason(err)
			} else {
				available[gv] = map[string]bool{}
				// Namespaced-vs-cluster-scoped is enforced by HOW each
				// resource is actually listed below (Namespace(ns).List
				// vs. plain List), not by filtering discovery here --
				// this map only ever answers "does resource X exist and
				// support list," a fact independent of its scope, and
				// every caller of this function shares it by group-
				// version (e.g. both pods and nodes are core/v1).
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
	seenObjects := map[string]bool{}
	for {
		if ctx.Err() != nil || *total >= o.MaxObjects || *bytesUsed >= evidence.MaxBundleBytes/2 {
			c.Status = "partial"
			c.Reason = "collection-budget-exhausted"
			break
		}
		var page *unstructured.UnstructuredList
		var err error
		if namespaced {
			page, err = client.Resource(gvr).Namespace(ns).List(ctx, metav1.ListOptions{Limit: o.PageSize, Continue: continuation})
		} else {
			page, err = client.Resource(gvr).List(ctx, metav1.ListOptions{Limit: o.PageSize, Continue: continuation})
		}
		if err != nil {
			c.Status = "partial"
			c.Reason = ErrorReason(err)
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
			if namespaced && ((!o.AllNamespaces && u.GetNamespace() != ns) || u.GetNamespace() == "") {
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

// gatekeeperConstraintGVRs enumerates every Kind currently registered
// under GatekeeperConstraintsGroupVersion (one per installed
// ConstraintTemplate) via the same ServerResourcesForGroupVersion
// primitive collectResource itself uses, caching the result in the
// same available/failed maps so collectResource's own subsequent
// per-GVR discovery check is a cache hit, not a second call. Only
// resources advertising the "list" verb are returned, which already
// excludes Gatekeeper's own "<kind>/status" subresource entries (no
// "list" verb) with no separate "/" filtering needed. Sorted so the
// resulting Coverage entries are stable across runs (discovery's own
// APIResources order is not guaranteed).
//
// The returned Coverage is non-nil only when there is nothing for the
// caller to list and run collectResource over: a nil discover client
// (in-process tests only; production always supplies one, see
// Collect's own doc comment -- reported "unavailable" since Gatekeeper
// Kind names genuinely cannot be known at all without it), a failed
// discovery call (Gatekeeper's own CRDs not installed -- reported
// "partial," the same discovery-failure shape every other opt-in
// integration in this file already reports), or a successful call that
// found zero registered Kinds (Gatekeeper installed with no
// ConstraintTemplate yet -- reported "complete" with zero objects,
// deliberately NOT "unavailable": nothing is actually broken here, so
// a --require-complete scan must not fail over it).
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
		// Gatekeeper constraint Kinds have no fixed resource name to
		// range over above (see GatekeeperConstraintsGroupVersion's own
		// doc comment) -- resource is matched against the dynamic GVR
		// a caller would have built itself (same group/version, whatever
		// Kind name they are asking about).
		if c.Resource == GatekeeperConstraintsGroupVersion.WithResource(resource).String() {
			return c.Status == "complete"
		}
		// CoreDNSConfigMapGVR is a targeted single-object Get, not a List
		// like every other entry above, but shares the same "complete"
		// Coverage semantics (see collectCoreDNSInsight), so callers can
		// gate on it exactly the same way.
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

// Discovery APIs lack context arguments; bind their HTTP requests to the scan deadline.
type contextTransport struct {
	ctx  context.Context
	next http.RoundTripper
}

func (t contextTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return t.next.RoundTrip(r.Clone(t.ctx))
}
