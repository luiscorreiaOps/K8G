package kubernetes

import (
	"context"
	"encoding/json"
	"sort"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/dynamic"
)

// collectCoreDNSInsight attempts a single targeted Get of the "coredns"
// ConfigMap, once per distinct namespace a Deployment literally named
// "coredns" was already observed in among this same Collect call's own
// evidence (never "kube-dns": that legacy predecessor architecture does
// not use Corefile/Caddyfile syntax at all, so there would be nothing
// for Normalize's "ConfigMap" case to parse). Gating on already-
// collected Deployment evidence -- rather than guessing a namespace
// (kube-system is the common default, but not universal) or listing
// Deployments cluster-wide just to find one named "coredns" -- means
// this is a genuine zero-cost no-op on any investigation whose own
// --namespace/--all-namespaces scope never brought CoreDNS's own
// Deployment into view, exactly like every other opt-in insight in this
// package degrading to nothing rather than erroring when its
// precondition isn't met.
func collectCoreDNSInsight(ctx context.Context, client dynamic.Interface, existing []domain.Evidence, cluster string, o Options, total, bytesUsed *int) ([]domain.Evidence, []domain.Coverage) {
	namespaceSet := map[string]bool{}
	for _, e := range existing {
		if e.Observation.Ref.Kind == "Deployment" && e.Observation.Ref.Name == "coredns" && e.Observation.Ref.Namespace != "" {
			namespaceSet[e.Observation.Ref.Namespace] = true
		}
	}
	if len(namespaceSet) == 0 {
		return nil, nil
	}
	namespaces := make([]string, 0, len(namespaceSet))
	for ns := range namespaceSet {
		namespaces = append(namespaces, ns)
	}
	sort.Strings(namespaces)

	var evs []domain.Evidence
	var coverage []domain.Coverage
	for _, ns := range namespaces {
		c := domain.Coverage{Resource: CoreDNSConfigMapGVR.String(), Namespace: ns, Status: "complete"}
		if ctx.Err() != nil || *total >= o.MaxObjects {
			c.Status = "partial"
			c.Reason = "collection-budget-exhausted"
			coverage = append(coverage, c)
			continue
		}
		u, err := client.Resource(CoreDNSConfigMapGVR).Namespace(ns).Get(ctx, "coredns", metav1.GetOptions{})
		if err != nil {
			reason := ErrorReason(err)
			if reason == "resource-unavailable" {
				c.Status = "unavailable"
			} else {
				c.Status = "partial"
			}
			c.Reason = reason
			coverage = append(coverage, c)
			continue
		}
		ev := evidence.New(Normalize(*u, cluster), time.Now().UTC())
		raw, _ := json.Marshal(ev)
		if *bytesUsed+len(raw) > evidence.MaxBundleBytes/2 {
			c.Status = "partial"
			c.Reason = "evidence-byte-budget-exhausted"
			coverage = append(coverage, c)
			continue
		}
		evs = append(evs, ev)
		*total++
		*bytesUsed += len(raw)
		c.Objects = 1
		coverage = append(coverage, c)
	}
	return evs, coverage
}
