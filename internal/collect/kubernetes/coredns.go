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

// collectCoreDNSInsight Gets the "coredns" ConfigMap in each namespace where
// this Collect call already observed a Deployment named "coredns". Gating on
// collected evidence avoids guessing the namespace or listing Deployments
// cluster-wide; when CoreDNS is out of scope it does nothing. kube-dns is
// skipped because it has no Corefile to parse.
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

// mergeScopedCoverage folds the per-namespace CoreDNS coverage into one entry
// labeled with the bundle scope, since evidence.Validate rejects coverage
// whose namespace differs from the bundle's (for example "kube-system" in an
// all-namespaces bundle) as well as duplicates. The result is complete only
// if every entry was; otherwise it takes the shared failure status, or
// "partial" when failures differ.
func mergeScopedCoverage(entries []domain.Coverage, scope string) (domain.Coverage, bool) {
	if len(entries) == 0 {
		return domain.Coverage{}, false
	}
	merged := domain.Coverage{Resource: entries[0].Resource, Namespace: scope, Status: "complete"}
	for _, c := range entries {
		merged.Objects += c.Objects
		merged.Pages += c.Pages
		if c.Status == "complete" {
			continue
		}
		switch merged.Status {
		case "complete":
			merged.Status = c.Status
			merged.Reason = c.Reason
		case c.Status:
		default:
			merged.Status = "partial"
		}
	}
	return merged, true
}
