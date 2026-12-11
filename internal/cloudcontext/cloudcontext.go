// Package cloudcontext makes a best-effort guess at which cloud (if any) the
// current cluster's Nodes run on, using only spec.providerID and well-known
// Node labels already reachable through the ordinary read-only Kubernetes
// client. It NEVER calls a cloud provider API and is explicitly not a
// validated native cloud integration -- there is a real distinction
// between "works via kubeconfig" and "native cloud
// integration validated".
package cloudcontext

import (
	"context"
	"errors"
	"sort"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
)

type NodeContext struct {
	Name         string `json:"name"`
	ProviderID   string `json:"providerID,omitempty"`
	Provider     string `json:"provider"`
	Region       string `json:"region,omitempty"`
	InstanceType string `json:"instanceType,omitempty"`
	Architecture string `json:"architecture,omitempty"`
}

type Report struct {
	Detected   []string      `json:"detected"`
	Nodes      []NodeContext `json:"nodes"`
	Partial    bool          `json:"partial"`
	Disclaimer string        `json:"disclaimer"`
}

var providerIDPrefixes = []struct{ prefix, name string }{
	{"aws://", "aws"},
	{"azure://", "azure"},
	{"gce://", "gcp"},
	{"oci://", "oci"},
	{"vsphere://", "vsphere"},
	{"openstack://", "openstack"},
	{"digitalocean://", "digitalocean"},
	{"kind://", "kind"},
}

func detectFromProviderID(providerID string) string {
	for _, p := range providerIDPrefixes {
		if strings.HasPrefix(providerID, p.prefix) {
			return p.name
		}
	}
	if providerID == "" {
		return "unknown"
	}
	return "unrecognized"
}

// pageSize is the per-request Limit -- unrelated to maxTotalNodes below,
// which bounds the whole paginated walk, not any one page.
const pageSize = 200

// maxTotalNodes bounds the entire paginated walk Detect performs: a
// single List call used to silently truncate at this exact number (via
// Limit) and merely NOTE the truncation (Partial, from a leftover
// Continue token) without ever actually fetching the rest. Real
// clusters/simulated local Node counts beyond one page now get every
// page fetched, up to this much higher ceiling -- Partial is now true
// only if a cluster genuinely has more Nodes than even that.
const maxTotalNodes = 20000
const disclaimer = "Detected from kubeconfig/node metadata only (providerID prefix and well-known labels); this is NOT a validated native cloud integration. No cloud provider API was called."

// Detect lists every Node (paginated via the API server's own Continue
// token, bounded by maxTotalNodes -- never an unbounded walk) and
// classifies each by its spec.providerID prefix and common topology/
// instance labels.
func Detect(ctx context.Context, client dynamic.Interface) (Report, error) {
	gvr := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "nodes"}
	report := Report{Disclaimer: disclaimer}
	seen := map[string]bool{}
	var continueToken string
	for {
		list, err := client.Resource(gvr).List(ctx, metav1.ListOptions{Limit: pageSize, Continue: continueToken})
		if err != nil {
			return Report{}, errors.New("cannot list nodes; read-only cluster-scoped node permission required")
		}
		for _, item := range list.Items {
			providerID, _, _ := unstructured.NestedString(item.Object, "spec", "providerID")
			labels := item.GetLabels()
			region := labels["topology.kubernetes.io/region"]
			if region == "" {
				region = labels["failure-domain.beta.kubernetes.io/region"]
			}
			instanceType := labels["node.kubernetes.io/instance-type"]
			if instanceType == "" {
				instanceType = labels["beta.kubernetes.io/instance-type"]
			}
			provider := detectFromProviderID(providerID)
			if !seen[provider] {
				report.Detected = append(report.Detected, provider)
				seen[provider] = true
			}
			report.Nodes = append(report.Nodes, NodeContext{Name: item.GetName(), ProviderID: providerID, Provider: provider, Region: region, InstanceType: instanceType, Architecture: labels["kubernetes.io/arch"]})
		}
		continueToken = list.GetContinue()
		if continueToken == "" {
			break
		}
		if len(report.Nodes) >= maxTotalNodes {
			report.Partial = true
			break
		}
	}
	sort.Strings(report.Detected)
	sort.Slice(report.Nodes, func(i, j int) bool { return report.Nodes[i].Name < report.Nodes[j].Name })
	return report, nil
}
