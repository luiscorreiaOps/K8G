package main

import (
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/operator"
)

func TestBannerDescribesEachClusterAndItsRemediation(t *testing.T) {
	single := operator.ClustersConfig{Clusters: []operator.ClusterConfig{{Name: "default", Default: true}}}
	if got := clusterList(single); got != "default (all (as RBAC allows))" {
		t.Fatalf("single cluster: %q", got)
	}
	if got := remediationList(single); got != "off" {
		t.Fatalf("no remediation configured must read off, got %q", got)
	}
	multi := operator.ClustersConfig{Clusters: []operator.ClusterConfig{
		{Name: "dev", Namespace: "apps"},
		{Name: "prod", Default: true, Remediation: &operator.ClusterRemediationConfig{}},
	}}
	if got := clusterList(multi); got != "dev (apps), prod (all (as RBAC allows)) default" {
		t.Fatalf("multi cluster: %q", got)
	}
	if got := remediationList(multi); got != "prod" {
		t.Fatalf("remediation must name only configured clusters, got %q", got)
	}
}
