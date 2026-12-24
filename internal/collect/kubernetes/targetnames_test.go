package kubernetes

import (
	"os"
	"path/filepath"
	"testing"
)

func TestShortClusterName(t *testing.T) {
	for in, want := range map[string]string{
		"arn:aws:eks:us-east-1:123456789012:cluster/shop": "shop",
		"kind-k8g-lab":          "kind-k8g-lab",
		"gke_project_zone_prod": "gke_project_zone_prod",
		"":                      "",
	} {
		if got := ShortClusterName(in); got != want {
			t.Errorf("ShortClusterName(%q) = %q, want %q", in, got, want)
		}
	}
}

// TargetNames reads the names only: no credentials are needed, a context
// can be named with --context, and in-cluster has no kubeconfig names.
func TestTargetNames(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kubeconfig")
	cfg := `apiVersion: v1
kind: Config
current-context: dev
contexts:
- name: dev
  context: {cluster: "arn:aws:eks:us-east-1:123456789012:cluster/shop-dev", user: u}
- name: prd
  context: {cluster: shop-prd, user: u}
clusters:
- name: "arn:aws:eks:us-east-1:123456789012:cluster/shop-dev"
  cluster: {server: "https://dev.example"}
- name: shop-prd
  cluster: {server: "https://prd.example"}
users:
- name: u
  user: {token: secret}
`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if c, n := TargetNames(Options{Kubeconfig: path}); c != "dev" || n != "shop-dev" {
		t.Fatalf("current context: %q %q", c, n)
	}
	if c, n := TargetNames(Options{Kubeconfig: path, Context: "prd"}); c != "prd" || n != "shop-prd" {
		t.Fatalf("named context: %q %q", c, n)
	}
	if c, n := TargetNames(Options{Kubeconfig: path, Context: "missing"}); c != "missing" || n != "" {
		t.Fatalf("missing context: %q %q", c, n)
	}
	if c, n := TargetNames(Options{InCluster: true}); c != "in-cluster" || n != "" {
		t.Fatalf("in-cluster: %q %q", c, n)
	}
}
