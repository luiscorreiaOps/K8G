package operator

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func writeClustersConfig(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "clusters.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadClustersConfigValid(t *testing.T) {
	path := writeClustersConfig(t, ClustersConfig{Clusters: []ClusterConfig{
		{Name: "prod", Default: true, InCluster: true},
		{Name: "staging", Kubeconfig: "/etc/k8g/staging.kubeconfig"},
	}})
	cfg, err := LoadClustersConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Clusters) != 2 {
		t.Fatalf("expected 2 clusters, got %d", len(cfg.Clusters))
	}
	if cfg.DefaultName() != "prod" {
		t.Fatalf("expected default cluster %q, got %q", "prod", cfg.DefaultName())
	}
}

func TestLoadClustersConfigRejectsDuplicateNames(t *testing.T) {
	path := writeClustersConfig(t, ClustersConfig{Clusters: []ClusterConfig{
		{Name: "prod", InCluster: true},
		{Name: "prod", Kubeconfig: "/etc/k8g/other.kubeconfig"},
	}})
	if _, err := LoadClustersConfig(path); err == nil {
		t.Fatal("expected an error for duplicate cluster names")
	}
}

func TestLoadClustersConfigRejectsInvalidName(t *testing.T) {
	path := writeClustersConfig(t, ClustersConfig{Clusters: []ClusterConfig{
		{Name: "Not_A_DNS1123_Label", InCluster: true},
	}})
	if _, err := LoadClustersConfig(path); err == nil {
		t.Fatal("expected an error for an invalid DNS-1123 cluster name")
	}
}

func TestLoadClustersConfigRejectsMultipleDefaults(t *testing.T) {
	path := writeClustersConfig(t, ClustersConfig{Clusters: []ClusterConfig{
		{Name: "a", Default: true, InCluster: true},
		{Name: "b", Default: true, InCluster: true},
	}})
	if _, err := LoadClustersConfig(path); err == nil {
		t.Fatal("expected an error for more than one default cluster")
	}
}

func TestLoadClustersConfigRejectsEmptyList(t *testing.T) {
	path := writeClustersConfig(t, ClustersConfig{})
	if _, err := LoadClustersConfig(path); err == nil {
		t.Fatal("expected an error for an empty clusters list")
	}
}

func TestLoadClustersConfigRejectsUnknownField(t *testing.T) {
	path := filepath.Join(t.TempDir(), "clusters.json")
	raw := []byte(`{"clusters":[{"name":"a","inCluster":true}],"bogus":true}`)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadClustersConfig(path); err == nil {
		t.Fatal("expected an error for an unknown top-level field")
	}
}

func TestClustersConfigDefaultNameFallsBackToFirstEntry(t *testing.T) {
	cfg := ClustersConfig{Clusters: []ClusterConfig{{Name: "only"}}}
	if cfg.DefaultName() != "only" {
		t.Fatalf("expected %q, got %q", "only", cfg.DefaultName())
	}
}

func TestLoadClustersConfigKeepsRemediationRemoteEndpoint(t *testing.T) {
	path := writeClustersConfig(t, ClustersConfig{Clusters: []ClusterConfig{{
		Name: "dev", Default: true, InCluster: true,
		Remediation: &ClusterRemediationConfig{PolicyPath: "/p", KeyPath: "/k", ExecutorKubeconfigPath: "/e", VerifierKubeconfigPath: "/v", Context: "dev-lab", RemoteEndpoint: "abc.gr7.us-east-1.eks.amazonaws.com"},
	}}})
	cfg, err := LoadClustersConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Clusters[0].Remediation.RemoteEndpoint; got != "abc.gr7.us-east-1.eks.amazonaws.com" {
		t.Fatalf("remoteEndpoint = %q", got)
	}
}
