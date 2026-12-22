package operator

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"k8s.io/apimachinery/pkg/util/validation"
)

// ClusterRemediationConfig is one cluster's remediation settings, the
// per-cluster form of the --remediation-* and --executor/--verifier-kubeconfig
// flags. Each cluster has its own Policy, so its remediation.State
// (cooldown/budget ledger, under Policy.StateDirectory) is independent.
type ClusterRemediationConfig struct {
	PolicyPath             string `json:"policyPath"`
	KeyPath                string `json:"keyPath"`
	ExecutorKubeconfigPath string `json:"executorKubeconfigPath"`
	VerifierKubeconfigPath string `json:"verifierKubeconfigPath"`
	Context                string `json:"context"`
	MetricsEndpoint        string `json:"metricsEndpoint,omitempty"`
	// RemoteEndpoint is the only non-loopback API server host the
	// executor/verifier credentials may target (remediation.ConnectRemote);
	// empty keeps execution loopback-only.
	RemoteEndpoint string `json:"remoteEndpoint,omitempty"`
	// SignerConfigPath replaces KeyPath with an external signer
	// (remediation.SignerConfig); exactly one of the two is set.
	SignerConfigPath string `json:"signerConfigPath,omitempty"`
}

// ClusterConfig is one cluster the operator investigates and, optionally,
// remediates. Credentials are local files given at startup, never Secrets
// resolved at reconcile time: otherwise anyone able to create an engine CR in
// some namespace could make the operator use any Secret its ServiceAccount can
// read.
type ClusterConfig struct {
	Name           string `json:"name"`
	Default        bool   `json:"default,omitempty"`
	InCluster      bool   `json:"inCluster,omitempty"`
	Kubeconfig     string `json:"kubeconfig,omitempty"`
	Context        string `json:"context,omitempty"`
	Namespace      string `json:"namespace,omitempty"`
	CollectTimeout string `json:"collectTimeout,omitempty"`
	// Remediation is nil for an investigate-only cluster.
	Remediation *ClusterRemediationConfig `json:"remediation,omitempty"`
}

// ClustersConfig is the --clusters-config file. At most one entry may set
// default: true; see DefaultName for how an empty ClusterRef resolves.
type ClustersConfig struct {
	Clusters []ClusterConfig `json:"clusters"`
}

func (c ClustersConfig) Validate() error {
	if len(c.Clusters) == 0 {
		return errors.New("clusters-config must list at least one cluster")
	}
	seen := make(map[string]bool, len(c.Clusters))
	defaults := 0
	for _, cl := range c.Clusters {
		if len(validation.IsDNS1123Label(cl.Name)) > 0 {
			return errors.New("cluster name " + cl.Name + " must be a valid DNS-1123 label")
		}
		if seen[cl.Name] {
			return errors.New("duplicate cluster name " + cl.Name)
		}
		seen[cl.Name] = true
		if cl.Default {
			defaults++
		}
	}
	if defaults > 1 {
		return errors.New("at most one cluster may set default: true")
	}
	return nil
}

// DefaultName returns the cluster name a ResourceTarget with an empty
// ClusterRef resolves to: the one entry with default: true, or the first
// entry in the list when none is marked.
func (c ClustersConfig) DefaultName() string {
	for _, cl := range c.Clusters {
		if cl.Default {
			return cl.Name
		}
	}
	return c.Clusters[0].Name
}

// LoadClustersConfig strictly decodes and validates a --clusters-config file:
// at most 1 MiB, no duplicate keys, no unknown fields, no trailing data.
func LoadClustersConfig(path string) (ClustersConfig, error) {
	var c ClustersConfig
	f, err := os.Open(path)
	if err != nil {
		return c, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if err != nil {
		return c, err
	}
	if len(raw) > 1<<20 {
		return c, errors.New("clusters-config exceeds 1 MiB")
	}
	if err = evidence.RejectDuplicates(raw); err != nil {
		return c, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err = d.Decode(&c); err != nil {
		return c, errors.New("invalid clusters-config JSON or unknown field")
	}
	if d.Decode(new(any)) != io.EOF {
		return c, errors.New("trailing JSON in clusters-config")
	}
	return c, c.Validate()
}
