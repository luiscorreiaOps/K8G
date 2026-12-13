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

// ClusterRemediationConfig is one cluster's own remediation credentials and
// context -- field for field the same things --remediation-policy/
// --remediation-key/--executor-kubeconfig/--verifier-kubeconfig/
// --remediation-context/--remediation-metrics-endpoint already named for
// the single-cluster case, just scoped per cluster here so each cluster's
// AutoApprove budget/cooldown ledger (internal/remediation.State, whose
// on-disk path comes entirely from its own Policy.StateDirectory) stays
// completely independent of every other cluster's -- genuine isolation,
// not merely separate Go values sharing one ledger file.
type ClusterRemediationConfig struct {
	PolicyPath             string `json:"policyPath"`
	KeyPath                string `json:"keyPath"`
	ExecutorKubeconfigPath string `json:"executorKubeconfigPath"`
	VerifierKubeconfigPath string `json:"verifierKubeconfigPath"`
	Context                string `json:"context"`
	MetricsEndpoint        string `json:"metricsEndpoint,omitempty"`
}

// ClusterConfig is one target cluster this operator reads from (and,
// optionally, remediates). Credentials are always a local file path this
// process itself was started with (mirroring --kubeconfig's own existing
// single-cluster contract) -- never a Secret name resolved live via the
// Kubernetes API against whichever cluster hosts this operator's own CRDs.
// That design choice is deliberate: resolving credentials from a
// ResourceTarget.ClusterRef at reconcile time would mean any principal
// able to create an Incident/Investigation/RemediationPlan in some
// namespace could reach whatever Secret-backed cluster credentials this
// operator's own ServiceAccount could read, in any namespace -- a far
// bigger, dynamically-triggered privilege surface than this operator
// grants itself anywhere else (every other credential it uses is a file
// mounted at Deployment-start time, never fetched through the API).
type ClusterConfig struct {
	Name           string `json:"name"`
	Default        bool   `json:"default,omitempty"`
	InCluster      bool   `json:"inCluster,omitempty"`
	Kubeconfig     string `json:"kubeconfig,omitempty"`
	Context        string `json:"context,omitempty"`
	Namespace      string `json:"namespace,omitempty"`
	CollectTimeout string `json:"collectTimeout,omitempty"`
	// Remediation is optional -- a cluster this operator should only
	// investigate, never remediate, simply omits it.
	Remediation *ClusterRemediationConfig `json:"remediation,omitempty"`
}

// ClustersConfig is the --clusters-config file's own top-level shape: a
// named list of ClusterConfig, each independently credentialed and
// independently remediation-scoped. Exactly one entry must be the
// default (see DefaultName) -- the cluster every Incident/Investigation/
// RemediationPlan whose own Spec.Target.ClusterRef is empty resolves to.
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

// LoadClustersConfig mirrors internal/config.Load's own strict-decoding
// discipline (size-capped, no duplicate keys, no unknown fields) for this
// separate, operator-only config shape.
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
