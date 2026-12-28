package kubernetes

import (
	"errors"
	"fmt"
	"io"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

type Options struct {
	InCluster     bool
	Kubeconfig    string
	Context       string
	Namespace     string
	AllNamespaces bool
	AllowExecAuth bool
	Timeout       time.Duration
	PageSize      int64
	MaxObjects    int
	// CertManager and the flags below opt into CRDs that may not be
	// installed. CertManager collects cert-manager.io/v1 Certificates.
	CertManager bool
	// PolicyReports collects wgpolicyk8s.io/v1alpha2 PolicyReports.
	PolicyReports bool
	// ClusterPolicyReports collects cluster-scoped wgpolicyk8s.io/v1alpha2
	// ClusterPolicyReports.
	ClusterPolicyReports bool
	// TrivyReports collects Trivy Operator's
	// aquasecurity.github.io/v1alpha1 VulnerabilityReports.
	TrivyReports bool
	// GatewayAPI collects gateway.networking.k8s.io/v1 GatewayClasses,
	// Gateways, HTTPRoutes and GRPCRoutes.
	GatewayAPI bool
	// VPA collects autoscaling.k8s.io/v1 VerticalPodAutoscalers.
	VPA bool
	// FluxCD collects kustomize.toolkit.fluxcd.io/v1 Kustomizations and
	// helm.toolkit.fluxcd.io/v2 HelmReleases, so GitOps health comes from
	// controller status rather than ownership labels.
	FluxCD bool
	// GatekeeperConstraints collects OPA Gatekeeper
	// constraints.gatekeeper.sh/v1beta1 Constraints. Their Kinds are
	// dynamic (one per ConstraintTemplate), so they are discovered first
	// and then listed.
	GatekeeperConstraints bool
	// KumaMeshInsight collects kuma.io/v1alpha1 DataplaneInsights.
	KumaMeshInsight bool
	// CiliumPolicies collects CiliumNetworkPolicy and
	// CiliumClusterwideNetworkPolicy for reachability checks.
	CiliumPolicies bool
	// CalicoPolicies collects Calico NetworkPolicy, GlobalNetworkPolicy and
	// Tier; AntreaPolicies collects Antrea NetworkPolicy,
	// ClusterNetworkPolicy and Tier.
	CalicoPolicies bool
	AntreaPolicies bool
	// SchedulingSimulation runs a per-Node predicate simulation for each
	// collected Pending Pod (see domain.Observation.SchedulingCandidates).
	// Pod affinity and topology spread are cluster-wide, so this also lists
	// all Pods and Namespaces in the cluster, which needs the broader RBAC
	// of its own chart block.
	SchedulingSimulation bool
	// Only, when set, lists exactly these namespaced resources and nothing
	// else: no cluster-scoped lists, CoreDNS insight or opt-in CRDs. For
	// a command that reads a few kinds (rightsize reads workloads, Pods
	// and HPAs), so it does not wait for a full diagnostic collection.
	Only []schema.GroupVersionResource
}

// getOnly is the read-only guard of Connect: it rejects non-GET requests and
// caps each response body at 16 MiB.
type getOnly struct{ next http.RoundTripper }

func (t getOnly) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodGet {
		return nil, errors.New("read-only transport denied non-GET request")
	}
	resp, err := t.next.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	if resp.ContentLength > 16<<20 {
		_ = resp.Body.Close()
		return nil, errors.New("API response exceeds 16 MiB")
	}
	if resp.Body != nil {
		resp.Body = &boundedBody{ReadCloser: resp.Body, remaining: 16 << 20}
	}
	return resp, nil
}
func Connect(o Options) (dynamic.Interface, *rest.Config, string, error) {
	cfg, identity, err := buildRESTConfig(o)
	if err != nil {
		return nil, nil, "", err
	}
	cfg.Wrap(getOnlyWrapper)
	client, err := dynamic.NewForConfig(cfg)
	return client, cfg, identity, err
}

// ConnectForAuthChecks returns a validated rest.Config without the getOnly
// guard, for internal/k8sauth only. TokenReview and SubjectAccessReview are
// side-effect-free but use POST, which getOnly rejects. RBAC remains the
// boundary: the chart grants only create on tokenreviews and
// subjectaccessreviews beyond the read-only roles.
func ConnectForAuthChecks(o Options) (*rest.Config, string, error) {
	return buildRESTConfig(o)
}

// ConnectForConnectivityProbe returns a validated rest.Config and typed
// Clientset for internal/connectivity only. Its probes need a few non-GET
// requests (exec upgrade, Pod create and delete, ephemeral container
// update), so instead of getOnly the connectivityProbeOnly guard allows
// GET plus exactly those writes on Pods; anything else fails before it
// leaves the process. The SPDY exec executor builds its transport from the
// returned *rest.Config and gets the same guard. In-cluster, RBAC also
// limits each mechanism to its default-false connectivityProbe.* chart
// value; from a workstation kubeconfig, which may be cluster-admin, the
// guard is what keeps the probes to those writes. The
// "k8g/connectivity-probe" user agent separates these requests in the API
// server audit log.
func ConnectForConnectivityProbe(o Options) (*rest.Config, *kubernetes.Clientset, string, error) {
	cfg, identity, err := buildRESTConfig(o)
	if err != nil {
		return nil, nil, "", err
	}
	cfg.UserAgent = "k8g/connectivity-probe"
	host, err := url.Parse(cfg.Host)
	if err != nil {
		return nil, nil, "", errors.New("kubernetes endpoint must be a valid URL")
	}
	prefix := strings.TrimRight(host.Path, "/")
	cfg.Wrap(func(next http.RoundTripper) http.RoundTripper {
		return connectivityProbeOnly{next: next, prefix: prefix}
	})
	client, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, nil, "", err
	}
	return cfg, client, identity, nil
}

// TargetNames returns the kubeconfig context and cluster names that o
// selects, for people to read: K8G identifies a cluster by its own ID, and
// a name is only shown beside it. It reads no credentials, and returns
// empty names it cannot find; in-cluster the context is "in-cluster".
func TargetNames(o Options) (contextName, clusterName string) {
	if o.InCluster {
		return "in-cluster", ""
	}
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	rules.ExplicitPath = o.Kubeconfig
	raw, err := rules.Load()
	if err != nil {
		return "", ""
	}
	name := o.Context
	if name == "" {
		name = raw.CurrentContext
	}
	c := raw.Contexts[name]
	if c == nil {
		return name, ""
	}
	return name, ShortClusterName(c.Cluster)
}

// ShortClusterName drops the ARN prefix of an EKS cluster entry
// ("arn:aws:eks:us-east-1:123456789012:cluster/shop" is "shop"), so the
// account number is not shown; other names are kept.
func ShortClusterName(s string) string {
	if strings.HasPrefix(s, "arn:") {
		if i := strings.LastIndex(s, "/"); i >= 0 {
			return s[i+1:]
		}
	}
	return s
}

// contextNotFound says which context was looked for and in which files,
// so a KUBECONFIG naming a file that is gone, or a kubeconfig with no
// current context, is not mistaken for a wrong --context. It keeps the
// words "context not found" that doctor maps to its fix.
func contextNotFound(rules *clientcmd.ClientConfigLoadingRules, name string) error {
	paths := rules.GetLoadingPrecedence()
	if rules.ExplicitPath != "" {
		paths = []string{rules.ExplicitPath}
	}
	var read, missing []string
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			read = append(read, printable(p))
		} else {
			missing = append(missing, printable(p))
		}
	}
	from := "no kubeconfig file exists"
	if len(read) > 0 {
		from = "read from " + strings.Join(read, ", ")
	}
	if len(missing) > 0 {
		from += "; missing: " + strings.Join(missing, ", ")
	}
	if name == "" {
		return fmt.Errorf("kubeconfig context not found: the kubeconfig has no current context (%s); pass --context NAME or run 'kubectl config use-context NAME' ('kubectl config get-contexts' lists them)", from)
	}
	return fmt.Errorf("kubeconfig context not found: %s is not in the kubeconfig (%s); 'kubectl config get-contexts' lists the contexts", safeName(name), from)
}

// printable drops control and bidirectional formatting characters from a
// path taken from KUBECONFIG, so it cannot rewrite the terminal or reorder
// the message, and bounds its length.
func printable(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || (r >= 0x200b && r <= 0x200f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return -1
		}
		return r
	}, s)
	if len(s) > 256 {
		s = s[:256] + "..."
	}
	return s
}

// safeName quotes a kubeconfig name for a message: printable and short.
func safeName(s string) string {
	if len(s) > 128 {
		s = s[:128]
	}
	return strconv.Quote(s)
}

func buildRESTConfig(o Options) (*rest.Config, string, error) {
	var cfg *rest.Config
	if o.InCluster {
		if o.Kubeconfig != "" || o.Context != "" {
			return nil, "", errors.New("in-cluster cannot be combined with kubeconfig or context")
		}
		var err error
		cfg, err = rest.InClusterConfig()
		if err != nil {
			return nil, "", errors.New("in-cluster credentials unavailable")
		}
	} else {
		rules := clientcmd.NewDefaultClientConfigLoadingRules()
		rules.ExplicitPath = o.Kubeconfig
		raw, err := rules.Load()
		if err != nil {
			return nil, "", errors.New("cannot load kubeconfig")
		}
		name := o.Context
		if name == "" {
			name = raw.CurrentContext
		}
		c := raw.Contexts[name]
		if c == nil {
			return nil, "", contextNotFound(rules, name)
		}
		if a := raw.AuthInfos[c.AuthInfo]; a != nil {
			if a.Exec != nil && !o.AllowExecAuth {
				return nil, "", errors.New("exec authentication requires --allow-exec-auth for a trusted kubeconfig")
			}
			if a.AuthProvider != nil {
				return nil, "", errors.New("legacy auth-provider plugins are unsupported")
			}
		}
		cluster := raw.Clusters[c.Cluster]
		if cluster == nil || cluster.InsecureSkipTLSVerify {
			return nil, "", errors.New("missing cluster or insecure TLS configuration")
		}
		loader := clientcmd.NewNonInteractiveClientConfig(*raw, name, &clientcmd.ConfigOverrides{}, rules)
		cfg, err = loader.ClientConfig()
		if err != nil {
			return nil, "", errors.New("invalid kubeconfig credentials or certificate configuration")
		}
	}
	return configure(cfg, o)
}
func configure(cfg *rest.Config, o Options) (*rest.Config, string, error) {
	endpoint, err := url.Parse(cfg.Host)
	if err != nil || endpoint.Scheme != "https" || endpoint.User != nil || endpoint.RawQuery != "" {
		return nil, "", errors.New("kubernetes endpoint must be HTTPS without userinfo or query")
	}
	cfg.Timeout = o.Timeout
	// A namespace list makes one request per resource and namespace, so
	// the client rate limit grows with the list (up to 50 requests per
	// second) instead of making a 50-namespace scan take minutes.
	n := max(len(domain.SplitNamespaces(o.Namespace)), 1)
	cfg.QPS = float32(min(10+4*(n-1), 50))
	cfg.Burst = int(cfg.QPS) * 2
	cfg.UserAgent = "k8g/read-only"
	if cfg.TLSClientConfig.CAFile != "" {
		if err := rest.LoadTLSFiles(cfg); err != nil {
			return nil, "", errors.New("cannot load TLS trust configuration")
		}
	}
	identity := domain.Hash([]string{cfg.Host, string(cfg.CAData), cfg.ServerName})
	return cfg, identity, nil
}
func getOnlyWrapper(next http.RoundTripper) http.RoundTripper { return getOnly{next} }

// connectivityProbeWrites are the only non-GET requests the connectivity
// probes send, matched against the whole URL path after the API server
// URL's own path prefix (non-empty behind some proxies).
var connectivityProbeWrites = []struct {
	method string
	path   *regexp.Regexp
}{
	// ExecProbe: pods/exec, upgraded to SPDY.
	{http.MethodPost, regexp.MustCompile(`^/api/v1/namespaces/[^/]+/pods/[^/]+/exec$`)},
	// PodProbe: create the probe Pod, delete it afterwards.
	{http.MethodPost, regexp.MustCompile(`^/api/v1/namespaces/[^/]+/pods$`)},
	{http.MethodDelete, regexp.MustCompile(`^/api/v1/namespaces/[^/]+/pods/[^/]+$`)},
	// EphemeralProbe: add the probe container.
	{http.MethodPut, regexp.MustCompile(`^/api/v1/namespaces/[^/]+/pods/[^/]+/ephemeralcontainers$`)},
}

// connectivityProbeOnly is ConnectForConnectivityProbe's guard: GET
// requests behave as under getOnly, and the only other requests allowed
// are connectivityProbeWrites under prefix, the API server URL's path.
type connectivityProbeOnly struct {
	next   http.RoundTripper
	prefix string
}

func (t connectivityProbeOnly) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodGet {
		return getOnly{t.next}.RoundTrip(r)
	}
	if rest, ok := strings.CutPrefix(r.URL.Path, t.prefix); ok {
		for _, w := range connectivityProbeWrites {
			if r.Method == w.method && w.path.MatchString(rest) {
				return t.next.RoundTrip(r)
			}
		}
	}
	return nil, fmt.Errorf("connectivity probe transport denied %s %s: only GET, pods/exec, Pod create/delete and pods/ephemeralcontainers are allowed", r.Method, r.URL.Path)
}

type boundedBody struct {
	io.ReadCloser
	remaining int64
}

func (b *boundedBody) Read(p []byte) (int, error) {
	if b.remaining <= 0 {
		return 0, errors.New("API response exceeded byte budget")
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.ReadCloser.Read(p)
	b.remaining -= int64(n)
	return n, err
}

// ProxyHost returns the host (and port) of the proxy that the kubeconfig's
// proxy-url sends API requests through, or "" when there is none. The
// proxy URL's user, password and path are never returned.
func ProxyHost(cfg *rest.Config) string {
	if cfg == nil || cfg.Proxy == nil {
		return ""
	}
	req, err := http.NewRequest(http.MethodGet, cfg.Host, nil)
	if err != nil {
		return ""
	}
	u, err := cfg.Proxy(req)
	if err != nil || u == nil {
		return ""
	}
	return u.Host
}
