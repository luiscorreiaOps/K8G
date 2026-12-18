package kubernetes

import (
	"errors"
	"io"
	"net/http"
	"net/url"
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
	// CertManager opts into collecting cert-manager.io/v1 Certificates
	// (see CertManagerCertificates's own doc comment for why this is
	// opt-in rather than always attempted).
	CertManager bool
	// PolicyReports opts into collecting wgpolicyk8s.io/v1alpha2
	// PolicyReports (see PolicyReports's own doc comment).
	PolicyReports bool
	// TrivyReports opts into collecting Trivy Operator's
	// aquasecurity.github.io/v1alpha1 VulnerabilityReports (see
	// TrivyVulnerabilityReportsGVR's own doc comment).
	TrivyReports bool
	// GatewayAPI opts into collecting gateway.networking.k8s.io/v1
	// GatewayClasses/Gateways/HTTPRoutes (see GatewaysGVR's own doc
	// comment).
	GatewayAPI bool
	// VPA opts into collecting autoscaling.k8s.io/v1
	// VerticalPodAutoscalers (see VerticalPodAutoscalersGVR's own doc
	// comment).
	VPA bool
	// FluxCD opts into collecting kustomize.toolkit.fluxcd.io/v1
	// Kustomizations and helm.toolkit.fluxcd.io/v2 HelmReleases, to
	// confirm GitOps reconciliation health from the controller's own
	// status rather than only a well-known ownership label's presence
	// (see KustomizationsGVR's own doc comment).
	FluxCD bool
	// GatekeeperConstraints opts into collecting OPA Gatekeeper's own
	// constraints.gatekeeper.sh/v1beta1 Constraint custom resources (see
	// Collect's own Gatekeeper discovery block, and Normalize's
	// constraints.gatekeeper.sh-group case). Unlike every other opt-in
	// CRD in this file, Gatekeeper Constraint Kind names are DYNAMIC --
	// one distinct Kind per installed ConstraintTemplate -- so there is
	// no single fixed GVR to gate; this flag instead gates a dynamic
	// discovery-then-list of every Kind registered under that one
	// group-version. Same opt-in reasoning as PolicyReports/TrivyReports
	// above: Gatekeeper may not be installed at all.
	GatekeeperConstraints bool
	// KumaMeshInsight opts into collecting Kuma service mesh's own
	// kuma.io/v1alpha1 DataplaneInsight custom resources (see
	// KumaDataplaneInsightsGVR's own doc comment).
	KumaMeshInsight bool
	// SchedulingSimulation opts into a real, per-Node predicate
	// simulation (node affinity/nodeSelector, taint/toleration, pod
	// affinity/anti-affinity, topology spread) for every Pending,
	// not-yet-placed Pod this run collects (see
	// domain.Observation.SchedulingCandidates's own doc comment for full
	// methodology/scope). Unlike every other opt-in flag in this struct,
	// enabling this makes Collect additionally list ALL Pods and
	// Namespaces in the ENTIRE cluster (see simulateScheduling's own doc
	// comment for why: pod affinity/anti-affinity and topology spread are
	// inherently cluster-wide concerns, and scoping that list to one
	// namespace would silently produce an incomplete, wrong verdict --
	// exactly the "quase certo e incorreto" failure mode this project
	// never accepts), a materially larger RBAC footprint gated by its own
	// opt-in chart block, same reasoning as nodeInsight's own separate
	// ClusterRole.
	SchedulingSimulation bool
}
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
		resp.Body.Close()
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

// ConnectForAuthChecks returns a validated rest.Config for internal/k8sauth
// ONLY -- TokenReview/SubjectAccessReview both use Kubernetes' Create verb
// (HTTP POST) despite being ephemeral, side-effect-free checks ("is this
// token valid," "is this identity allowed to do X"), neither persists any
// object, and Connect's own getOnly transport (deliberately, correctly)
// rejects every non-GET request -- so a TokenReviewer built from Connect's
// own rest.Config always fails with "read-only transport denied non-GET
// request", confirmed live against kind-k8g-lab. This is NOT a weaker
// transport-level trust boundary: the real boundary stays RBAC, exactly
// as it does for every other request this project makes -- the
// ServiceAccount using this rest.Config is granted create on
// tokenreviews.authentication.k8s.io/subjectaccessreviews.authorization.k8s.io
// and nothing else beyond whatever its own chart-granted Role/ClusterRoles
// already allow, so it remains unable to mutate any other cluster object
// regardless of this function's own lack of a transport-level guard.
func ConnectForAuthChecks(o Options) (*rest.Config, string, error) {
	return buildRESTConfig(o)
}

// ConnectForConnectivityProbe returns a validated rest.Config plus a typed
// kubernetes.Clientset for internal/connectivity ONLY -- C2 connectivity
// probing (pods/exec, ephemeral debug containers, dedicated probe Pods) all
// require non-GET requests (an exec stream upgrade, PUT, POST, DELETE) that
// Connect's own getOnly transport deliberately rejects, and pods/exec's SPDY
// upgrade additionally needs a *rest.Config directly (dynamic.Interface has
// no equivalent to remotecommand.Executor). Exactly like ConnectForAuthChecks
// above, this is NOT a weaker transport-level trust boundary: the real
// boundary stays RBAC -- every mechanism under internal/connectivity is
// gated by its own narrow, default-false connectivityProbe.* opt-in chart
// value, each granting only the verbs that one specific mechanism needs (see
// charts/k8g/templates/rbac.yaml's connectivityProbe block) -- and this
// function is never reachable from the ordinary, always-read-only
// collection path in collector.go. The distinct "k8g/connectivity-probe"
// user agent (rather than configure's own "k8g/read-only") keeps these
// requests separately identifiable in the API server's own audit log.
func ConnectForConnectivityProbe(o Options) (*rest.Config, *kubernetes.Clientset, string, error) {
	cfg, identity, err := buildRESTConfig(o)
	if err != nil {
		return nil, nil, "", err
	}
	cfg.UserAgent = "k8g/connectivity-probe"
	client, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, nil, "", err
	}
	return cfg, client, identity, nil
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
			return nil, "", errors.New("kubeconfig context not found")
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
	cfg.QPS = 10
	cfg.Burst = 20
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
