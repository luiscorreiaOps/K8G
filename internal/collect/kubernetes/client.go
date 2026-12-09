package kubernetes

import (
	"errors"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"k8s.io/client-go/dynamic"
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
	if o.InCluster {
		if o.Kubeconfig != "" || o.Context != "" {
			return nil, nil, "", errors.New("in-cluster cannot be combined with kubeconfig or context")
		}
		cfg, err := rest.InClusterConfig()
		if err != nil {
			return nil, nil, "", errors.New("in-cluster credentials unavailable")
		}
		return configure(cfg, o)
	}
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	rules.ExplicitPath = o.Kubeconfig
	raw, err := rules.Load()
	if err != nil {
		return nil, nil, "", errors.New("cannot load kubeconfig")
	}
	name := o.Context
	if name == "" {
		name = raw.CurrentContext
	}
	c := raw.Contexts[name]
	if c == nil {
		return nil, nil, "", errors.New("kubeconfig context not found")
	}
	if a := raw.AuthInfos[c.AuthInfo]; a != nil {
		if a.Exec != nil && !o.AllowExecAuth {
			return nil, nil, "", errors.New("exec authentication requires --allow-exec-auth for a trusted kubeconfig")
		}
		if a.AuthProvider != nil {
			return nil, nil, "", errors.New("legacy auth-provider plugins are unsupported")
		}
	}
	cluster := raw.Clusters[c.Cluster]
	if cluster == nil || cluster.InsecureSkipTLSVerify {
		return nil, nil, "", errors.New("missing cluster or insecure TLS configuration")
	}
	loader := clientcmd.NewNonInteractiveClientConfig(*raw, name, &clientcmd.ConfigOverrides{}, rules)
	cfg, err := loader.ClientConfig()
	if err != nil {
		return nil, nil, "", errors.New("invalid kubeconfig credentials or certificate configuration")
	}
	return configure(cfg, o)
}
func configure(cfg *rest.Config, o Options) (dynamic.Interface, *rest.Config, string, error) {
	endpoint, err := url.Parse(cfg.Host)
	if err != nil || endpoint.Scheme != "https" || endpoint.User != nil || endpoint.RawQuery != "" {
		return nil, nil, "", errors.New("kubernetes endpoint must be HTTPS without userinfo or query")
	}
	cfg.Timeout = o.Timeout
	cfg.QPS = 10
	cfg.Burst = 20
	cfg.UserAgent = "k8g/read-only"
	if cfg.TLSClientConfig.CAFile != "" {
		if err := rest.LoadTLSFiles(cfg); err != nil {
			return nil, nil, "", errors.New("cannot load TLS trust configuration")
		}
	}
	identity := domain.Hash([]string{cfg.Host, string(cfg.CAData), cfg.ServerName})
	cfg.Wrap(getOnlyWrapper)
	client, err := dynamic.NewForConfig(cfg)
	return client, cfg, identity, err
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
