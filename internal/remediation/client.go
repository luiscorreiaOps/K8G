package remediation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"

	"github.com/luiscorreiaOps/K8G/internal/actionplan"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

const deploymentPath = "/apis/apps/v1/namespaces/" + Namespace + "/deployments/" + Deployment
const identityPath = "/apis/authentication.k8s.io/v1/selfsubjectreviews"

type Clients struct {
	Executor kubernetes.Interface
	Verifier kubernetes.Interface
	Cluster  string
}
type guard struct {
	next                    http.RoundTripper
	host                    string
	executor                bool
	patch                   []byte
	calls                   atomic.Int32
	identity, dryrun, apply atomic.Bool
}
type cappedBody struct {
	io.ReadCloser
	remaining int64
}

func (b *cappedBody) Read(p []byte) (int, error) {
	if b.remaining <= 0 {
		return 0, errors.New("lab API response byte budget exceeded")
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.ReadCloser.Read(p)
	b.remaining -= int64(n)
	return n, err
}
func (g *guard) RoundTrip(r *http.Request) (*http.Response, error) {
	deny := func() (*http.Response, error) {
		return nil, errors.New("lab transport denied request or exhausted budget")
	}
	if r.URL.Scheme != "https" || r.URL.Host != g.host || r.URL.RawPath != "" || g.calls.Add(1) > 80 {
		return deny()
	}
	q, queryErr := url.ParseQuery(r.URL.RawQuery)
	if queryErr != nil {
		return deny()
	}
	for name := range r.Header {
		if strings.HasPrefix(http.CanonicalHeaderKey(name), "Impersonate-") {
			return deny()
		}
	}
	allowed := false
	if r.Method == http.MethodPost && r.URL.Path == identityPath && len(q) == 0 && !g.identity.Swap(true) {
		allowed = true
	}
	if g.executor && r.Method == http.MethodPatch && r.URL.Path == deploymentPath && len(g.patch) > 0 {
		if q.Get("fieldManager") != "k8g-lab-executor" || len(q["fieldManager"]) != 1 || r.Header.Get("Content-Type") != "application/json-patch+json" {
			return deny()
		}
		if len(q) == 2 && len(q["dryRun"]) == 1 && q.Get("dryRun") == "All" {
			allowed = !g.dryrun.Swap(true)
		} else if len(q) == 1 {
			allowed = !g.apply.Swap(true)
		}
		if !allowed || r.Body == nil {
			return deny()
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 65537))
		r.Body.Close()
		if err != nil || !bytes.Equal(raw, g.patch) {
			return deny()
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
	}
	if !g.executor && r.Method == http.MethodGet {
		switch r.URL.Path {
		case deploymentPath, "/api/v1/namespaces/" + Namespace, "/api/v1/nodes/k8g-lab-control-plane":
			allowed = len(q) == 0
		case "/apis/policy/v1/namespaces/" + Namespace + "/poddisruptionbudgets", "/apis/autoscaling/v2/namespaces/" + Namespace + "/horizontalpodautoscalers", "/api/v1/namespaces/" + Namespace + "/resourcequotas", "/api/v1/namespaces/" + Namespace + "/limitranges":
			allowed = len(q) == 1 && len(q["limit"]) == 1 && q.Get("limit") == "1"
		}
	}
	if !allowed {
		return deny()
	}
	resp, err := g.next.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	if resp.ContentLength > 2<<20 {
		resp.Body.Close()
		return nil, errors.New("lab API response exceeds 2 MiB")
	}
	if resp.Body != nil {
		resp.Body = &cappedBody{ReadCloser: resp.Body, remaining: 2 << 20}
	}
	return resp, nil
}

func config(path string) (*rest.Config, string, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, "", errors.New("lab credentials must be a private regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, "", errors.New("cannot open lab credentials")
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, "", errors.New("lab credential file changed")
	}
	content, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil || len(content) > 65536 {
		return nil, "", errors.New("lab credential file size rejected")
	}
	raw, err := clientcmd.Load(content)
	if err != nil {
		return nil, "", errors.New("cannot load explicit lab credentials")
	}
	c := raw.Contexts["kind-k8g-lab"]
	if c == nil || raw.CurrentContext != "kind-k8g-lab" {
		return nil, "", errors.New("lab context must be kind-k8g-lab")
	}
	auth := raw.AuthInfos[c.AuthInfo]
	cluster := raw.Clusters[c.Cluster]
	if auth == nil || cluster == nil || auth.Token == "" || auth.TokenFile != "" || auth.Exec != nil || auth.AuthProvider != nil || auth.Username != "" || auth.Password != "" || auth.ClientCertificate != "" || len(auth.ClientCertificateData) > 0 || auth.ClientKey != "" || len(auth.ClientKeyData) > 0 || auth.Impersonate != "" || auth.ImpersonateUID != "" || len(auth.ImpersonateGroups) > 0 || len(auth.ImpersonateUserExtra) > 0 || cluster.InsecureSkipTLSVerify {
		return nil, "", errors.New("lab requires explicit non-impersonated ServiceAccount bearer credentials and verified TLS")
	}
	cfg, err := clientcmd.NewNonInteractiveClientConfig(*raw, "kind-k8g-lab", &clientcmd.ConfigOverrides{}, nil).ClientConfig()
	if err != nil {
		return nil, "", errors.New("invalid lab credential configuration")
	}
	u, err := url.Parse(cfg.Host)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, "", errors.New("invalid lab endpoint")
	}
	ip := net.ParseIP(u.Hostname())
	if u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return nil, "", errors.New("execution restricted to a loopback lab endpoint")
	}
	if err := rest.LoadTLSFiles(cfg); err != nil {
		return nil, "", errors.New("cannot load lab TLS trust")
	}
	if len(cfg.CAData) == 0 {
		return nil, "", errors.New("explicit lab CA required")
	}
	cfg.Proxy = func(*http.Request) (*url.URL, error) { return nil, nil }
	// cfg.Timeout is intentionally left at zero: a non-zero rest.Config.Timeout
	// becomes http.Client.Timeout, which client-go also encodes as a "timeout"
	// query parameter on every request (rest.Request.URL), breaking the guard's
	// exact-query allowlist below. The caller-provided context deadline
	// (--execution-timeout, 1s..2m) already bounds every call.
	cfg.QPS = 10
	cfg.Burst = 20
	cfg.UserAgent = "k8g/disposable-lab-executor"
	return cfg, domain.Hash([]string{cfg.Host, string(cfg.CAData), cfg.ServerName}), nil
}
func Connect(executorFile, verifierFile string, plan *actionplan.Plan) (Clients, error) {
	var clients Clients
	ec, eid, err := config(executorFile)
	if err != nil {
		return clients, err
	}
	vc, vid, err := config(verifierFile)
	if err != nil {
		return clients, err
	}
	if eid != vid || ec.BearerToken == vc.BearerToken {
		return clients, errors.New("executor and verifier require different identities on the same lab cluster")
	}
	var patch []byte
	if plan != nil {
		patch, _ = json.Marshal(plan.Patch)
	}
	for _, item := range []struct {
		cfg      *rest.Config
		executor bool
	}{{ec, true}, {vc, false}} {
		u, _ := url.Parse(item.cfg.Host)
		exec := item.executor
		item.cfg.Wrap(func(next http.RoundTripper) http.RoundTripper {
			return &guard{next: next, host: u.Host, executor: exec, patch: patch}
		})
	}
	clients.Executor, err = kubernetes.NewForConfig(ec)
	if err != nil {
		return Clients{}, err
	}
	clients.Verifier, err = kubernetes.NewForConfig(vc)
	if err != nil {
		return Clients{}, err
	}
	clients.Cluster = eid
	return clients, nil
}
func (c Clients) VerifyIdentities(ctx context.Context) error {
	for _, item := range []struct {
		client kubernetes.Interface
		name   string
	}{{c.Executor, Executor}, {c.Verifier, Verifier}} {
		review, err := item.client.AuthenticationV1().SelfSubjectReviews().Create(ctx, &authenticationv1.SelfSubjectReview{}, metav1.CreateOptions{})
		if err != nil || review.Status.UserInfo.Username != item.name {
			return errors.New("API server did not verify the required isolated identity")
		}
	}
	return nil
}
