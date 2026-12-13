package remediation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/luiscorreiaOps/K8G/internal/actionplan"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

const identityPath = "/apis/authentication.k8s.io/v1/selfsubjectreviews"

// executorIdentity/verifierIdentity are the required, isolated
// ServiceAccount identities within a Policy's own Namespace -- the
// account names themselves ("executor"/"verifier") stay fixed by
// convention regardless of which namespace a given policy uses.
func executorIdentity(namespace string) string {
	return "system:serviceaccount:" + namespace + ":executor"
}
func verifierIdentity(namespace string) string {
	return "system:serviceaccount:" + namespace + ":verifier"
}

// TargetScope is what ONE Connect call's transport guard is allowed to
// touch -- every field here is a real, independent restriction, not just
// documentation: see guard.RoundTrip. Namespace is always required.
// Kind/Name are both empty for an env-check-only or template-digest-only
// connection (no live PATCH is possible without them); Patch is nil
// unless this connection is for an actual plan execution/dry-run.
type TargetScope struct {
	Namespace string
	Kind      string
	Name      string
	Patch     []byte
	// Node is the one Node name a non-executor (verifier) connection's
	// read-only GET is additionally allowed against -- see guard.RoundTrip.
	// Callers that only need namespace-scoped resources (every Connect
	// call site except the "lab init" environment check) may leave this
	// empty: an empty Node never matches any real request path (see the
	// resourcePath comment below for why the same reasoning applies here).
	Node string
	// PodSelector is the one exact label-selector string (see
	// PodSelectorForMatchLabels) a non-executor (verifier) connection's
	// read-only Pods List is additionally allowed to use -- see
	// guard.RoundTrip. Empty (the default, every Connect call site except
	// detection) never matches any real request, since a real List call
	// always sends a non-empty labelSelector when this field is set by its
	// caller and the guard requires an exact string match besides.
	PodSelector string
}

// PodListLimit bounds the one Pods List call PodSelector enables, the same
// way every other List call in this transport guard is bounded (see
// guard.RoundTrip) -- large enough for any real disposable-lab target's
// replica count, small enough to keep one page cheap under the shared
// response-size cap.
const PodListLimit int64 = 50

// DependencyListLimit bounds the Services and Endpoints List calls
// checkDependentServices makes to find what routes traffic to a target --
// same bounded-page reasoning as PodListLimit above.
const DependencyListLimit int64 = 50

func (s TargetScope) resourcePath() string {
	if s.Kind == "" || s.Name == "" {
		return ""
	}
	resource := resourceNames[s.Kind]
	if resource == "" {
		return ""
	}
	return "/apis/apps/v1/namespaces/" + s.Namespace + "/" + resource + "/" + s.Name
}

type Clients struct {
	Executor kubernetes.Interface
	Verifier kubernetes.Interface
	Cluster  string
	// Metrics is the optional, operator-configured SLO query backend (see
	// SLOQuerier/checkSLOs) this specific Execute call uses to evaluate
	// any SLOs the resolved target declares. Nil (the default) is only
	// valid for a target with no declared SLOs -- checkSLOs fails closed
	// otherwise.
	Metrics SLOQuerier
}
type guard struct {
	next                    http.RoundTripper
	host                    string
	executor                bool
	scope                   TargetScope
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
	resourcePath := g.scope.resourcePath()
	allowed := false
	if r.Method == http.MethodPost && r.URL.Path == identityPath && len(q) == 0 && !g.identity.Swap(true) {
		allowed = true
	}
	if g.executor && resourcePath != "" && r.Method == http.MethodPatch && r.URL.Path == resourcePath && len(g.scope.Patch) > 0 {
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
		if err != nil || !bytes.Equal(raw, g.scope.Patch) {
			return deny()
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
	}
	if !g.executor && r.Method == http.MethodGet {
		ns := g.scope.Namespace
		switch r.URL.Path {
		case resourcePath, "/api/v1/namespaces/" + ns, "/api/v1/nodes/" + g.scope.Node:
			// resourcePath == "" (an env-check-only/template-digest-only
			// connection with no specific Kind/Name in scope) never
			// matches a real request path (a Go switch case value of ""
			// only matches r.URL.Path == "", which no real HTTP request
			// ever has), so this case simply never fires via that
			// alternative for such a connection.
			allowed = len(q) == 0
		case "/apis/policy/v1/namespaces/" + ns + "/poddisruptionbudgets", "/apis/autoscaling/v2/namespaces/" + ns + "/horizontalpodautoscalers", "/api/v1/namespaces/" + ns + "/resourcequotas", "/api/v1/namespaces/" + ns + "/limitranges":
			allowed = len(q) == 1 && len(q["limit"]) == 1 && q.Get("limit") == "1"
		case "/api/v1/namespaces/" + ns + "/pods":
			allowed = g.scope.PodSelector != "" && len(q) == 2 && len(q["labelSelector"]) == 1 && q.Get("labelSelector") == g.scope.PodSelector && len(q["limit"]) == 1 && q.Get("limit") == strconv.FormatInt(PodListLimit, 10)
		case "/api/v1/namespaces/" + ns + "/services", "/apis/discovery.k8s.io/v1/namespaces/" + ns + "/endpointslices":
			allowed = len(q) == 1 && len(q["limit"]) == 1 && q.Get("limit") == strconv.FormatInt(DependencyListLimit, 10)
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

func config(path, kubeContext string) (*rest.Config, string, error) {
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
	c := raw.Contexts[kubeContext]
	if c == nil || raw.CurrentContext != kubeContext {
		return nil, "", fmt.Errorf("lab context must be %q", kubeContext)
	}
	auth := raw.AuthInfos[c.AuthInfo]
	cluster := raw.Clusters[c.Cluster]
	if auth == nil || cluster == nil || auth.Token == "" || auth.TokenFile != "" || auth.Exec != nil || auth.AuthProvider != nil || auth.Username != "" || auth.Password != "" || auth.ClientCertificate != "" || len(auth.ClientCertificateData) > 0 || auth.ClientKey != "" || len(auth.ClientKeyData) > 0 || auth.Impersonate != "" || auth.ImpersonateUID != "" || len(auth.ImpersonateGroups) > 0 || len(auth.ImpersonateUserExtra) > 0 || cluster.InsecureSkipTLSVerify {
		return nil, "", errors.New("lab requires explicit non-impersonated ServiceAccount bearer credentials and verified TLS")
	}
	cfg, err := clientcmd.NewNonInteractiveClientConfig(*raw, kubeContext, &clientcmd.ConfigOverrides{}, nil).ClientConfig()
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

// Connect establishes isolated executor/verifier clients transport-guarded
// to exactly scope (see TargetScope) -- the real, second, independent
// defense-in-depth layer on top of whatever Kubernetes RBAC the two
// ServiceAccounts are actually granted. kubeContext is the one kubeconfig
// context (within executorFile/verifierFile) this connection is explicitly
// authorized to use -- an operator-supplied value, never a fixed literal,
// so two different disposable clusters can each use their own context name.
func Connect(executorFile, verifierFile, kubeContext string, scope TargetScope) (Clients, error) {
	var clients Clients
	if len(validation.IsDNS1123Label(scope.Namespace)) != 0 {
		return clients, errors.New("target scope requires a valid namespace")
	}
	ec, eid, err := config(executorFile, kubeContext)
	if err != nil {
		return clients, err
	}
	vc, vid, err := config(verifierFile, kubeContext)
	if err != nil {
		return clients, err
	}
	if eid != vid || ec.BearerToken == vc.BearerToken {
		return clients, errors.New("executor and verifier require different identities on the same lab cluster")
	}
	for _, item := range []struct {
		cfg      *rest.Config
		executor bool
	}{{ec, true}, {vc, false}} {
		u, _ := url.Parse(item.cfg.Host)
		exec := item.executor
		item.cfg.Wrap(func(next http.RoundTripper) http.RoundTripper {
			return &guard{next: next, host: u.Host, executor: exec, scope: scope}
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

// ScopeForPlan builds the TargetScope a specific plan's own
// preflight/execute connection must be guarded to.
// ScopeForPlan builds the TargetScope for the full dry-run/revalidate/apply
// flow around one plan -- node must be the owning Policy's own Node
// (policy.Node), never a caller-supplied literal, so the guard permits the
// live Node GET that CheckEnvironment's revalidate step always performs
// (see guard.RoundTrip and CheckEnvironment). Omitting it here is the exact
// shape of a real bug found running the real lab-remediate flow end to end:
// every "dedicated kind lab node not verified" failure during preflight/
// execute traced back to this scope never carrying a Node at all.
func ScopeForPlan(plan actionplan.Plan, node string) (TargetScope, error) {
	patch, err := json.Marshal(plan.Patch)
	if err != nil {
		return TargetScope{}, err
	}
	return TargetScope{Namespace: plan.Target.Namespace, Kind: plan.Target.Kind, Name: plan.Target.Name, Patch: patch, Node: node}, nil
}
func (c Clients) VerifyIdentities(ctx context.Context, namespace string) error {
	for _, item := range []struct {
		client kubernetes.Interface
		name   string
	}{{c.Executor, executorIdentity(namespace)}, {c.Verifier, verifierIdentity(namespace)}} {
		review, err := item.client.AuthenticationV1().SelfSubjectReviews().Create(ctx, &authenticationv1.SelfSubjectReview{}, metav1.CreateOptions{})
		if err != nil || review.Status.UserInfo.Username != item.name {
			return errors.New("API server did not verify the required isolated identity")
		}
	}
	return nil
}
