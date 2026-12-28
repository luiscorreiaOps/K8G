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

// executorIdentity/verifierIdentity are the required ServiceAccount
// identities; the account names are fixed, the namespace is the policy's.
func executorIdentity(namespace string) string {
	return "system:serviceaccount:" + namespace + ":executor"
}
func verifierIdentity(namespace string) string {
	return "system:serviceaccount:" + namespace + ":verifier"
}

// TargetScope is what one Connect call's transport guard allows (see
// guard.RoundTrip). Namespace is required. Kind/Name are empty for
// environment-check or template-digest connections, which then cannot
// PATCH. Patch is nil unless the connection executes or dry-runs a plan.
type TargetScope struct {
	Namespace string
	Kind      string
	Name      string
	Patch     []byte
	// Node is the one Node a verifier connection may GET. Only the
	// "lab init" environment check and plan flows (ScopeForPlan) set it;
	// an empty Node matches no request path.
	Node string
	// PodSelector is the exact selector string (PodSelectorForMatchLabels)
	// a verifier connection may use for one Pods List. Empty matches no
	// request.
	PodSelector string
	// ScaleTargetKind/ScaleTargetName name the Deployment or StatefulSet a
	// HorizontalPodAutoscaler target scales; a verifier connection may GET
	// it. ScopeForPlan sets them only for raise-hpa-max.
	ScaleTargetKind string
	ScaleTargetName string
}

// PodListLimit is the page size of the Pods List that PodSelector enables:
// enough for a lab target's replicas, small enough for the response cap.
const PodListLimit int64 = 50

// DependencyListLimit is the page size of the Services and EndpointSlices
// List calls made by checkDependentServices.
const DependencyListLimit int64 = 50

func (s TargetScope) resourcePath() string {
	return objectPath(s.Namespace, s.Kind, s.Name)
}

// scaleTargetPath is "" unless the scale target is a Deployment or
// StatefulSet.
func (s TargetScope) scaleTargetPath() string {
	if !scalableKinds[s.ScaleTargetKind] {
		return ""
	}
	return objectPath(s.Namespace, s.ScaleTargetKind, s.ScaleTargetName)
}

func objectPath(namespace, kind, name string) string {
	if kind == "" || name == "" {
		return ""
	}
	p, ok := resourcePaths[kind]
	if !ok {
		return ""
	}
	return p[0] + "/namespaces/" + namespace + "/" + p[1] + "/" + name
}

type Clients struct {
	Executor kubernetes.Interface
	Verifier kubernetes.Interface
	Cluster  string
	// Metrics is the optional SLO query backend. Nil is only valid for a
	// target without SLOs; checkSLOs fails closed otherwise.
	Metrics SLOQuerier
	// RequireClusterGuard makes Execute refuse, before any change, unless
	// the policy's cluster guard is applied and current (see
	// VerifyClusterGuard and ClusterGuardRequired).
	RequireClusterGuard bool
}
type guard struct {
	next                              http.RoundTripper
	host                              string
	executor                          bool
	scope                             TargetScope
	calls                             atomic.Int32
	identity, dryrun, apply, rollback atomic.Bool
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

// isRollbackOf reports whether rollback is the inverse buildRollbackPatch
// writes for forward: the same object UID, a re-observed resourceVersion,
// and the forward patch's final test/replace pair with its two values
// swapped. Nothing else passes, so the guard never admits a write the plan
// did not already bound.
func isRollbackOf(forward, rollback []byte) bool {
	type op struct {
		Op    string          `json:"op"`
		Path  string          `json:"path"`
		Value json.RawMessage `json:"value"`
	}
	strict := func(raw []byte, out *[]op) bool {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if dec.Decode(out) != nil {
			return false
		}
		_, err := dec.Token()
		return err == io.EOF
	}
	var f, r []op
	if !strict(forward, &f) || !strict(rollback, &r) || len(f) < 3 || len(r) != 4 {
		return false
	}
	same := func(a, b json.RawMessage) bool {
		var x, y bytes.Buffer
		return json.Compact(&x, a) == nil && json.Compact(&y, b) == nil && bytes.Equal(x.Bytes(), y.Bytes())
	}
	test, replace := f[len(f)-2], f[len(f)-1]
	if f[0].Op != "test" || f[0].Path != "/metadata/uid" || test.Op != "test" || replace.Op != "replace" || test.Path != replace.Path {
		return false
	}
	var rv string
	if json.Unmarshal(r[1].Value, &rv) != nil || rv == "" {
		return false
	}
	return r[0].Op == "test" && r[0].Path == "/metadata/uid" && same(r[0].Value, f[0].Value) &&
		r[1].Op == "test" && r[1].Path == "/metadata/resourceVersion" &&
		r[2].Op == "test" && r[2].Path == test.Path && same(r[2].Value, replace.Value) &&
		r[3].Op == "replace" && r[3].Path == test.Path && same(r[3].Value, test.Value)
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
		// The one write after the apply is the recovery rollback, and it
		// must be the exact inverse of the plan's patch (see isRollbackOf).
		// Execute sends it only under an approval that allows rollback.
		isRollback := false
		if len(q) == 2 && len(q["dryRun"]) == 1 && q.Get("dryRun") == "All" {
			allowed = !g.dryrun.Swap(true)
		} else if len(q) == 1 {
			if !g.apply.Swap(true) {
				allowed = true
			} else if !g.rollback.Swap(true) {
				allowed, isRollback = true, true
			}
		}
		if !allowed || r.Body == nil {
			return deny()
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 65537))
		_ = r.Body.Close()
		if err != nil || (!isRollback && !bytes.Equal(raw, g.scope.Patch)) || (isRollback && !isRollbackOf(g.scope.Patch, raw)) {
			return deny()
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
	}
	if !g.executor && r.Method == http.MethodGet {
		ns := g.scope.Namespace
		switch r.URL.Path {
		case resourcePath, g.scope.scaleTargetPath(), "/api/v1/namespaces/" + ns, "/api/v1/nodes/" + g.scope.Node, vapPath + ClusterGuardName(ns), vapBindingPath + ClusterGuardName(ns):
			// For a scope without Kind/Name or a scale target, the path is
			// "" and matches no real request path.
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
		_ = resp.Body.Close()
		return nil, errors.New("lab API response exceeds 2 MiB")
	}
	if resp.Body != nil {
		resp.Body = &cappedBody{ReadCloser: resp.Body, remaining: 2 << 20}
	}
	return resp, nil
}

func config(path, kubeContext, remoteHost string) (*rest.Config, string, error) {
	content, err := readPrivateFile(path, 65536)
	if err != nil {
		return nil, "", errors.New("lab credentials must be a private regular file of at most 64 KiB: " + err.Error())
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
	if u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) && !remoteHostAllowed(u, remoteHost) {
		return nil, "", errors.New("execution restricted to a loopback lab endpoint; a remote API server must be named exactly with --allow-remote-endpoint")
	}
	if err := rest.LoadTLSFiles(cfg); err != nil {
		return nil, "", errors.New("cannot load lab TLS trust")
	}
	if len(cfg.CAData) == 0 {
		return nil, "", errors.New("explicit lab CA required")
	}
	cfg.Proxy = func(*http.Request) (*url.URL, error) { return nil, nil }
	// cfg.Timeout stays zero: client-go would add a "timeout" query
	// parameter to every request, breaking the guard's exact-query
	// allowlist. The caller's context deadline bounds each call instead.
	cfg.QPS = 10
	cfg.Burst = 20
	cfg.UserAgent = "k8g/disposable-lab-executor"
	return cfg, domain.Hash([]string{cfg.Host, string(cfg.CAData), cfg.ServerName}), nil
}

// Connect returns executor and verifier clients whose transport is guarded
// to scope, a second layer on top of the ServiceAccounts' RBAC. kubeContext
// is the operator-chosen context in executorFile/verifierFile.
func Connect(executorFile, verifierFile, kubeContext string, scope TargetScope) (Clients, error) {
	return ConnectRemote(executorFile, verifierFile, kubeContext, "", scope)
}

// ConnectRemote is Connect for a lab cluster whose API server is not on
// loopback (a managed dev cluster such as EKS, GKE or AKS). remoteHost must
// name that API server's host exactly, with or without its port; every
// other guard (private credential files, distinct non-impersonated
// ServiceAccount bearer tokens, verified TLS with an explicit CA, the
// transport scope below) still applies. An empty remoteHost is Connect.
func ConnectRemote(executorFile, verifierFile, kubeContext, remoteHost string, scope TargetScope) (Clients, error) {
	var clients Clients
	if len(validation.IsDNS1123Label(scope.Namespace)) != 0 {
		return clients, errors.New("target scope requires a valid namespace")
	}
	ec, eid, err := config(executorFile, kubeContext, remoteHost)
	if err != nil {
		return clients, err
	}
	vc, vid, err := config(verifierFile, kubeContext, remoteHost)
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

// ScopeForPlan builds the TargetScope for the dry-run, revalidate and apply
// flow of one plan. node must be the policy's Node (policy.Node), so the
// guard permits the Node GET that CheckEnvironment performs on revalidate.
func ScopeForPlan(plan actionplan.Plan, node string) (TargetScope, error) {
	patch, err := json.Marshal(plan.Patch)
	if err != nil {
		return TargetScope{}, err
	}
	scope := TargetScope{Namespace: plan.Target.Namespace, Kind: plan.Target.Kind, Name: plan.Target.Name, Patch: patch, Node: node}
	if plan.Operation == "raise-hpa-max" {
		ref := plan.Baseline.Observation.HPATargetRef
		if ref == nil || !scalableKinds[ref.Kind] || ref.Namespace != plan.Target.Namespace {
			return TargetScope{}, errors.New("raise-hpa-max plan has no Deployment or StatefulSet scale target")
		}
		scope.ScaleTargetKind, scope.ScaleTargetName = ref.Kind, ref.Name
	}
	// A memory bump that names its Pods may list exactly them, to confirm
	// that an unavailable baseline is down because of the OOM it fixes
	// (checkBaselineOrOOM). actionplan.Validate allows the field on no
	// other operation.
	if plan.Operation == "bump-memory-limit" {
		scope.PodSelector = plan.PodSelector
	}
	return scope, nil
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

// remoteHostAllowed reports whether u's host is the one remote API server
// the operator named. It compares the whole host (and port, when given) so
// a suffix or a different port never matches.
func remoteHostAllowed(u *url.URL, remoteHost string) bool {
	remoteHost = strings.ToLower(strings.TrimSpace(remoteHost))
	if remoteHost == "" || strings.ContainsAny(remoteHost, "/@?#*") {
		return false
	}
	if strings.Contains(remoteHost, ":") {
		return strings.ToLower(u.Host) == remoteHost || (u.Port() == "" && strings.ToLower(u.Hostname())+":443" == remoteHost)
	}
	return strings.ToLower(u.Hostname()) == remoteHost
}
