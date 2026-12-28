package remediation

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/actionplan"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

func fakeNext(t *testing.T, body []byte, contentLength int64) http.RoundTripper {
	t.Helper()
	return roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, ContentLength: contentLength, Body: io.NopCloser(bytes.NewReader(body)), Header: make(http.Header), Request: r}, nil
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func newRequest(t *testing.T, method, raw string, body []byte) *http.Request {
	t.Helper()
	var b io.Reader
	if body != nil {
		b = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, raw, b)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json-patch+json")
	}
	return req
}

func TestGuardDeniesWrongSchemeOrHost(t *testing.T) {
	g := &guard{next: fakeNext(t, []byte("{}"), 2), host: "127.0.0.1:6443"}
	for _, raw := range []string{"http://127.0.0.1:6443" + identityPath, "https://evil.example:6443" + identityPath} {
		if _, err := g.RoundTrip(newRequest(t, http.MethodPost, raw, nil)); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
}

func TestGuardDeniesImpersonation(t *testing.T) {
	g := &guard{next: fakeNext(t, []byte("{}"), 2), host: "127.0.0.1:6443"}
	req := newRequest(t, http.MethodPost, "https://127.0.0.1:6443"+identityPath, nil)
	req.Header.Set("Impersonate-User", "admin")
	if _, err := g.RoundTrip(req); err == nil {
		t.Fatal("impersonation header accepted")
	}
}

func TestGuardAllowsIdentityOnce(t *testing.T) {
	g := &guard{next: fakeNext(t, []byte("{}"), 2), host: "127.0.0.1:6443"}
	raw := "https://127.0.0.1:6443" + identityPath
	if _, err := g.RoundTrip(newRequest(t, http.MethodPost, raw, nil)); err != nil {
		t.Fatal(err)
	}
	if _, err := g.RoundTrip(newRequest(t, http.MethodPost, raw, nil)); err == nil {
		t.Fatal("second identity call accepted")
	}
}

func TestGuardExecutorPatchAllowlist(t *testing.T) {
	patch := []byte(`[{"op":"test"}]`)
	host := "127.0.0.1:6443"
	scope := TargetScope{Namespace: testNamespace, Kind: "Deployment", Name: testDeploymentName, Patch: patch}
	base := "https://" + host + scope.resourcePath()

	t.Run("wrong-field-manager", func(t *testing.T) {
		g := &guard{next: fakeNext(t, patch, int64(len(patch))), host: host, executor: true, scope: scope}
		req := newRequest(t, http.MethodPatch, base+"?fieldManager=other", patch)
		if _, err := g.RoundTrip(req); err == nil {
			t.Fatal("wrong fieldManager accepted")
		}
	})
	t.Run("wrong-content-type", func(t *testing.T) {
		g := &guard{next: fakeNext(t, patch, int64(len(patch))), host: host, executor: true, scope: scope}
		req := newRequest(t, http.MethodPatch, base+"?fieldManager=k8g-lab-executor", patch)
		req.Header.Set("Content-Type", "application/merge-patch+json")
		if _, err := g.RoundTrip(req); err == nil {
			t.Fatal("wrong content type accepted")
		}
	})
	t.Run("body-mismatch", func(t *testing.T) {
		g := &guard{next: fakeNext(t, patch, int64(len(patch))), host: host, executor: true, scope: scope}
		req := newRequest(t, http.MethodPatch, base+"?fieldManager=k8g-lab-executor", []byte(`[{"op":"evil"}]`))
		if _, err := g.RoundTrip(req); err == nil {
			t.Fatal("mismatched patch body accepted")
		}
	})
	t.Run("dry-run-then-apply-once-each", func(t *testing.T) {
		g := &guard{next: fakeNext(t, patch, int64(len(patch))), host: host, executor: true, scope: scope}
		dry := newRequest(t, http.MethodPatch, base+"?dryRun=All&fieldManager=k8g-lab-executor", patch)
		if _, err := g.RoundTrip(dry); err != nil {
			t.Fatalf("first dry-run denied: %v", err)
		}
		if _, err := g.RoundTrip(newRequest(t, http.MethodPatch, base+"?dryRun=All&fieldManager=k8g-lab-executor", patch)); err == nil {
			t.Fatal("second dry-run accepted")
		}
		apply := newRequest(t, http.MethodPatch, base+"?fieldManager=k8g-lab-executor", patch)
		if _, err := g.RoundTrip(apply); err != nil {
			t.Fatalf("first apply denied: %v", err)
		}
		if _, err := g.RoundTrip(newRequest(t, http.MethodPatch, base+"?fieldManager=k8g-lab-executor", patch)); err == nil {
			t.Fatal("second apply accepted")
		}
	})
	t.Run("verifier-cannot-patch", func(t *testing.T) {
		g := &guard{next: fakeNext(t, patch, int64(len(patch))), host: host, executor: false, scope: scope}
		req := newRequest(t, http.MethodPatch, base+"?fieldManager=k8g-lab-executor", patch)
		if _, err := g.RoundTrip(req); err == nil {
			t.Fatal("verifier identity allowed to patch")
		}
	})
}

func TestGuardVerifierGetAllowlist(t *testing.T) {
	host := "127.0.0.1:6443"
	scope := TargetScope{Namespace: testNamespace, Kind: "Deployment", Name: testDeploymentName, Node: "k8g-lab-control-plane"}
	g := &guard{next: fakeNext(t, []byte("{}"), 2), host: host, scope: scope}
	allowed := []string{
		"https://" + host + scope.resourcePath(),
		"https://" + host + "/api/v1/namespaces/" + testNamespace,
		"https://" + host + "/api/v1/nodes/k8g-lab-control-plane",
		"https://" + host + "/apis/policy/v1/namespaces/" + testNamespace + "/poddisruptionbudgets?limit=1",
		"https://" + host + "/apis/autoscaling/v2/namespaces/" + testNamespace + "/horizontalpodautoscalers?limit=1",
		"https://" + host + "/api/v1/namespaces/" + testNamespace + "/resourcequotas?limit=1",
		"https://" + host + "/api/v1/namespaces/" + testNamespace + "/limitranges?limit=1",
	}
	for _, raw := range allowed {
		if _, err := g.RoundTrip(newRequest(t, http.MethodGet, raw, nil)); err != nil {
			t.Fatalf("expected allow for %s: %v", raw, err)
		}
	}
	denied := []string{
		"https://" + host + "/api/v1/namespaces/" + testNamespace + "/resourcequotas",
		"https://" + host + "/api/v1/namespaces/" + testNamespace + "/resourcequotas?limit=2",
		"https://" + host + "/api/v1/pods",
		"https://" + host + scope.resourcePath() + "?watch=true",
	}
	for _, raw := range denied {
		g := &guard{next: fakeNext(t, []byte("{}"), 2), host: host, scope: scope}
		if _, err := g.RoundTrip(newRequest(t, http.MethodGet, raw, nil)); err == nil {
			t.Fatalf("expected deny for %s", raw)
		}
	}
}

func TestGuardVerifierPodListAllowlist(t *testing.T) {
	host := "127.0.0.1:6443"
	const selector = "app=demo"
	scope := TargetScope{Namespace: testNamespace, Kind: "Deployment", Name: testDeploymentName, PodSelector: selector}
	podsPath := "/api/v1/namespaces/" + testNamespace + "/pods"
	t.Run("exact-selector-and-limit-allowed", func(t *testing.T) {
		g := &guard{next: fakeNext(t, []byte("{}"), 2), host: host, scope: scope}
		raw := "https://" + host + podsPath + "?labelSelector=" + selector + "&limit=50"
		if _, err := g.RoundTrip(newRequest(t, http.MethodGet, raw, nil)); err != nil {
			t.Fatalf("expected allow: %v", err)
		}
	})
	denied := []string{
		"https://" + host + podsPath,
		"https://" + host + podsPath + "?labelSelector=" + selector,
		"https://" + host + podsPath + "?labelSelector=" + selector + "&limit=51",
		"https://" + host + podsPath + "?labelSelector=app%3Dother&limit=50",
		"https://" + host + podsPath + "?labelSelector=" + selector + "&limit=50&watch=true",
	}
	for _, raw := range denied {
		g := &guard{next: fakeNext(t, []byte("{}"), 2), host: host, scope: scope}
		if _, err := g.RoundTrip(newRequest(t, http.MethodGet, raw, nil)); err == nil {
			t.Fatalf("expected deny for %s", raw)
		}
	}
	t.Run("empty-scope-selector-never-matches", func(t *testing.T) {
		g := &guard{next: fakeNext(t, []byte("{}"), 2), host: host, scope: TargetScope{Namespace: testNamespace, Kind: "Deployment", Name: testDeploymentName}}
		raw := "https://" + host + podsPath + "?labelSelector=" + selector + "&limit=50"
		if _, err := g.RoundTrip(newRequest(t, http.MethodGet, raw, nil)); err == nil {
			t.Fatal("pod list allowed with no PodSelector configured in scope")
		}
	})
	t.Run("executor-cannot-list-pods", func(t *testing.T) {
		g := &guard{next: fakeNext(t, []byte("{}"), 2), host: host, executor: true, scope: scope}
		raw := "https://" + host + podsPath + "?labelSelector=" + selector + "&limit=50"
		if _, err := g.RoundTrip(newRequest(t, http.MethodGet, raw, nil)); err == nil {
			t.Fatal("executor identity allowed to list pods")
		}
	})
}

func TestGuardVerifierDependencyListAllowlist(t *testing.T) {
	host := "127.0.0.1:6443"
	scope := TargetScope{Namespace: testNamespace, Kind: "Deployment", Name: testDeploymentName}
	paths := map[string]string{
		"services":       "/api/v1/namespaces/" + testNamespace + "/services",
		"endpointslices": "/apis/discovery.k8s.io/v1/namespaces/" + testNamespace + "/endpointslices",
	}
	for resource, path := range paths {
		t.Run(resource+"-exact-limit-allowed", func(t *testing.T) {
			g := &guard{next: fakeNext(t, []byte("{}"), 2), host: host, scope: scope}
			raw := "https://" + host + path + "?limit=50"
			if _, err := g.RoundTrip(newRequest(t, http.MethodGet, raw, nil)); err != nil {
				t.Fatalf("expected allow: %v", err)
			}
		})
		denied := []string{
			"https://" + host + path,
			"https://" + host + path + "?limit=51",
			"https://" + host + path + "?limit=50&watch=true",
		}
		for _, raw := range denied {
			g := &guard{next: fakeNext(t, []byte("{}"), 2), host: host, scope: scope}
			if _, err := g.RoundTrip(newRequest(t, http.MethodGet, raw, nil)); err == nil {
				t.Fatalf("expected deny for %s", raw)
			}
		}
		t.Run(resource+"-executor-cannot-list", func(t *testing.T) {
			g := &guard{next: fakeNext(t, []byte("{}"), 2), host: host, executor: true, scope: scope}
			raw := "https://" + host + path + "?limit=50"
			if _, err := g.RoundTrip(newRequest(t, http.MethodGet, raw, nil)); err == nil {
				t.Fatalf("executor identity allowed to list %s", resource)
			}
		})
	}
}

func TestGuardCallBudgetExhausted(t *testing.T) {
	host := "127.0.0.1:6443"
	scope := TargetScope{Namespace: testNamespace}
	g := &guard{next: fakeNext(t, []byte("{}"), 2), host: host, scope: scope}
	raw := "https://" + host + "/api/v1/namespaces/" + testNamespace
	ok := 0
	for i := 0; i < 90; i++ {
		if _, err := g.RoundTrip(newRequest(t, http.MethodGet, raw, nil)); err == nil {
			ok++
		}
	}
	if ok > 80 {
		t.Fatalf("call budget not enforced: %d allowed", ok)
	}
}

func TestGuardResponseByteBudget(t *testing.T) {
	host := "127.0.0.1:6443"
	scope := TargetScope{Namespace: testNamespace}
	big := bytes.Repeat([]byte("a"), 3<<20)
	t.Run("content-length-rejected-upfront", func(t *testing.T) {
		g := &guard{next: fakeNext(t, big, int64(len(big))), host: host, scope: scope}
		raw := "https://" + host + "/api/v1/namespaces/" + testNamespace
		if _, err := g.RoundTrip(newRequest(t, http.MethodGet, raw, nil)); err == nil {
			t.Fatal("oversized content-length accepted")
		}
	})
	t.Run("capped-body-errors-before-full-read", func(t *testing.T) {
		g := &guard{next: fakeNext(t, big, -1), host: host, scope: scope}
		raw := "https://" + host + "/api/v1/namespaces/" + testNamespace
		resp, err := g.RoundTrip(newRequest(t, http.MethodGet, raw, nil))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		n, readErr := io.Copy(io.Discard, resp.Body)
		if readErr == nil {
			t.Fatal("unbounded body read accepted")
		}
		if n > 2<<20 {
			t.Fatalf("read past budget: %d bytes", n)
		}
	})
}

func writeKubeconfig(t *testing.T, mutate func(*clientcmdapi.Config)) string {
	t.Helper()
	cfg := clientcmdapi.NewConfig()
	cfg.Clusters["kind-k8g-lab"] = &clientcmdapi.Cluster{Server: "https://127.0.0.1:6443", CertificateAuthorityData: []byte("-----BEGIN CERTIFICATE-----\nZmFrZQ==\n-----END CERTIFICATE-----\n")}
	cfg.AuthInfos["executor"] = &clientcmdapi.AuthInfo{Token: "fake-token"}
	cfg.Contexts["kind-k8g-lab"] = &clientcmdapi.Context{Cluster: "kind-k8g-lab", AuthInfo: "executor"}
	cfg.CurrentContext = "kind-k8g-lab"
	if mutate != nil {
		mutate(cfg)
	}
	raw, err := clientcmd.Write(*cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "kubeconfig.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestConfigBaselineSucceeds(t *testing.T) {
	path := writeKubeconfig(t, nil)
	cfg, id, err := config(path, "kind-k8g-lab", "")
	if err != nil {
		t.Fatalf("baseline kubeconfig rejected: %v", err)
	}
	if cfg == nil || id == "" {
		t.Fatal("empty result")
	}
}

func TestConfigRejectsUntrustedCredentials(t *testing.T) {
	for name, mutate := range map[string]func(*clientcmdapi.Config){
		"exec-auth": func(c *clientcmdapi.Config) {
			c.AuthInfos["executor"].Exec = &clientcmdapi.ExecConfig{Command: "sh"}
		},
		"basic-auth": func(c *clientcmdapi.Config) {
			c.AuthInfos["executor"].Username = "admin"
			c.AuthInfos["executor"].Password = "secret"
		},
		"client-cert": func(c *clientcmdapi.Config) {
			c.AuthInfos["executor"].ClientCertificateData = []byte("cert")
			c.AuthInfos["executor"].ClientKeyData = []byte("key")
		},
		"impersonation": func(c *clientcmdapi.Config) {
			c.AuthInfos["executor"].Impersonate = "system:admin"
		},
		"token-file": func(c *clientcmdapi.Config) {
			c.AuthInfos["executor"].Token = ""
			c.AuthInfos["executor"].TokenFile = "/var/run/secrets/token"
		},
		"insecure-skip-verify": func(c *clientcmdapi.Config) {
			c.Clusters["kind-k8g-lab"].InsecureSkipTLSVerify = true
		},
		"wrong-context": func(c *clientcmdapi.Config) {
			c.CurrentContext = "other"
			c.Contexts["other"] = &clientcmdapi.Context{Cluster: "kind-k8g-lab", AuthInfo: "executor"}
		},
		"non-loopback-host": func(c *clientcmdapi.Config) {
			c.Clusters["kind-k8g-lab"].Server = "https://example.com:6443"
		},
		"http-scheme": func(c *clientcmdapi.Config) {
			c.Clusters["kind-k8g-lab"].Server = "http://127.0.0.1:6443"
		},
	} {
		t.Run(name, func(t *testing.T) {
			path := writeKubeconfig(t, mutate)
			if _, _, err := config(path, "kind-k8g-lab", ""); err == nil {
				t.Fatalf("%s: untrusted credential accepted", name)
			}
		})
	}
}

func TestConfigRejectsInsecureFilePermissions(t *testing.T) {
	path := writeKubeconfig(t, nil)
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := config(path, "kind-k8g-lab", ""); err == nil {
		t.Fatal("world-readable kubeconfig accepted")
	}
}

// TestConfigAcceptsOperatorChosenContextName: the kubeconfig context is a
// parameter, not the fixed "kind-k8g-lab", and naming a context that is
// not the file's current one is rejected.
func TestConfigAcceptsOperatorChosenContextName(t *testing.T) {
	const altContext = "second-lab-cluster"
	path := writeKubeconfig(t, func(c *clientcmdapi.Config) {
		c.Clusters[altContext] = c.Clusters["kind-k8g-lab"]
		delete(c.Clusters, "kind-k8g-lab")
		c.Contexts[altContext] = &clientcmdapi.Context{Cluster: altContext, AuthInfo: "executor"}
		delete(c.Contexts, "kind-k8g-lab")
		c.CurrentContext = altContext
	})
	if _, _, err := config(path, altContext, ""); err != nil {
		t.Fatalf("operator-chosen context name rejected: %v", err)
	}
	if _, _, err := config(path, "kind-k8g-lab", ""); err == nil {
		t.Fatal("the default literal context name was accepted even though it is absent from this kubeconfig")
	}
}

func TestConnectRequiresDistinctIdentities(t *testing.T) {
	path := writeKubeconfig(t, nil)
	if _, err := Connect(path, path, "kind-k8g-lab", TargetScope{Namespace: testNamespace}); err == nil {
		t.Fatal("identical executor and verifier credentials accepted")
	}
}

// TestRemoteEndpointRequiresExactOptIn: a non-loopback API server (a managed
// dev cluster) is refused by default and accepted only when the operator
// names that exact host; every other credential guard still applies.
func TestRemoteEndpointRequiresExactOptIn(t *testing.T) {
	const host = "abc123.gr7.us-east-1.eks.amazonaws.com"
	path := writeKubeconfig(t, func(c *clientcmdapi.Config) {
		c.Clusters["kind-k8g-lab"].Server = "https://" + host
	})
	if _, _, err := config(path, "kind-k8g-lab", ""); err == nil {
		t.Fatal("remote endpoint accepted without opt-in")
	}
	for _, wrong := range []string{"eks.amazonaws.com", "x" + host, host + ":6443", "https://" + host, "*"} {
		if _, _, err := config(path, "kind-k8g-lab", wrong); err == nil {
			t.Fatalf("remote endpoint accepted for non-matching opt-in %q", wrong)
		}
	}
	for _, ok := range []string{host, strings.ToUpper(host), host + ":443"} {
		if _, _, err := config(path, "kind-k8g-lab", ok); err != nil {
			t.Fatalf("exact opt-in %q rejected: %v", ok, err)
		}
	}
	insecure := writeKubeconfig(t, func(c *clientcmdapi.Config) {
		c.Clusters["kind-k8g-lab"].Server = "https://" + host
		c.Clusters["kind-k8g-lab"].InsecureSkipTLSVerify = true
	})
	if _, _, err := config(insecure, "kind-k8g-lab", host); err == nil {
		t.Fatal("opt-in must not relax TLS verification")
	}
}

// TestGuardAdmitsOnlyTheExactRollback drives the recovery write the engine
// builds (buildRollbackPatch) through the real transport guard. Engine tests
// use fake clientsets that bypass the guard, so without this the rollback
// could be refused in every real run while every engine test passes.
func TestGuardAdmitsOnlyTheExactRollback(t *testing.T) {
	host := "127.0.0.1:6443"
	for _, plan := range []actionplan.Plan{
		{Operation: "scale-up", BeforeReplicas: 1, AfterReplicas: 2},
		{Operation: "bump-cpu-limit", ContainerIndex: 1, BeforeCPULimit: "500m", AfterCPULimit: "750m"},
		{Operation: "bump-memory-limit", BeforeMemoryLimit: "256Mi", AfterMemoryLimit: "384Mi"},
		{Operation: "raise-hpa-max", BeforeMaxReplicas: 4, AfterMaxReplicas: 6},
	} {
		t.Run(plan.Operation, func(t *testing.T) {
			forward := rollbackForwardFor(t, plan)
			scope := TargetScope{Namespace: testNamespace, Kind: "Deployment", Name: testDeploymentName, Patch: forward}
			base := "https://" + host + scope.resourcePath() + "?fieldManager=k8g-lab-executor"
			good, err := buildRollbackPatch(plan, "uid-1", "42")
			if err != nil {
				t.Fatal(err)
			}
			wrongUID, _ := buildRollbackPatch(plan, "uid-2", "42")
			noRV, _ := buildRollbackPatch(plan, "uid-1", "")
			unswapped := plan
			unswapped.BeforeReplicas, unswapped.BeforeCPULimit, unswapped.BeforeMemoryLimit, unswapped.BeforeMaxReplicas = plan.AfterReplicas, plan.AfterCPULimit, plan.AfterMemoryLimit, plan.AfterMaxReplicas
			sameValue, _ := buildRollbackPatch(unswapped, "uid-1", "42")
			extra := append(bytes.TrimSuffix(good, []byte("]")), []byte(`,{"op":"remove","path":"/spec/paused"}]`)...)
			for name, body := range map[string][]byte{"other object": wrongUID, "no resourceVersion": noRV, "not the inverse": sameValue, "extra operation": extra, "forward again": forward, "trailing value": append(append([]byte{}, good...), []byte("[]")...)} {
				g := &guard{next: fakeNext(t, nil, 0), host: host, executor: true, scope: scope}
				g.apply.Store(true)
				if _, err := g.RoundTrip(newRequest(t, http.MethodPatch, base, body)); err == nil {
					t.Fatalf("%s accepted as a rollback: %s", name, body)
				}
			}
			g := &guard{next: fakeNext(t, nil, 0), host: host, executor: true, scope: scope}
			if _, err := g.RoundTrip(newRequest(t, http.MethodPatch, base, good)); err == nil {
				t.Fatal("a rollback was accepted before any apply")
			}
			g = &guard{next: fakeNext(t, nil, 0), host: host, executor: true, scope: scope}
			if _, err := g.RoundTrip(newRequest(t, http.MethodPatch, base, forward)); err != nil {
				t.Fatalf("apply denied: %v", err)
			}
			if _, err := g.RoundTrip(newRequest(t, http.MethodPatch, base, good)); err != nil {
				t.Fatalf("the engine's own rollback was denied: %v", err)
			}
			if _, err := g.RoundTrip(newRequest(t, http.MethodPatch, base, good)); err == nil {
				t.Fatal("a second rollback was accepted")
			}
		})
	}
}

func rollbackForwardFor(t *testing.T, plan actionplan.Plan) []byte {
	t.Helper()
	ref := domain.ResourceRef{UID: "uid-1", ResourceVersion: "41"}
	var ops []actionplan.PatchOperation
	value := func(v any) json.RawMessage { raw, _ := json.Marshal(v); return raw }
	path := map[string]string{"scale-up": "/spec/replicas", "bump-cpu-limit": "/spec/template/spec/containers/1/resources/limits/cpu", "bump-memory-limit": "/spec/template/spec/containers/0/resources/limits/memory", "raise-hpa-max": "/spec/maxReplicas"}[plan.Operation]
	before := map[string]any{"scale-up": plan.BeforeReplicas, "bump-cpu-limit": plan.BeforeCPULimit, "bump-memory-limit": plan.BeforeMemoryLimit, "raise-hpa-max": plan.BeforeMaxReplicas}[plan.Operation]
	after := map[string]any{"scale-up": plan.AfterReplicas, "bump-cpu-limit": plan.AfterCPULimit, "bump-memory-limit": plan.AfterMemoryLimit, "raise-hpa-max": plan.AfterMaxReplicas}[plan.Operation]
	ops = append(ops, actionplan.PatchOperation{Op: "test", Path: "/metadata/uid", Value: value(ref.UID)})
	if plan.Operation == "raise-hpa-max" {
		ops = append(ops, actionplan.PatchOperation{Op: "test", Path: "/spec/minReplicas", Value: value(1)})
	} else {
		ops = append(ops, actionplan.PatchOperation{Op: "test", Path: "/metadata/resourceVersion", Value: value(ref.ResourceVersion)})
	}
	ops = append(ops, actionplan.PatchOperation{Op: "test", Path: path, Value: value(before)}, actionplan.PatchOperation{Op: "replace", Path: path, Value: value(after)})
	raw, err := json.Marshal(ops)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
