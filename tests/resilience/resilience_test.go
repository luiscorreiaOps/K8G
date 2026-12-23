// Package resilience exercises fault boundaries through the shipped APIs.
// HTTP failures are simulated; real kind/RBAC tests remain separate suites.
package resilience

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/analyzers"
	collector "github.com/luiscorreiaOps/K8G/internal/collect/kubernetes"
	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/graph"
	"github.com/luiscorreiaOps/K8G/internal/llm/local"
	"github.com/luiscorreiaOps/K8G/internal/planner"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
)

func sample() domain.Bundle {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	ref := domain.ResourceRef{Cluster: "test", APIVersion: "v1", Kind: "Pod", Namespace: "demo", Name: "app", UID: "uid-1"}
	return domain.Bundle{SchemaVersion: domain.Version, Cluster: "test", Namespace: "demo", CollectedAt: now, Evidence: []domain.Evidence{evidence.New(domain.Observation{Ref: ref, Phase: "Running"}, now)}, Coverage: []domain.Coverage{{Resource: collector.Resources[0].String(), Namespace: "demo", Status: "complete", Objects: 1, Pages: 1}}}
}
func reject(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("fault was accepted")
	}
}
func brokenBundle(change func(*domain.Bundle)) func(*testing.T) {
	return func(t *testing.T) {
		b := sample()
		change(&b)
		for i := range b.Evidence {
			b.Evidence[i].ID = evidence.Digest(b.Evidence[i])
		}
		reject(t, evidence.Validate(b))
	}
}
func brokenJSON(raw string) func(*testing.T) {
	return func(t *testing.T) { _, err := evidence.Decode(strings.NewReader(raw)); reject(t, err) }
}
func configJSON(raw string) func(*testing.T) {
	return func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(p, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := config.Load(p)
		reject(t, err)
	}
}
func collect(t *testing.T, handler http.HandlerFunc, opts collector.Options, discovery bool) domain.Bundle {
	t.Helper()
	s := httptest.NewServer(handler)
	defer s.Close()
	cfg := &rest.Config{Host: s.URL, Timeout: 200 * time.Millisecond}
	client, err := dynamic.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	var dc *rest.Config
	if discovery {
		dc = cfg
	}
	return collector.Collect(ctx, client, dc, "test", opts)
}
func options() collector.Options {
	return collector.Options{Namespace: "demo", PageSize: 2, MaxObjects: 100}
}
func page(w http.ResponseWriter, items []any, token string) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"apiVersion": "v1", "kind": "PodList", "metadata": map[string]any{"continue": token}, "items": items})
}
func pod(name, ns string) any {
	return map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": name, "namespace": ns, "uid": name}, "status": map[string]any{"phase": "Running"}}
}
func status(w http.ResponseWriter, code int, reason string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"apiVersion": "v1", "kind": "Status", "status": "Failure", "reason": reason, "code": code})
}
func apiError(code int, reason string) func(*testing.T) {
	return func(t *testing.T) {
		b := collect(t, func(w http.ResponseWriter, r *http.Request) { status(w, code, reason) }, options(), false)
		if collector.Complete(b, "pods") || len(b.Evidence) != 0 {
			t.Fatal("failed API presented complete evidence")
		}
	}
}
func modelFault(handler http.HandlerFunc) func(*testing.T) {
	return func(t *testing.T) {
		s := httptest.NewServer(handler)
		defer s.Close()
		_, err := (local.Advisor{Endpoint: s.URL, Model: "fake", Timeout: 40 * time.Millisecond}).Choose(context.Background(), "choose", []string{"A", "B"})
		reject(t, err)
	}
}

type fakeAdvisor struct {
	value string
	err   error
	calls *int
}

func (f fakeAdvisor) Choose(context.Context, string, []string) (string, error) {
	if f.calls != nil {
		*f.calls++
	}
	return f.value, f.err
}
func finding() domain.Report {
	return domain.Report{Findings: []domain.Finding{{Analyzer: "pod.image-pull", Resource: sample().Evidence[0].Observation.Ref}}}
}
func guarded(t *testing.T, handler http.HandlerFunc) dynamic.Interface {
	t.Helper()
	s := httptest.NewTLSServer(handler)
	t.Cleanup(s.Close)
	ca := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}))
	raw := fmt.Sprintf(`{"apiVersion":"v1","kind":"Config","current-context":"lab","clusters":[{"name":"lab","cluster":{"server":%q,"certificate-authority-data":%q}}],"contexts":[{"name":"lab","context":{"cluster":"lab","user":"test"}}],"users":[{"name":"test","user":{}}]}`, s.URL, ca)
	p := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(p, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	client, _, _, err := collector.Connect(collector.Options{Kubeconfig: p, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return client
}
func mutation(verb string) func(*testing.T) {
	return func(t *testing.T) {
		var hits atomic.Int32
		client := guarded(t, func(w http.ResponseWriter, r *http.Request) { hits.Add(1); status(w, 200, "Success") })
		api := client.Resource(schema.GroupVersionResource{Version: "v1", Resource: "pods"}).Namespace("demo")
		u := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "app", "namespace": "demo"}}}
		var err error
		switch verb {
		case "POST":
			_, err = api.Create(context.Background(), u, metav1.CreateOptions{})
		case "PATCH":
			_, err = api.Patch(context.Background(), "app", types.MergePatchType, []byte(`{"metadata":{"labels":{"x":"y"}}}`), metav1.PatchOptions{})
		case "DELETE":
			err = api.Delete(context.Background(), "app", metav1.DeleteOptions{})
		case "PUT":
			_, err = api.Update(context.Background(), u, metav1.UpdateOptions{})
		}
		reject(t, err)
		if !strings.Contains(err.Error(), "read-only transport") || hits.Load() != 0 {
			t.Fatalf("write escaped transport: %v, hits=%d", err, hits.Load())
		}
	}
}

func TestResilience(t *testing.T) {
	cases := []struct {
		name string
		run  func(*testing.T)
	}{
		{"R01_truncated_bundle", brokenJSON(`{"schemaVersion":`)},
		{"R02_duplicate_root_key", brokenJSON(`{"cluster":"one","cluster":"two"}`)},
		{"R03_duplicate_nested_key", brokenJSON(`{"x":{"a":1,"a":2}}`)},
		{"R04_trailing_document", brokenJSON(`{} {}`)},
		{"R05_unknown_contract_field", func(t *testing.T) {
			raw, _ := json.Marshal(sample())
			raw = append(raw[:len(raw)-1], []byte(`,"unexpected":true}`)...)
			_, err := evidence.Decode(bytes.NewReader(raw))
			reject(t, err)
		}},
		{"R06_oversized_bundle", func(t *testing.T) {
			_, err := evidence.Decode(strings.NewReader(strings.Repeat("x", evidence.MaxBundleBytes+1)))
			reject(t, err)
		}},
		{"R07_evidence_hash_tamper", func(t *testing.T) {
			b := sample()
			b.Evidence[0].Observation.Phase = "tampered"
			reject(t, evidence.Validate(b))
		}},
		{"R08_cross_cluster_evidence", brokenBundle(func(b *domain.Bundle) { b.Evidence[0].Observation.Ref.Cluster = "other" })},
		{"R09_cross_namespace_evidence", brokenBundle(func(b *domain.Bundle) { b.Evidence[0].Observation.Ref.Namespace = "other" })},
		{"R10_cross_cluster_owner", brokenBundle(func(b *domain.Bundle) {
			b.Evidence[0].Observation.Owners = []domain.ResourceRef{{Cluster: "other", Namespace: "demo", Kind: "Deployment", Name: "owner"}}
		})},
		{"R11_cross_namespace_event", brokenBundle(func(b *domain.Bundle) {
			b.Evidence[0].Observation.Regarding = &domain.ResourceRef{Cluster: "test", Namespace: "other", Kind: "Pod", Name: "app"}
		})},
		{"R12_duplicate_evidence", brokenBundle(func(b *domain.Bundle) { b.Evidence = append(b.Evidence, b.Evidence[0]) })},
		{"R13_unknown_coverage_status", brokenBundle(func(b *domain.Bundle) { b.Coverage[0].Status = "healthy" })},
		{"R14_negative_coverage_count", brokenBundle(func(b *domain.Bundle) { b.Coverage[0].Objects = -1 })},
		{"R15_missing_observation_timestamp", brokenBundle(func(b *domain.Bundle) { b.Evidence[0].ObservedAt = time.Time{} })},
		{"R16_complete_with_continuation", brokenBundle(func(b *domain.Bundle) { b.Coverage[0].ContinuationRemaining = true })},
		{"R17_conflicting_duplicate_coverage", brokenBundle(func(b *domain.Bundle) { c := b.Coverage[0]; c.Status = "partial"; b.Coverage = append(b.Coverage, c) })},
		{"R18_missing_resource_api_version", brokenBundle(func(b *domain.Bundle) { b.Evidence[0].Observation.Ref.APIVersion = "" })},
		{"R19_export_never_overwrites", func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "bundle")
			if err := evidence.Save(p, sample()); err != nil {
				t.Fatal(err)
			}
			before, _ := os.ReadFile(p)
			reject(t, evidence.Save(p, sample()))
			after, _ := os.ReadFile(p)
			if !bytes.Equal(before, after) {
				t.Fatal("existing export modified")
			}
		}},
		{"R20_symlink_import_rejected", func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, "bundle")
			if err := evidence.Save(p, sample()); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(dir, "link")
			if err := os.Symlink(p, link); err != nil {
				t.Fatal(err)
			}
			_, err := evidence.Load(link)
			reject(t, err)
		}},
		{"R21_directory_import_rejected", func(t *testing.T) { _, err := evidence.Load(t.TempDir()); reject(t, err) }},
		{"R22_export_private_permissions", func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "bundle")
			if err := evidence.Save(p, sample()); err != nil {
				t.Fatal(err)
			}
			st, err := os.Stat(p)
			if err != nil || st.Mode().Perm() != 0600 {
				t.Fatal("export permissions not 0600")
			}
		}},
		{"R23_terminal_control_injection", func(t *testing.T) {
			s := evidence.Safe("name\x1b[2J\n\u202e")
			if strings.ContainsAny(s, "\x1b\n\u202e") {
				t.Fatal("unsafe terminal control")
			}
		}},
		{"R24_unicode_payload_bound", func(t *testing.T) {
			s := evidence.Safe(strings.Repeat("界", 1000))
			if len([]rune(s)) > 259 || !strings.HasSuffix(s, "...") {
				t.Fatal("unbounded Unicode rendering")
			}
		}},
		{"R25_secret_fields_minimized", func(t *testing.T) {
			u := unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "app", "namespace": "demo", "annotations": map[string]any{"token": "secret-canary"}}, "spec": map[string]any{"containers": []any{map[string]any{"name": "app", "env": []any{map[string]any{"name": "PASSWORD", "value": "secret-canary"}}}}}}}
			raw, _ := json.Marshal(collector.Normalize(u, "test"))
			if bytes.Contains(raw, []byte("secret-canary")) {
				t.Fatal("sensitive data leaked")
			}
		}},
		{"R26_unknown_config_field", configJSON(`{"writeAllowed":true}`)},
		{"R27_duplicate_config_field", configJSON(`{"llm":"off","llm":"choice"}`)},
		{"R28_oversized_config", configJSON(strings.Repeat(" ", 65537))},
		{"R29_namespace_traversal", configJSON(`{"namespace":"../production"}`)},
		{"R30_zero_deadline", configJSON(`{"timeout":"0s"}`)},
		{"R31_unbounded_deadline", configJSON(`{"timeout":"999h"}`)},
		{"R32_zero_page_size", configJSON(`{"pageSize":0}`)},
		{"R33_zero_object_budget", configJSON(`{"maxObjects":0}`)},
		{"R34_unsupported_model_mode", configJSON(`{"llm":"tools"}`)},
		{"R35_api_forbidden", apiError(403, "Forbidden")},
		{"R36_api_unauthenticated", apiError(401, "Unauthorized")},
		{"R37_api_resource_missing", apiError(404, "NotFound")},
		{"R38_api_rate_limited", apiError(429, "TooManyRequests")},
		{"R39_api_unavailable", apiError(503, "ServiceUnavailable")},
		{"R40_api_deadline", func(t *testing.T) {
			start := time.Now()
			b := collect(t, func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }, options(), false)
			if time.Since(start) > 2*time.Second || collector.Complete(b, "pods") {
				t.Fatal("deadline not honored")
			}
		}},
		{"R41_expired_continuation", apiError(410, "Expired")},
		{"R42_repeated_page_token", func(t *testing.T) {
			b := collect(t, func(w http.ResponseWriter, r *http.Request) { page(w, []any{}, "same") }, options(), false)
			if collector.Complete(b, "pods") || b.Coverage[0].Pages != 2 {
				t.Fatal("pagination loop did not stop")
			}
		}},
		{"R43_failure_after_first_page", func(t *testing.T) {
			b := collect(t, func(w http.ResponseWriter, r *http.Request) {
				if !strings.HasSuffix(r.URL.Path, "/pods") {
					page(w, []any{}, "")
					return
				}
				if r.URL.Query().Get("continue") == "" {
					page(w, []any{pod("first", "demo")}, "next")
				} else {
					status(w, 403, "Forbidden")
				}
			}, options(), false)
			if len(b.Evidence) != 1 || collector.Complete(b, "pods") {
				t.Fatal("lost evidence or false completeness after failure")
			}
		}},
		{"R44_api_cross_scope_payload", func(t *testing.T) {
			b := collect(t, func(w http.ResponseWriter, r *http.Request) { page(w, []any{pod("foreign", "other")}, "") }, options(), false)
			if len(b.Evidence) != 0 || collector.Complete(b, "pods") {
				t.Fatal("cross-scope API payload accepted")
			}
		}},
		{"R45_duplicate_page_object", func(t *testing.T) {
			b := collect(t, func(w http.ResponseWriter, r *http.Request) {
				if !strings.HasSuffix(r.URL.Path, "/pods") {
					page(w, []any{}, "")
					return
				}
				token := ""
				if r.URL.Query().Get("continue") == "" {
					token = "next"
				}
				page(w, []any{pod("same", "demo")}, token)
			}, options(), false)
			if len(b.Evidence) != 1 || !collector.Complete(b, "pods") {
				t.Fatal("duplicate object not deduplicated")
			}
		}},
		{"R46_global_object_budget", func(t *testing.T) {
			o := options()
			o.MaxObjects = 1
			b := collect(t, func(w http.ResponseWriter, r *http.Request) {
				page(w, []any{pod("one", "demo"), pod("two", "demo")}, "")
			}, o, false)
			if len(b.Evidence) != 1 || collector.Complete(b, "pods") {
				t.Fatal("object budget ignored")
			}
		}},
		{"R47_cancel_before_collection", func(t *testing.T) {
			var calls atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
			defer s.Close()
			client, _ := dynamic.NewForConfig(&rest.Config{Host: s.URL})
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			b := collector.Collect(ctx, client, nil, "test", options())
			if calls.Load() != 0 || len(b.Evidence) != 0 || collector.Complete(b, "pods") {
				t.Fatal("cancelled collection performed requests")
			}
		}},
		{"R48_discovery_missing_resource", func(t *testing.T) {
			b := collect(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, `{"apiVersion":"v1","kind":"APIResourceList","groupVersion":"v1","resources":[]}`)
			}, options(), true)
			if collector.Complete(b, "pods") || b.Coverage[0].Status != "unavailable" {
				t.Fatal("undiscovered resource reported complete")
			}
		}},
		{"R49_discovery_denied", func(t *testing.T) {
			b := collect(t, func(w http.ResponseWriter, r *http.Request) {
				if !strings.Contains(r.URL.Path, "/namespaces/") {
					status(w, 403, "Forbidden")
					return
				}
				page(w, []any{}, "")
			}, options(), true)
			pods := domain.Coverage{}
			for _, c := range b.Coverage {
				if c.Resource == "/v1, Resource=pods" {
					pods = c
				}
			}
			if collector.Complete(b, "pods") || !strings.HasPrefix(pods.Reason, "discovery-") {
				t.Fatal("discovery denial hidden")
			}
		}},
		{"R50_malformed_api_json", func(t *testing.T) {
			b := collect(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, `{"items":`)
			}, options(), false)
			if collector.Complete(b, "pods") {
				t.Fatal("malformed response accepted")
			}
		}},
		{"R51_large_api_response_denied", func(t *testing.T) {
			client := guarded(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Length", "20000000")
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, `{}`)
			})
			_, err := client.Resource(collector.Resources[0]).Namespace("demo").List(context.Background(), metav1.ListOptions{})
			reject(t, err)
		}},
		{"R52_create_blocked", mutation("POST")},
		{"R53_patch_blocked", mutation("PATCH")},
		{"R54_delete_blocked", mutation("DELETE")},
		{"R55_update_blocked", mutation("PUT")},
		{"R56_model_malformed_json", modelFault(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{`) })},
		{"R57_model_ambiguous_choice", modelFault(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `{"choices":[{"message":{"content":"A B"}}]}`)
		})},
		{"R58_model_command_injection", modelFault(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `{"choices":[{"message":{"content":"A; delete namespace production"}}]}`)
		})},
		{"R59_model_timeout", func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				select {
				case <-r.Context().Done():
				case <-time.After(500 * time.Millisecond):
				}
			}))
			defer server.Close()
			start := time.Now()
			_, err := (local.Advisor{Endpoint: server.URL, Model: "fake", Timeout: 40 * time.Millisecond}).Choose(context.Background(), "choose", []string{"A", "B"})
			reject(t, err)
			if time.Since(start) > 300*time.Millisecond {
				t.Fatal("model timeout exceeded deadline tolerance")
			}
		}},
		{"R60_model_cancelled_context", func(t *testing.T) {
			var calls atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
			defer s.Close()
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			_, err := (local.Advisor{Endpoint: s.URL, Model: "fake"}).Choose(ctx, "choose", []string{"A", "B"})
			reject(t, err)
			if calls.Load() != 0 {
				t.Fatal("cancelled model request was sent")
			}
		}},
		{"R61_model_oversized_payload", modelFault(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, strings.Repeat("x", 8193)) })},
		{"R62_model_redirect_denied", func(t *testing.T) {
			var hits atomic.Int32
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
			defer target.Close()
			modelFault(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, http.StatusFound) })(t)
			if hits.Load() != 0 {
				t.Fatal("redirect target contacted")
			}
		}},
		{"R63_remote_model_endpoint_denied", func(t *testing.T) {
			_, err := (local.Advisor{Endpoint: "http://198.51.100.1", Model: "fake"}).Choose(context.Background(), "choose", []string{"A", "B"})
			reject(t, err)
		}},
		{"R64_model_userinfo_denied", func(t *testing.T) {
			_, err := (local.Advisor{Endpoint: "http://user:password@127.0.0.1", Model: "fake"}).Choose(context.Background(), "choose", []string{"A", "B"})
			reject(t, err)
			if strings.Contains(err.Error(), "password") {
				t.Fatal("userinfo leaked")
			}
		}},
		{"R65_model_empty_choices", modelFault(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"choices":[]}`) })},
		{"R66_model_service_failure", modelFault(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) })},
		{"R67_model_no_unbounded_retries", func(t *testing.T) {
			var calls atomic.Int32
			modelFault(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(503) })(t)
			if calls.Load() != 1 {
				t.Fatal("unexpected automatic retries")
			}
		}},
		{"R68_model_off_zero_calls", func(t *testing.T) {
			r := planner.Run(context.Background(), sample(), finding(), nil)
			if r.Mode != "off" || r.Calls != 0 || r.DecisionSource != "deterministic" {
				t.Fatal("off path used advisor")
			}
		}},
		{"R69_invalid_advisor_fallback", func(t *testing.T) {
			r := planner.Run(context.Background(), sample(), finding(), fakeAdvisor{value: "DELETE"})
			if r.Selection != "A" || r.DecisionSource != "deterministic" || r.FallbackReason == "" {
				t.Fatal("unsafe choice escaped planner")
			}
		}},
		{"R70_advisor_failure_preserves_evidence", func(t *testing.T) {
			b := sample()
			before, _ := json.Marshal(b)
			r := planner.Run(context.Background(), b, finding(), fakeAdvisor{err: errors.New("offline")})
			after, _ := json.Marshal(b)
			if !bytes.Equal(before, after) || r.DecisionSource != "deterministic" {
				t.Fatal("advisor failure lost evidence")
			}
		}},
		{"R71_no_findings_no_model_call", func(t *testing.T) {
			calls := 0
			r := planner.Run(context.Background(), sample(), domain.Report{}, fakeAdvisor{value: "B", calls: &calls})
			if calls != 0 || len(r.Steps) != 0 {
				t.Fatal("unnecessary model call")
			}
		}},
		{"R72_planner_registered_read_only_step", func(t *testing.T) {
			r := planner.Run(context.Background(), sample(), finding(), fakeAdvisor{value: "B"})
			if len(r.Steps) != 1 || !r.Steps[0].ReadOnly || r.Steps[0].ID != "inspect-workload-status" {
				t.Fatal("step escaped allowlist")
			}
		}},
		{"R73_graph_namespace_isolation", func(t *testing.T) {
			b := sample()
			p := b.Evidence[0]
			p.Observation.Labels = map[string]string{"app": "x"}
			p.Observation.Ref.Namespace = "other"
			s := p
			s.Observation.Ref = domain.ResourceRef{Cluster: "test", APIVersion: "v1", Kind: "Service", Namespace: "demo", Name: "svc"}
			s.Observation.Selector = map[string]string{"app": "x"}
			b.Evidence = []domain.Evidence{p, s}
			g := graph.Build(b)
			for _, e := range g.Edges {
				if e.Relation == "selects" {
					t.Fatal("cross-namespace selector")
				}
			}
		}},
		{"R74_healthy_control_no_false_incident", func(t *testing.T) {
			if len(analyzers.Analyze(sample()).Findings) != 0 {
				t.Fatal("healthy Pod flagged")
			}
		}},
		{"R75_missing_endpoints_not_false_absence", func(t *testing.T) {
			b := sample()
			b.Evidence[0].Observation.Ref.Kind = "Service"
			b.Evidence[0].Observation.Selector = map[string]string{"app": "x"}
			for _, f := range analyzers.Analyze(b).Findings {
				if f.Analyzer == "service.no-endpoints" {
					t.Fatal("missing endpoint permission interpreted as absence")
				}
			}
		}},
		{"R76_resource_recreation_isolation", func(t *testing.T) {
			a := sample().Evidence[0].Observation.Ref
			b := a
			b.UID = "new-uid"
			if a.Key() == b.Key() {
				t.Fatal("same name merged recreated objects")
			}
		}},
		{"R77_read_allowed_through_guard", func(t *testing.T) {
			client := guarded(t, func(w http.ResponseWriter, r *http.Request) { page(w, []any{pod("app", "demo")}, "") })
			list, err := client.Resource(collector.Resources[0]).Namespace("demo").List(context.Background(), metav1.ListOptions{})
			if err != nil || len(list.Items) != 1 {
				t.Fatal("read-only guard blocked legitimate read", err)
			}
		}},
	}
	if len(cases) < 50 {
		t.Fatal("resilience suite requires at least 50 independent cases")
	}
	for _, test := range cases {
		t.Run(test.name, test.run)
	}
}
