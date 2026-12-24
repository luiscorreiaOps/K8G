package localapi

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/observability/loki"
)

func freshBundle(t *testing.T, now time.Time) domain.Bundle {
	t.Helper()
	b, err := evidence.Load("../../testdata/replay.json")
	if err != nil {
		t.Fatal(err)
	}
	b.CollectedAt = now
	for i := range b.Evidence {
		b.Evidence[i].ObservedAt = now
		b.Evidence[i].IngestedAt = now
		b.Evidence[i].ID = evidence.Digest(b.Evidence[i])
	}
	return b
}

func testToken(t *testing.T) string {
	t.Helper()
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i)
	}
	return hex.EncodeToString(raw)
}

func newTestHandler(t *testing.T, collect func(context.Context) (domain.Bundle, error)) (*Handler, string) {
	t.Helper()
	token := testToken(t)
	if collect == nil {
		collect = func(context.Context) (domain.Bundle, error) { return freshBundle(t, time.Now().UTC()), nil }
	}
	h, err := New(Options{Token: token, Timeout: 5 * time.Second, Version: "test", Collect: collect})
	if err != nil {
		t.Fatal(err)
	}
	return h, token
}

func do(t *testing.T, srv *httptest.Server, method, path, token, body string) *http.Response {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, srv.URL+path, r)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func decodeBody(t *testing.T, resp *http.Response) map[string]any {
	t.Helper()
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("invalid JSON body %q: %v", raw, err)
	}
	return out
}

func TestAuthenticationRequired(t *testing.T) {
	h, token := newTestHandler(t, nil)
	srv := httptest.NewServer(h)
	defer srv.Close()

	if resp := do(t, srv, http.MethodGet, "/healthz", "", ""); resp.StatusCode != 401 {
		t.Fatalf("missing auth: got %d", resp.StatusCode)
	}
	if resp := do(t, srv, http.MethodGet, "/healthz", "wrong-token", ""); resp.StatusCode != 401 {
		t.Fatalf("wrong auth: got %d", resp.StatusCode)
	}
	if resp := do(t, srv, http.MethodGet, "/healthz", token, ""); resp.StatusCode != 200 {
		t.Fatalf("correct auth: got %d", resp.StatusCode)
	}
}

func TestOriginRejected(t *testing.T) {
	h, token := newTestHandler(t, nil)
	srv := httptest.NewServer(h)
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/healthz", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Origin", "https://evil.example")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 403 {
		t.Fatalf("browser origin should be rejected: got %d", resp.StatusCode)
	}
}

func TestQueryParametersRejected(t *testing.T) {
	h, token := newTestHandler(t, nil)
	srv := httptest.NewServer(h)
	defer srv.Close()
	if resp := do(t, srv, http.MethodGet, "/healthz?x=1", token, ""); resp.StatusCode != 400 {
		t.Fatalf("got %d", resp.StatusCode)
	}
}

func TestUnknownRouteAndWrongMethod(t *testing.T) {
	h, token := newTestHandler(t, nil)
	srv := httptest.NewServer(h)
	defer srv.Close()
	if resp := do(t, srv, http.MethodGet, "/v1/unknown", token, ""); resp.StatusCode != 404 {
		t.Fatalf("unknown route: got %d", resp.StatusCode)
	}
	if resp := do(t, srv, http.MethodPost, "/healthz", token, ""); resp.StatusCode != 405 {
		t.Fatalf("wrong method: got %d", resp.StatusCode)
	}
}

func TestNoExecutionOrApprovalRoutesExist(t *testing.T) {
	h, token := newTestHandler(t, nil)
	srv := httptest.NewServer(h)
	defer srv.Close()
	for _, path := range []string{"/v1/execute", "/v1/approve", "/v1/apply", "/v1/remediate", "/lab-remediate/execute"} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			resp := do(t, srv, method, path, token, "{}")
			if resp.StatusCode != 404 {
				t.Fatalf("%s %s unexpectedly reachable: %d", method, path, resp.StatusCode)
			}
		}
	}
}

func TestCapabilitiesDeclareReadOnlyNoExecution(t *testing.T) {
	h, token := newTestHandler(t, nil)
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp := do(t, srv, http.MethodGet, "/v1/capabilities", token, "")
	if resp.StatusCode != 200 {
		t.Fatalf("got %d", resp.StatusCode)
	}
	body := decodeBody(t, resp)
	if body["readOnly"] != true || body["execution"] != false || body["model"] != "off" {
		t.Fatalf("unexpected capabilities: %#v", body)
	}
	routes, ok := body["routes"].([]any)
	if !ok {
		t.Fatal("routes missing")
	}
	for _, r := range routes {
		s := r.(string)
		if strings.Contains(strings.ToLower(s), "execute") || strings.Contains(strings.ToLower(s), "approve") {
			t.Fatalf("capabilities advertised an execution route: %s", s)
		}
	}
}

func TestScanAndIncidents(t *testing.T) {
	h, token := newTestHandler(t, nil)
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp := do(t, srv, http.MethodGet, "/v1/scan", token, "")
	if resp.StatusCode != 200 {
		t.Fatalf("scan: got %d", resp.StatusCode)
	}
	body := decodeBody(t, resp)
	if _, ok := body["findings"]; !ok {
		t.Fatal("scan report missing findings")
	}

	resp = do(t, srv, http.MethodGet, "/v1/incidents", token, "")
	if resp.StatusCode != 200 {
		t.Fatalf("incidents: got %d", resp.StatusCode)
	}
	body = decodeBody(t, resp)
	if _, ok := body["incidents"]; !ok {
		t.Fatal("incidents report missing incidents")
	}
}

// freshRequest spins up a new handler/server per call: the rate limiter (burst
// 2 per handler) would otherwise make later calls in a sequence flake with 429.
func freshRequest(t *testing.T, method, path, body string) *http.Response {
	t.Helper()
	h, token := newTestHandler(t, nil)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return do(t, srv, method, path, token, body)
}

func TestInvestigateHappyPathAndNegatives(t *testing.T) {
	resp := freshRequest(t, http.MethodPost, "/v1/investigate", `{"target":"deployment/checkout","maxSteps":1}`)
	if resp.StatusCode != 200 {
		t.Fatalf("got %d", resp.StatusCode)
	}
	body := decodeBody(t, resp)
	if body["investigation"] == nil {
		t.Fatal("expected investigation in response")
	}

	for name, payload := range map[string]string{
		"bad-maxsteps":    `{"target":"deployment/checkout","maxSteps":3}`,
		"zero-maxsteps":   `{"target":"deployment/checkout","maxSteps":0}`,
		"unknown-field":   `{"target":"deployment/checkout","evil":true}`,
		"missing-target":  `{"maxSteps":1}`,
		"bad-target-form": `{"target":"checkout"}`,
	} {
		t.Run(name, func(t *testing.T) {
			resp := freshRequest(t, http.MethodPost, "/v1/investigate", payload)
			if resp.StatusCode != 400 {
				t.Fatalf("%s: got %d", name, resp.StatusCode)
			}
		})
	}
	resp = freshRequest(t, http.MethodPost, "/v1/investigate", `{"target":"deployment/does-not-exist","maxSteps":1}`)
	if resp.StatusCode != 422 {
		t.Fatalf("unobserved target: got %d", resp.StatusCode)
	}
}

type fakeAdvisor struct {
	calls int
	value string
	err   error
}

func (f *fakeAdvisor) Choose(context.Context, string, []string) (string, error) {
	f.calls++
	return f.value, f.err
}

func TestAdvisorIsConsultedWhenConfiguredAndCapabilitiesReflectIt(t *testing.T) {
	advisor := &fakeAdvisor{value: "A"}
	h, err := New(Options{Token: testToken(t), Timeout: 5 * time.Second, Version: "test", Collect: func(context.Context) (domain.Bundle, error) { return freshBundle(t, time.Now().UTC()), nil }, Advisor: advisor})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp := do(t, srv, http.MethodGet, "/v1/capabilities", h.options.Token, "")
	if body := decodeBody(t, resp); body["model"] != "choice" {
		t.Fatalf("expected capabilities to report model=choice once an Advisor is configured, got %#v", body)
	}
	resp = do(t, srv, http.MethodPost, "/v1/investigate", h.options.Token, `{"target":"pod/crash","maxSteps":2}`)
	if resp.StatusCode != 200 {
		t.Fatalf("got %d", resp.StatusCode)
	}
	body := decodeBody(t, resp)
	inv, _ := body["investigation"].(map[string]any)
	if inv["mode"] != "choice" || inv["decisionSource"] != "local-model-advisory" || advisor.calls != 1 {
		t.Fatalf("expected the configured Advisor to actually be consulted, got investigation=%#v calls=%d", inv, advisor.calls)
	}
}

func TestAdaptiveRequestRunsRunAdaptiveWithNoOperatorConfiguration(t *testing.T) {
	h, token := newTestHandler(t, nil)
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp := do(t, srv, http.MethodGet, "/v1/capabilities", token, "")
	body := decodeBody(t, resp)
	if body["adaptive"] != true {
		t.Fatalf("expected capabilities to always report adaptive=true (needs no operator config), got %#v", body)
	}
	if probes, _ := body["externalProbes"].([]any); len(probes) != 0 {
		t.Fatalf("expected no externalProbes with nothing configured, got %#v", probes)
	}
	if body["incidentStore"] != false {
		t.Fatalf("expected incidentStore=false with nothing configured, got %#v", body)
	}
	resp = do(t, srv, http.MethodPost, "/v1/investigate", token, `{"target":"pod/crash","maxSteps":2,"adaptive":true}`)
	if resp.StatusCode != 200 {
		t.Fatalf("got %d", resp.StatusCode)
	}
	inv, _ := decodeBody(t, resp)["investigation"].(map[string]any)
	if inv["blastRadius"] == nil {
		t.Fatalf("expected adaptive-only BlastRadius to be set, got %#v", inv)
	}
	hyps, _ := inv["hypotheses"].([]any)
	if len(hyps) == 0 {
		t.Fatal("expected at least one hypothesis")
	}
	first, _ := hyps[0].(map[string]any)
	if first["confidence"] == nil {
		t.Fatalf("expected adaptive-only Confidence/Role set on the leading hypothesis, got %#v", first)
	}
}

func TestNonAdaptiveRequestStillBehavesExactlyLikeBefore(t *testing.T) {
	h, token := newTestHandler(t, nil)
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp := do(t, srv, http.MethodPost, "/v1/investigate", token, `{"target":"pod/crash","maxSteps":2}`)
	inv, _ := decodeBody(t, resp)["investigation"].(map[string]any)
	if inv["blastRadius"] != nil {
		t.Fatalf("expected no BlastRadius without {\"adaptive\":true}, got %#v", inv)
	}
	hyps, _ := inv["hypotheses"].([]any)
	if len(hyps) > 0 {
		if first, _ := hyps[0].(map[string]any); first["confidence"] != nil {
			t.Fatalf("expected no Confidence/Role without {\"adaptive\":true}, got %#v", first)
		}
	}
}

func TestAdaptiveWithConfiguredExternalProbesFoldsThemIntoTheResponse(t *testing.T) {
	lokiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"streams","result":[{"stream":{"namespace":"demo"},"values":[["1700000000000000000","boom"]]}]}}`))
	}))
	defer lokiSrv.Close()
	lokiClient, err := loki.New(lokiSrv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(Options{Token: testToken(t), Timeout: 5 * time.Second, Version: "test", Collect: func(context.Context) (domain.Bundle, error) { return freshBundle(t, time.Now().UTC()), nil }, LokiClient: lokiClient})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp := do(t, srv, http.MethodGet, "/v1/capabilities", h.options.Token, "")
	body := decodeBody(t, resp)
	probes, _ := body["externalProbes"].([]any)
	if len(probes) != 1 || probes[0] != "logs" {
		t.Fatalf("expected capabilities to disclose the configured logs probe, got %#v", probes)
	}
	resp = do(t, srv, http.MethodPost, "/v1/investigate", h.options.Token, `{"target":"pod/crash","maxSteps":2,"adaptive":true}`)
	if resp.StatusCode != 200 {
		t.Fatalf("got %d", resp.StatusCode)
	}
	inv, _ := decodeBody(t, resp)["investigation"].(map[string]any)
	external, _ := inv["externalProbes"].([]any)
	if len(external) != 1 {
		t.Fatalf("expected the configured Loki probe folded into the response, got %#v", inv)
	}
	entry, _ := external[0].(map[string]any)
	if entry["probe"] != "logs" || entry["lines"] == nil {
		t.Fatalf("expected a real logs probe result, got %#v", entry)
	}
}

func TestAdaptiveWithConfiguredIncidentStoreDisclosesPriorKnowledgeField(t *testing.T) {
	store, err := incidentstore.Open(filepath.Join(t.TempDir(), "incidents.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	h, err := New(Options{Token: testToken(t), Timeout: 5 * time.Second, Version: "test", Collect: func(context.Context) (domain.Bundle, error) { return freshBundle(t, time.Now().UTC()), nil }, IncidentStore: store, MaxPriorIncidentAge: time.Hour, ConcurrentIncidentWindow: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp := do(t, srv, http.MethodGet, "/v1/capabilities", h.options.Token, "")
	if body := decodeBody(t, resp); body["incidentStore"] != true {
		t.Fatalf("expected capabilities to disclose the configured incident store, got %#v", body)
	}
	resp = do(t, srv, http.MethodPost, "/v1/investigate", h.options.Token, `{"target":"pod/crash","maxSteps":2,"adaptive":true}`)
	if resp.StatusCode != 200 {
		t.Fatalf("got %d", resp.StatusCode)
	}
	inv, _ := decodeBody(t, resp)["investigation"].(map[string]any)
	if _, ok := inv["priorKnowledge"]; ok && inv["priorKnowledge"] != nil {
		t.Fatalf("expected no prior knowledge for a never-before-seen fingerprint in a fresh store, got %#v", inv["priorKnowledge"])
	}
}

func TestAdaptiveWithoutOperatorConfigurationNeverRunsExternalProbes(t *testing.T) {
	h, token := newTestHandler(t, nil)
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp := do(t, srv, http.MethodPost, "/v1/investigate", token, `{"target":"pod/crash","maxSteps":2,"adaptive":true}`)
	inv, _ := decodeBody(t, resp)["investigation"].(map[string]any)
	if inv["externalProbes"] != nil {
		t.Fatalf("expected no externalProbes with nothing configured at startup, got %#v", inv)
	}
}

func TestNilAdvisorPreservesDeterministicOnlyBehavior(t *testing.T) {
	h, token := newTestHandler(t, nil)
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp := do(t, srv, http.MethodGet, "/v1/capabilities", token, "")
	if body := decodeBody(t, resp); body["model"] != "off" {
		t.Fatalf("expected model=off with no Advisor configured, got %#v", body)
	}
	resp = do(t, srv, http.MethodPost, "/v1/investigate", token, `{"target":"pod/crash","maxSteps":2}`)
	body := decodeBody(t, resp)
	inv, _ := body["investigation"].(map[string]any)
	if inv["mode"] != "off" || inv["decisionSource"] != "deterministic" {
		t.Fatalf("expected a deterministic-only investigation with no Advisor configured, got %#v", inv)
	}
}

func TestPlanHappyPathAndNegatives(t *testing.T) {
	resp := freshRequest(t, http.MethodPost, "/v1/plan", `{"target":"deployment/checkout","replicas":3}`)
	if resp.StatusCode != 200 {
		t.Fatalf("got %d", resp.StatusCode)
	}
	body := decodeBody(t, resp)
	if body["execution"] != "not-authorized" || body["dryRun"] != "not-performed" {
		t.Fatalf("plan unexpectedly claims authorization: %#v", body)
	}

	for name, payload := range map[string]string{
		"replicas-too-low":  `{"target":"deployment/checkout","replicas":1}`,
		"replicas-too-high": `{"target":"deployment/checkout","replicas":11}`,
		"non-deployment":    `{"target":"pod/checkout","replicas":3}`,
	} {
		t.Run(name, func(t *testing.T) {
			resp := freshRequest(t, http.MethodPost, "/v1/plan", payload)
			if resp.StatusCode != 400 {
				t.Fatalf("%s: got %d", name, resp.StatusCode)
			}
		})
	}
}

func TestRequestBodyLimitsAndContentType(t *testing.T) {
	h, token := newTestHandler(t, nil)
	srv := httptest.NewServer(h)
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/plan", strings.NewReader(`{"target":"deployment/checkout","replicas":3}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "text/plain")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 415 {
		t.Fatalf("wrong content-type: got %d", resp.StatusCode)
	}

	huge := `{"target":"` + strings.Repeat("x", 5000) + `","replicas":3}`
	resp = freshRequest(t, http.MethodPost, "/v1/plan", huge)
	if resp.StatusCode != 413 {
		t.Fatalf("oversized body: got %d", resp.StatusCode)
	}

	resp = freshRequest(t, http.MethodPost, "/v1/plan", `{"target":"deployment/checkout","replicas":3}{}`)
	if resp.StatusCode != 400 {
		t.Fatalf("trailing JSON: got %d", resp.StatusCode)
	}
}

func TestRateLimitExhausted(t *testing.T) {
	h, token := newTestHandler(t, nil)
	srv := httptest.NewServer(h)
	defer srv.Close()
	saw429 := false
	for i := 0; i < 6; i++ {
		resp := do(t, srv, http.MethodGet, "/v1/scan", token, "")
		resp.Body.Close()
		if resp.StatusCode == 429 {
			saw429 = true
			break
		}
		if resp.StatusCode != 200 {
			t.Fatalf("unexpected status %d on attempt %d", resp.StatusCode, i)
		}
	}
	if !saw429 {
		t.Fatal("rate limit never triggered across rapid requests")
	}
}

func TestConcurrencyBudgetExhausted(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{}, 3)
	collect := func(context.Context) (domain.Bundle, error) {
		entered <- struct{}{}
		<-release
		return freshBundle(t, time.Now().UTC()), nil
	}
	h, token := newTestHandler(t, collect)
	srv := httptest.NewServer(h)
	defer srv.Close()

	var wg sync.WaitGroup
	statuses := make([]int, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			resp := do(t, srv, http.MethodGet, "/v1/scan", token, "")
			statuses[i] = resp.StatusCode
			resp.Body.Close()
		}(i)
	}
	<-entered
	<-entered
	resp := do(t, srv, http.MethodGet, "/v1/scan", token, "")
	if resp.StatusCode != 429 {
		t.Fatalf("expected concurrency budget exhausted, got %d", resp.StatusCode)
	}
	resp.Body.Close()
	close(release)
	wg.Wait()
	for _, s := range statuses {
		if s != 200 {
			t.Fatalf("expected the two in-flight requests to succeed, got %d", s)
		}
	}
}

func TestTokenFilePermissionsAndRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token.json")
	if err := GenerateToken(path); err != nil {
		t.Fatal(err)
	}
	if err := GenerateToken(path); err == nil {
		t.Fatal("token file overwritten")
	}
	token, err := LoadToken(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(token) != 64 {
		t.Fatalf("unexpected token length %d", len(token))
	}
	if err := os.Chmod(path, 0646); err != nil {
		t.Fatal(err)
	}
	_, err = LoadToken(path)
	if err == nil {
		t.Fatal("world-writable token file accepted")
	}
	// The error names the file the operator passed, and how to fix it.
	if !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("error does not name the file and the fix: %v", err)
	}
}

func TestGenerateTokenRawMatchesJSONToken(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token.json")
	if err := GenerateTokenRaw(path); err != nil {
		t.Fatal(err)
	}
	jsonToken, err := LoadToken(path)
	if err != nil {
		t.Fatal(err)
	}
	rawBytes, err := os.ReadFile(path + ".raw")
	if err != nil {
		t.Fatal(err)
	}
	if string(rawBytes) != jsonToken {
		t.Fatalf("raw sibling %q does not match JSON token %q", rawBytes, jsonToken)
	}
	info, err := os.Stat(path + ".raw")
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("expected raw sibling to be 0600, got %v", info.Mode().Perm())
	}
	if err := GenerateTokenRaw(path); err == nil {
		t.Fatal("expected GenerateTokenRaw to refuse reusing an existing path")
	}
}

func TestHealthCheck(t *testing.T) {
	h, token := newTestHandler(t, nil)
	srv := httptest.NewServer(h)
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := Health(ctx, addr, token); err != nil {
		t.Fatalf("expected healthy: %v", err)
	}
	if err := Health(ctx, addr, "wrong"); err == nil {
		t.Fatal("health succeeded with wrong token")
	}
}

func TestServeBindsLoopbackOnly(t *testing.T) {
	h, _ := newTestHandler(t, nil)
	for _, addr := range []string{"example.com:0", "0.0.0.0:0", "::0"} {
		if err := Serve(context.Background(), addr, h, nil); err == nil {
			t.Fatalf("non-loopback bind accepted: %s", addr)
		}
	}
}

func TestServeLifecycle(t *testing.T) {
	h, token := newTestHandler(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	readyCh := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, "127.0.0.1:0", h, func(addr string) { readyCh <- addr })
	}()
	var addr string
	select {
	case addr = <-readyCh:
	case <-time.After(3 * time.Second):
		t.Fatal("server never became ready")
	}
	req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/healthz", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("got %d", resp.StatusCode)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve returned error on shutdown: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("serve did not shut down")
	}
}

func TestTokenReviewerAcceptsAFallbackCredentialWhenStaticTokenDoesNotMatch(t *testing.T) {
	token := testToken(t)
	var sawToken string
	h, err := New(Options{
		Token: token, Timeout: 5 * time.Second, Version: "test",
		Collect: func(context.Context) (domain.Bundle, error) { return freshBundle(t, time.Now().UTC()), nil },
		TokenReviewer: func(ctx context.Context, tok string) (string, error) {
			sawToken = tok
			if tok == "real-k8s-token" {
				return "system:serviceaccount:demo:reader", nil
			}
			return "", errors.New("not authenticated")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	resp := do(t, srv, http.MethodGet, "/healthz", "real-k8s-token", "")
	if resp.StatusCode != 200 {
		t.Fatalf("expected the TokenReviewer fallback to authenticate, got %d", resp.StatusCode)
	}
	if sawToken != "real-k8s-token" {
		t.Fatalf("expected the raw bearer value forwarded to TokenReviewer, got %q", sawToken)
	}

	resp = do(t, srv, http.MethodGet, "/healthz", "some-other-garbage", "")
	if resp.StatusCode != 401 {
		t.Fatalf("expected a token neither matching the static secret nor accepted by TokenReviewer to be rejected, got %d", resp.StatusCode)
	}

	// The static token must keep working unchanged alongside the fallback.
	resp = do(t, srv, http.MethodGet, "/healthz", token, "")
	if resp.StatusCode != 200 {
		t.Fatalf("expected the original static token to still authenticate, got %d", resp.StatusCode)
	}
}

func TestNilTokenReviewerPreservesStaticTokenOnlyBehavior(t *testing.T) {
	h, token := newTestHandler(t, nil)
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp := do(t, srv, http.MethodGet, "/healthz", "anything-else", "")
	if resp.StatusCode != 401 {
		t.Fatalf("expected a nil TokenReviewer to reject any non-matching token, got %d", resp.StatusCode)
	}
	resp = do(t, srv, http.MethodGet, "/healthz", token, "")
	if resp.StatusCode != 200 {
		t.Fatalf("expected the static token to still authenticate, got %d", resp.StatusCode)
	}
}
