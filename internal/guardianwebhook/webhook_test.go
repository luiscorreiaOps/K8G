package guardianwebhook

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/logx"
	admissionv1 "k8s.io/api/admission/v1"
)

func tlsCertFromDir(dir string) (*x509.Certificate, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "tls.crt"))
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	return x509.ParseCertificate(block.Bytes)
}

func review(uid, group, resource, operation, namespace, name string) []byte {
	req := map[string]any{
		"uid":       uid,
		"resource":  map[string]string{"group": group, "version": "v1", "resource": resource},
		"operation": operation,
		"namespace": namespace,
		"name":      name,
	}
	raw, _ := json.Marshal(map[string]any{"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "request": req})
	return raw
}

func post(t *testing.T, h http.Handler, body []byte) admissionv1.AdmissionReview {
	t.Helper()
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/validate", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var out admissionv1.AdmissionReview
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestDeniesDeletingProtectedNamespace(t *testing.T) {
	h := &Handler{}
	out := post(t, h, review("u1", "", "namespaces", "DELETE", "", "k8g-action-lab"))
	if out.Response.Allowed {
		t.Fatal("expected deleting the protected namespace to be denied")
	}
	if out.Response.UID != "u1" {
		t.Fatalf("expected the response UID to echo the request, got %q", out.Response.UID)
	}
	if out.Response.Result == nil || out.Response.Result.Code != http.StatusForbidden {
		t.Fatalf("expected a 403 Forbidden result, got %+v", out.Response.Result)
	}
}

func TestDeniesDeletingProtectedDeployment(t *testing.T) {
	h := &Handler{}
	out := post(t, h, review("u2", "apps", "deployments", "DELETE", "k8g-action-lab", "scale-demo"))
	if out.Response.Allowed {
		t.Fatal("expected deleting the protected Deployment to be denied")
	}
}

func TestAllowsUnrelatedNamespaceDelete(t *testing.T) {
	h := &Handler{}
	out := post(t, h, review("u3", "", "namespaces", "DELETE", "", "some-other-namespace"))
	if !out.Response.Allowed {
		t.Fatalf("expected an unrelated namespace delete to be allowed, got %+v", out.Response)
	}
}

func TestAllowsDeploymentWithSameNameInDifferentNamespace(t *testing.T) {
	h := &Handler{}
	out := post(t, h, review("u4", "apps", "deployments", "DELETE", "other-namespace", "scale-demo"))
	if !out.Response.Allowed {
		t.Fatal("expected a same-named Deployment in a different namespace to be allowed")
	}
}

func TestAllowsNonDeleteOperationsOnProtectedResources(t *testing.T) {
	h := &Handler{}
	for _, op := range []string{"CREATE", "UPDATE", "CONNECT"} {
		out := post(t, h, review("u5", "", "namespaces", op, "", "k8g-action-lab"))
		if !out.Response.Allowed {
			t.Fatalf("operation %s on the protected namespace must be allowed (only DELETE is denied): %+v", op, out.Response)
		}
	}
}

func TestMethodAndMalformedBodyHandling(t *testing.T) {
	h := &Handler{}
	srv := httptest.NewServer(h)
	defer srv.Close()
	if resp, err := http.Get(srv.URL + "/validate"); err != nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected GET to be rejected, got %v %v", resp, err)
	}
	resp, err := http.Post(srv.URL+"/validate", "application/json", bytes.NewReader([]byte("not json")))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected malformed JSON to be rejected with 400, got %d", resp.StatusCode)
	}
	resp2, err := http.Post(srv.URL+"/validate", "application/json", bytes.NewReader([]byte(`{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview"}`)))
	if err != nil {
		t.Fatal(err)
	}
	if resp2.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected a missing request field to be rejected with 400, got %d", resp2.StatusCode)
	}
}

func TestShadowModeAllowsButLogsWouldDeny(t *testing.T) {
	dir := t.TempDir()
	modeFile := filepath.Join(dir, "mode")
	if err := os.WriteFile(modeFile, []byte("shadow"), 0600); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	h := &Handler{ModeFile: modeFile, Log: &log}
	out := post(t, h, review("u6", "", "namespaces", "DELETE", "", "k8g-action-lab"))
	if !out.Response.Allowed {
		t.Fatal("shadow mode must always allow, even for a protected resource")
	}
	var line map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(log.Bytes()), &line); err != nil {
		t.Fatalf("expected one JSON log line, got %q: %v", log.String(), err)
	}
	if line["mode"] != "shadow" || line["wouldDeny"] != true || line["allowed"] != true {
		t.Fatalf("unexpected log line: %+v", line)
	}
}

func TestDisabledModeKillSwitchAllowsEverything(t *testing.T) {
	dir := t.TempDir()
	modeFile := filepath.Join(dir, "mode")
	if err := os.WriteFile(modeFile, []byte("disabled"), 0600); err != nil {
		t.Fatal(err)
	}
	h := &Handler{ModeFile: modeFile}
	out := post(t, h, review("u7", "apps", "deployments", "DELETE", "k8g-action-lab", "scale-demo"))
	if !out.Response.Allowed {
		t.Fatal("disabled (kill switch) mode must always allow")
	}
}

func TestMissingOrInvalidModeFileDefaultsToEnforce(t *testing.T) {
	h := &Handler{ModeFile: filepath.Join(t.TempDir(), "does-not-exist")}
	out := post(t, h, review("u8", "", "namespaces", "DELETE", "", "k8g-action-lab"))
	if out.Response.Allowed {
		t.Fatal("a missing mode file must default to enforce, not fail open")
	}

	dir := t.TempDir()
	modeFile := filepath.Join(dir, "mode")
	if err := os.WriteFile(modeFile, []byte("not-a-real-mode"), 0600); err != nil {
		t.Fatal(err)
	}
	h2 := &Handler{ModeFile: modeFile}
	out2 := post(t, h2, review("u9", "", "namespaces", "DELETE", "", "k8g-action-lab"))
	if out2.Response.Allowed {
		t.Fatal("an invalid mode value must default to enforce, not fail open")
	}
}

func TestGenerateCertProducesValidServiceCertAndRejectsReuse(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "certs")
	if err := GenerateCert(dir, "k8g-guardian-webhook", "k8g-action-lab"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ca.crt", "tls.crt", "tls.key"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("expected %s to exist: %v", name, err)
		}
		if info.Mode().Perm() != 0600 {
			t.Fatalf("expected %s to be 0600, got %v", name, info.Mode().Perm())
		}
	}
	cert, err := tlsCertFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.VerifyHostname("k8g-guardian-webhook.k8g-action-lab.svc"); err != nil {
		t.Fatalf("certificate must be valid for the exact service DNS name: %v", err)
	}
	if err := cert.VerifyHostname("some-other-service.k8g-action-lab.svc"); err == nil {
		t.Fatal("certificate must NOT be valid for an unrelated service name")
	}
	if err := GenerateCert(dir, "k8g-guardian-webhook", "k8g-action-lab"); err == nil {
		t.Fatal("expected GenerateCert to refuse reusing an existing directory")
	}
}

func TestStatusEndpointReportsModeAndPolicy(t *testing.T) {
	dir := t.TempDir()
	modeFile := filepath.Join(dir, "mode")
	if err := os.WriteFile(modeFile, []byte("shadow"), 0600); err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("ab", 32)
	h := &Handler{ModeFile: modeFile, StatusToken: token}
	srv := httptest.NewServer(h)
	defer srv.Close()
	for _, auth := range []string{"", "Bearer wrong"} {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/status", nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for /status with Authorization %q, got %d", auth, resp.StatusCode)
		}
	}
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/status", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var s Status
	if err := json.NewDecoder(resp.Body).Decode(&s); err != nil {
		t.Fatal(err)
	}
	if s.Mode != "shadow" || s.PolicyVersion != "built-in-default" || s.RuleCount != 2 {
		t.Fatalf("unexpected status: %+v", s)
	}
}

// TestReadPolicyKeepsLastGoodPolicyWhenFileBreaks: a broken file must not
// narrow protection to DefaultPolicy; the last good policy stays enforced
// and Status.PolicyLoadFailing reports the failure.
func TestReadPolicyKeepsLastGoodPolicyWhenFileBreaks(t *testing.T) {
	dir := t.TempDir()
	path := writePolicy(t, dir, `
version: "custom-1"
rules:
  - name: deny-all-secrets-delete
    apiGroups: [""]
    resources: ["secrets"]
    operations: ["DELETE"]
    reason: "secrets may not be deleted"
`)
	h := &Handler{PolicyFile: path}

	good := h.readPolicy(context.Background())
	if good.Version != "custom-1" || len(good.Rules) != 1 {
		t.Fatalf("expected the real custom policy to load, got %+v", good)
	}
	h.mu.Lock()
	failingAfterGoodLoad := h.policyFailing
	h.mu.Unlock()
	if failingAfterGoodLoad {
		t.Fatal("expected no failure recorded after a successful load")
	}

	// Break the file so it fails LoadPolicy's validation.
	if err := os.WriteFile(path, []byte("rules: [this is not valid"), 0600); err != nil {
		t.Fatal(err)
	}

	stale := h.readPolicy(context.Background())
	if stale.Version != "custom-1" || len(stale.Rules) != 1 {
		t.Fatalf("expected the LAST KNOWN-GOOD custom policy to still be enforced, not DefaultPolicy, got %+v", stale)
	}
	h.mu.Lock()
	failingAfterBreak := h.policyFailing
	h.mu.Unlock()
	if !failingAfterBreak {
		t.Fatal("expected the broken read to be recorded as failing")
	}

	if err := os.WriteFile(path, []byte("version: \"custom-2\"\nrules: []\nallowEmpty: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	recovered := h.readPolicy(context.Background())
	if recovered.Version != "custom-2" {
		t.Fatalf("expected recovery to serve the fixed file's real content, got %+v", recovered)
	}
}

// TestReadPolicyFallsBackToDefaultWhenNeverLoadedSuccessfully: with no
// last good policy, DefaultPolicy is the fail-closed choice.
func TestReadPolicyFallsBackToDefaultWhenNeverLoadedSuccessfully(t *testing.T) {
	h := &Handler{PolicyFile: filepath.Join(t.TempDir(), "does-not-exist.yaml")}
	p := h.readPolicy(context.Background())
	if p.Version != "built-in-default" || len(p.Rules) != 2 {
		t.Fatalf("expected DefaultPolicy when nothing ever loaded successfully, got %+v", p)
	}
	h.mu.Lock()
	failing := h.policyFailing
	h.mu.Unlock()
	if !failing {
		t.Fatal("expected the failed read to be recorded")
	}
}

func TestStatusEndpointRejectsNonGET(t *testing.T) {
	h := &Handler{}
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/status", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", resp.StatusCode)
	}
}

func TestAdmissionReviewsBeyondMaxInFlightGet429AfterWaiting(t *testing.T) {
	defer func(old time.Duration) { inFlightWait = old }(inFlightWait)
	inFlightWait = 50 * time.Millisecond
	var logs bytes.Buffer
	h := &Handler{MaxInFlight: 1, Logger: logx.New(&logs, logx.Options{})}
	release, ok := h.acquire(context.Background())
	if !ok {
		t.Fatal("the first slot must be free")
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	start := time.Now()
	resp, err := http.Post(srv.URL+"/validate", "application/json", bytes.NewReader(review("u1", "", "namespaces", "DELETE", "", "k8g-action-lab")))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 while every slot is busy, got %d", resp.StatusCode)
	}
	if waited := time.Since(start); waited < inFlightWait {
		t.Fatalf("expected the request to wait %s for a slot, answered after %s", inFlightWait, waited)
	}
	if !strings.Contains(logs.String(), "in-flight") || !strings.Contains(logs.String(), "--max-in-flight") {
		t.Fatalf("expected a warning naming the limit and its setting, got %q", logs.String())
	}
	// /readyz and /status are not counted against the limit.
	if resp, err := http.Get(srv.URL + "/readyz"); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("readyz must not be limited, got %v %v", resp, err)
	}
	// Nor is /livez: a busy webhook must not be restarted for being busy.
	if resp, err := http.Get(srv.URL + "/livez"); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("livez must not be limited, got %v %v", resp, err)
	}
	release()
	if out := post(t, h, review("u2", "", "namespaces", "DELETE", "", "k8g-action-lab")); out.Response == nil || out.Response.Allowed {
		t.Fatalf("expected the freed slot to serve and deny the protected delete, got %+v", out.Response)
	}
}

func TestAdmissionReviewWaitsForASlotToFreeUp(t *testing.T) {
	defer func(old time.Duration) { inFlightWait = old }(inFlightWait)
	inFlightWait = 5 * time.Second
	h := &Handler{MaxInFlight: 1}
	release, _ := h.acquire(context.Background())
	go func() {
		time.Sleep(20 * time.Millisecond)
		release()
	}()
	if out := post(t, h, review("u", "", "namespaces", "DELETE", "", "other")); out.Response == nil || !out.Response.Allowed {
		t.Fatalf("expected the queued review to be served once a slot freed up, got %+v", out.Response)
	}
}

func TestDefaultMaxInFlightApplies(t *testing.T) {
	h := &Handler{}
	release, ok := h.acquire(context.Background())
	if !ok {
		t.Fatal("expected a free slot")
	}
	defer release()
	if cap(h.slots) != DefaultMaxInFlight {
		t.Fatalf("expected %d slots by default, got %d", DefaultMaxInFlight, cap(h.slots))
	}
}
