package execgateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/actionplan"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/remediation"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"sigs.k8s.io/yaml"
)

const testCluster = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const testNamespace = "k8g-action-lab"
const testDeployment = "scale-demo"
const testNode = "k8g-lab-control-plane"

func randomToken(t *testing.T) string {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(raw)
}

// deploymentFixture duplicates the unexported helper in
// internal/remediation/engine_test.go.
func deploymentFixture(t *testing.T) *appsv1.Deployment {
	t.Helper()
	raw, err := os.ReadFile("../../examples/lab/remediation.yaml")
	if err != nil {
		t.Fatal(err)
	}
	d := &appsv1.Deployment{}
	for _, doc := range strings.Split(string(raw), "\n---\n") {
		if strings.Contains(doc, "kind: Deployment\n") {
			if err := yaml.Unmarshal([]byte(doc), d); err != nil {
				t.Fatal(err)
			}
		}
	}
	d.UID = "uid"
	d.ResourceVersion = "1"
	d.Generation = 1
	d.Status = appsv1.DeploymentStatus{ObservedGeneration: 1, Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1}
	if err := remediation.SafeTemplate(d.Spec.Template); err != nil {
		t.Fatal(err)
	}
	return d
}
func identity(client *fake.Clientset, username string) {
	client.PrependReactor("create", "selfsubjectreviews", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, &authenticationv1.SelfSubjectReview{Status: authenticationv1.SelfSubjectReviewStatus{UserInfo: authenticationv1.UserInfo{Username: username}}}, nil
	})
}

// testAuthority builds an on-disk authority whose target TemplateDigest
// already matches the deployment fixture. The Handler re-reads policy.json
// on every request, so the digest must be correct on disk.
func testAuthority(t *testing.T, d *appsv1.Deployment, autoCooldown, autoBudgetWindow time.Duration, autoBudgetMax int, autoOps []string) (remediation.Policy, string, string) {
	t.Helper()
	directory := filepath.Join(t.TempDir(), "authority")
	target := remediation.Target{Kind: "Deployment", Name: testDeployment, TemplateDigest: domain.Hash(d.Spec.Template), Operations: []string{"restart"}, AutoRemediate: autoOps}
	p, err := remediation.Initialize(directory, testCluster, testNamespace, testNode, []remediation.Target{target}, autoCooldown, autoBudgetWindow, autoBudgetMax, false)
	if err != nil {
		t.Fatal(err)
	}
	return p, filepath.Join(directory, "policy.json"), filepath.Join(directory, "approver-key.json")
}

func restartPlan(t *testing.T, p remediation.Policy, now time.Time) actionplan.Plan {
	t.Helper()
	ref := domain.ResourceRef{Cluster: p.Cluster, APIVersion: "apps/v1", Kind: "Deployment", Namespace: p.Namespace, Name: testDeployment, UID: "uid", ResourceVersion: "1"}
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: p.Cluster, Namespace: p.Namespace, CollectedAt: now.Add(-time.Second), Evidence: []domain.Evidence{evidence.New(domain.Observation{Ref: ref, Desired: 1}, now.Add(-time.Second))}, Coverage: []domain.Coverage{{Resource: "deployments", Namespace: p.Namespace, Status: "complete"}}}
	plan, err := actionplan.BuildRestart(b, "Deployment", testDeployment, now)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

// fakeConnect returns an Options.Connect backed by fake clientsets.
func fakeConnect(d *appsv1.Deployment, restartedAt string) func(remediation.TargetScope) (remediation.Clients, error) {
	objects := []runtime.Object{d, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testNamespace, Labels: map[string]string{"k8g.io/action-lab": "true", "pod-security.kubernetes.io/enforce": "restricted"}}}, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "k8g-lab-control-plane", Labels: map[string]string{"kubernetes.io/hostname": "k8g-lab-control-plane"}}}}
	verifier := fake.NewSimpleClientset(objects...)
	executor := fake.NewSimpleClientset()
	identity(executor, "system:serviceaccount:"+testNamespace+":executor")
	identity(verifier, "system:serviceaccount:"+testNamespace+":verifier")
	executor.PrependReactor("patch", "deployments", func(action ktesting.Action) (bool, runtime.Object, error) {
		options := action.(interface {
			GetPatchOptions() metav1.PatchOptions
		}).GetPatchOptions()
		after := d.DeepCopy()
		if after.Spec.Template.Annotations == nil {
			after.Spec.Template.Annotations = map[string]string{}
		}
		after.Spec.Template.Annotations["kubectl.kubernetes.io/restartedAt"] = restartedAt
		after.Generation = 2
		after.ResourceVersion = "2"
		if len(options.DryRun) > 0 {
			return true, after, nil
		}
		after.Status = appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1}
		stored := after.DeepCopy()
		verifier.Tracker().Update(appsv1.SchemeGroupVersion.WithResource("deployments"), stored, testNamespace)
		return true, after, nil
	})
	return func(scope remediation.TargetScope) (remediation.Clients, error) {
		return remediation.Clients{Executor: executor, Verifier: verifier, Cluster: testCluster}, nil
	}
}

func TestGatewayExecuteAppliesAndVerifiesARealSignedApproval(t *testing.T) {
	d := deploymentFixture(t)
	policy, policyPath, keyPath := testAuthority(t, d, 0, 0, 0, nil)
	var key remediation.SigningKey
	if err := remediation.ReadPrivate(keyPath, &key); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	plan := restartPlan(t, policy, now)
	approval, err := remediation.Sign(plan, policy, key, plan.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	token := randomToken(t)
	h, err := New(Options{Token: token, PolicyPath: policyPath, Connect: fakeConnect(d, plan.RestartedAt), Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	planJSON, _ := json.Marshal(plan)
	body, _ := json.Marshal(map[string]any{"plan": json.RawMessage(planJSON), "approval": approval})
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/execute", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var result remediation.Result
	if json.NewDecoder(resp.Body).Decode(&result) != nil {
		t.Fatal("cannot decode response")
	}
	if resp.StatusCode != 200 || result.Status != "verified" {
		t.Fatalf("expected a verified execution, got status %d result %+v", resp.StatusCode, result)
	}
}

func TestGatewayRejectsMissingOrWrongToken(t *testing.T) {
	d := deploymentFixture(t)
	_, policyPath, _ := testAuthority(t, d, 0, 0, 0, nil)
	h, err := New(Options{Token: randomToken(t), PolicyPath: policyPath, Connect: fakeConnect(d, ""), Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	for _, header := range []string{"", "Bearer wrong-token-wrong-token-wrong-token-wrong-token-wrong-tok12"} {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/execute", bytes.NewReader([]byte(`{}`)))
		if header != "" {
			req.Header.Set("Authorization", header)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Fatalf("expected 401, got %d", resp.StatusCode)
		}
	}
}

func TestGatewayRejectsUnknownRouteAndWrongMethod(t *testing.T) {
	d := deploymentFixture(t)
	_, policyPath, _ := testAuthority(t, d, 0, 0, 0, nil)
	token := randomToken(t)
	h, err := New(Options{Token: token, PolicyPath: policyPath, Connect: fakeConnect(d, ""), Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/not-a-real-route", bytes.NewReader([]byte(`{}`)))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Fatalf("expected 404 for an unknown route, got %d", resp.StatusCode)
	}
	req2, _ := http.NewRequest(http.MethodGet, srv.URL+"/execute", nil)
	req2.Header.Set("Authorization", "Bearer "+token)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != 405 {
		t.Fatalf("expected 405 for GET, got %d", resp2.StatusCode)
	}
}

func TestGatewayAutoExecuteDisabledWithoutAutoApproveKey(t *testing.T) {
	d := deploymentFixture(t)
	_, policyPath, _ := testAuthority(t, d, 0, 0, 0, nil)
	token := randomToken(t)
	h, err := New(Options{Token: token, PolicyPath: policyPath, Connect: fakeConnect(d, ""), Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/auto-execute", bytes.NewReader([]byte(`{}`)))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Fatalf("expected /auto-execute to be disabled (404) with no AutoApproveKeyPath, got %d", resp.StatusCode)
	}
}

func TestGatewayAutoExecuteSignsAndAppliesWithinPolicyBounds(t *testing.T) {
	d := deploymentFixture(t)
	policy, policyPath, keyPath := testAuthority(t, d, time.Minute, time.Hour, 5, []string{"restart"})
	token := randomToken(t)
	plan := restartPlan(t, policy, time.Now().UTC())
	h, err := New(Options{Token: token, PolicyPath: policyPath, Connect: fakeConnect(d, plan.RestartedAt), Timeout: 10 * time.Second, AutoApproveKeyPath: keyPath})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	planJSON, _ := json.Marshal(plan)
	body, _ := json.Marshal(map[string]any{"plan": json.RawMessage(planJSON)})
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/auto-execute", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var result remediation.Result
	if json.NewDecoder(resp.Body).Decode(&result) != nil {
		t.Fatal("cannot decode response")
	}
	if resp.StatusCode != 200 || result.Status != "verified" {
		t.Fatalf("expected a verified automatic execution, got status %d result %+v", resp.StatusCode, result)
	}
}

func TestGatewayRejectsOversizedBody(t *testing.T) {
	d := deploymentFixture(t)
	_, policyPath, _ := testAuthority(t, d, 0, 0, 0, nil)
	token := randomToken(t)
	h, err := New(Options{Token: token, PolicyPath: policyPath, Connect: fakeConnect(d, ""), Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	oversized := bytes.Repeat([]byte("x"), maxBodyBytes+1)
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/execute", bytes.NewReader(oversized))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 413 {
		t.Fatalf("expected 413 for an oversized body, got %d", resp.StatusCode)
	}
}

func TestGatewaySuspendedIdentityIsRefused(t *testing.T) {
	d := deploymentFixture(t)
	policy, policyPath, keyPath := testAuthority(t, d, 0, 0, 0, nil)
	var key remediation.SigningKey
	if err := remediation.ReadPrivate(keyPath, &key); err != nil {
		t.Fatal(err)
	}
	state, err := remediation.OpenState(policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := state.Suspend("", "operator kill switch for test", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	state.Close()
	token := randomToken(t)
	now := time.Now().UTC()
	plan := restartPlan(t, policy, now)
	approval, err := remediation.Sign(plan, policy, key, plan.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(Options{Token: token, PolicyPath: policyPath, Connect: fakeConnect(d, plan.RestartedAt), Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	planJSON, _ := json.Marshal(plan)
	body, _ := json.Marshal(map[string]any{"plan": json.RawMessage(planJSON), "approval": approval})
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/execute", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("expected a suspended identity to be refused with 403, got %d", resp.StatusCode)
	}
}

func TestGatewayTokenReviewerIdentityIsDistinctAndIndependentlySuspendable(t *testing.T) {
	d := deploymentFixture(t)
	policy, policyPath, keyPath := testAuthority(t, d, 0, 0, 0, nil)
	var key remediation.SigningKey
	if err := remediation.ReadPrivate(keyPath, &key); err != nil {
		t.Fatal(err)
	}
	state, err := remediation.OpenState(policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := state.Suspend("agent-a", "test suspension", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	state.Close()
	reviewer := func(ctx context.Context, token string) (string, error) {
		if token == "agent-a-credential" {
			return "agent-a", nil
		}
		return "", errors.New("unknown credential")
	}
	token := randomToken(t)
	tryWith := func(bearer string) int {
		plan := restartPlan(t, policy, time.Now().UTC())
		approval, err := remediation.Sign(plan, policy, key, plan.ID, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		h, err := New(Options{Token: token, PolicyPath: policyPath, Connect: fakeConnect(d, plan.RestartedAt), Timeout: 10 * time.Second, TokenReviewer: reviewer})
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(h)
		defer srv.Close()
		planJSON, _ := json.Marshal(plan)
		body, _ := json.Marshal(map[string]any{"plan": json.RawMessage(planJSON), "approval": approval})
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/execute", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+bearer)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if got := tryWith("agent-a-credential"); got != 403 {
		t.Fatalf("expected the TokenReviewer-mapped suspended identity to be refused with 403, got %d", got)
	}
	if got := tryWith(token); got == 403 {
		t.Fatalf("expected the static-token sentinel identity to be unaffected by agent-a's suspension, got 403")
	}
}

func TestGatewayIdentityBudgetBlocksBurstAcrossAllTargets(t *testing.T) {
	d := deploymentFixture(t)
	policy, policyPath, keyPath := testAuthority(t, d, 0, 0, 0, nil)
	var key remediation.SigningKey
	if err := remediation.ReadPrivate(keyPath, &key); err != nil {
		t.Fatal(err)
	}
	token := randomToken(t)
	// Each attempt uses a new Handler (and so a fresh rate limiter) over
	// the same on-disk state, so only the durable per-identity budget is
	// exercised.
	attempt := func() int {
		plan := restartPlan(t, policy, time.Now().UTC())
		approval, err := remediation.Sign(plan, policy, key, plan.ID, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		h, err := New(Options{Token: token, PolicyPath: policyPath, Connect: fakeConnect(d, plan.RestartedAt), Timeout: 10 * time.Second, IdentityBudgetMax: 1, IdentityBudgetWindow: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(h)
		defer srv.Close()
		planJSON, _ := json.Marshal(plan)
		body, _ := json.Marshal(map[string]any{"plan": json.RawMessage(planJSON), "approval": approval})
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/execute", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if got := attempt(); got == 429 {
		t.Fatalf("expected the FIRST request within the identity budget to be admitted, got 429")
	}
	if got := attempt(); got != 429 {
		t.Fatalf("expected the SECOND request to exceed the identity execution budget, got %d", got)
	}
}

func TestGatewayPersistsAttemptsAndAutoSuspendsOnRepeatedNoProgress(t *testing.T) {
	d := deploymentFixture(t)
	policy, policyPath, keyPath := testAuthority(t, d, 0, 0, 0, nil)
	var key remediation.SigningKey
	if err := remediation.ReadPrivate(keyPath, &key); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(t.TempDir(), "incidents.db")
	store, err := incidentstore.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	now := time.Now().UTC()
	incidentID := domain.Hash([]string{"inc-1"})
	inc := domain.Incident{ID: incidentID, Resource: domain.ResourceRef{Kind: "Deployment", Name: testDeployment}, Severity: "warning"}
	if err := store.Upsert(ctx, policy.Cluster, policy.Namespace, []domain.Incident{inc}, now, true, ""); err != nil {
		t.Fatal(err)
	}
	token := randomToken(t)
	attempt := func() int {
		plan := actionplan.WithIncidentID(restartPlan(t, policy, time.Now().UTC()), incidentID)
		approval, err := remediation.Sign(plan, policy, key, plan.ID, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		h, err := New(Options{
			Token: token, PolicyPath: policyPath, Connect: fakeConnect(d, plan.RestartedAt), Timeout: 10 * time.Second,
			IncidentStore: store, NoProgressMinAttempts: 2, NoProgressWindow: time.Hour,
		})
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(h)
		defer srv.Close()
		planJSON, _ := json.Marshal(plan)
		body, _ := json.Marshal(map[string]any{"plan": json.RawMessage(planJSON), "approval": approval})
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/execute", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	attempt()
	attempt()
	state, err := remediation.OpenState(policy)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	suspended, rec, err := state.Suspended("")
	if err != nil {
		t.Fatal(err)
	}
	if !suspended {
		t.Fatalf("expected the sentinel identity to be auto-suspended after 2 remediation attempts without progress on inc-1")
	}
	if !strings.Contains(rec.Reason, incidentID) {
		t.Fatalf("expected the suspension reason to name the incident, got %q", rec.Reason)
	}
	recs, err := store.ListRemediations(ctx, incidentstore.RemediationFilter{Identity: ""})
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 {
		t.Fatalf("expected both attempts to be persisted with the sentinel identity, got %d records", len(recs))
	}
}

func TestGatewayRejectsBothAutoApproveKeyAndSignerConfig(t *testing.T) {
	d := deploymentFixture(t)
	_, policyPath, keyPath := testAuthority(t, d, time.Minute, time.Hour, 5, []string{"restart"})
	if _, err := New(Options{Token: randomToken(t), PolicyPath: policyPath, Connect: fakeConnect(d, ""), Timeout: 10 * time.Second, AutoApproveKeyPath: keyPath, AutoApproveSignerConfigPath: keyPath}); err == nil {
		t.Fatal("an auto-approve key and an auto-approve signer config together must be rejected")
	}
}

func TestGatewayAutoExecuteWithoutTheClusterGuardSpendsNoBudget(t *testing.T) {
	d := deploymentFixture(t)
	// One attempt per hour, one minute apart: a recorded attempt would
	// refuse the second request.
	policy, policyPath, keyPath := testAuthority(t, d, time.Minute, time.Hour, 1, []string{"restart"})
	token := randomToken(t)
	plan := restartPlan(t, policy, time.Now().UTC())
	connect := fakeConnect(d, plan.RestartedAt)
	var verifier *fake.Clientset
	guarded := func(scope remediation.TargetScope) (remediation.Clients, error) {
		c, err := connect(scope)
		c.RequireClusterGuard = true
		verifier = c.Verifier.(*fake.Clientset)
		return c, err
	}
	planJSON, _ := json.Marshal(plan)
	body, _ := json.Marshal(map[string]any{"plan": json.RawMessage(planJSON)})
	// Each request uses a new Handler (and so a fresh rate limiter) over
	// the same policy and state, as after a gateway restart.
	send := func() (int, string) {
		h, err := New(Options{Token: token, PolicyPath: policyPath, Connect: guarded, Timeout: 10 * time.Second, AutoApproveKeyPath: keyPath})
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(h)
		defer srv.Close()
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/auto-execute", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var raw bytes.Buffer
		_, _ = raw.ReadFrom(resp.Body)
		return resp.StatusCode, raw.String()
	}
	if code, text := send(); code != 403 || !strings.Contains(text, "cluster-guard") {
		t.Fatalf("a missing guard must refuse with 403 at cluster-guard, got %d %s", code, text)
	}
	g, err := remediation.BuildClusterGuard(policy)
	if err != nil {
		t.Fatal(err)
	}
	vap := g.Policy.DeepCopy()
	vap.Spec.MatchConstraints.ResourceRules[0].Scope = nil
	binding := g.Binding.DeepCopy()
	equivalent := admissionregistrationv1.Equivalent
	binding.Spec.MatchResources = &admissionregistrationv1.MatchResources{NamespaceSelector: &metav1.LabelSelector{}, ObjectSelector: &metav1.LabelSelector{}, MatchPolicy: &equivalent}
	if err := verifier.Tracker().Add(vap); err != nil {
		t.Fatal(err)
	}
	if err := verifier.Tracker().Add(binding); err != nil {
		t.Fatal(err)
	}
	code, text := send()
	var result remediation.Result
	if code != 200 || json.Unmarshal([]byte(text), &result) != nil || result.Status != "verified" {
		t.Fatalf("the refused request must not have spent the cooldown or budget, got %d %s", code, text)
	}
}

// TestGatewayAutoExecuteNeedsScopesForAReviewedIdentity: a ServiceAccount or
// OIDC identity proves only read access to Pods, so it may not have the
// gateway sign a write for it unless the policy names what it may do.
func TestGatewayAutoExecuteNeedsScopesForAReviewedIdentity(t *testing.T) {
	d := deploymentFixture(t)
	policy, policyPath, keyPath := testAuthority(t, d, time.Minute, time.Hour, 5, []string{"restart"})
	plan := restartPlan(t, policy, time.Now().UTC())
	reviewer := func(context.Context, string) (string, error) { return "system:serviceaccount:demo:viewer", nil }
	h, err := New(Options{Token: randomToken(t), TokenReviewer: reviewer, PolicyPath: policyPath, Connect: fakeConnect(d, plan.RestartedAt), Timeout: 10 * time.Second, AutoApproveKeyPath: keyPath})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	planJSON, _ := json.Marshal(plan)
	body, _ := json.Marshal(map[string]any{"plan": json.RawMessage(planJSON)})
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/auto-execute", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer a-serviceaccount-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 403 || !strings.Contains(string(raw), "requires identityScopes") {
		t.Fatalf("a reviewed identity auto-executed without identityScopes: %d %s", resp.StatusCode, raw)
	}
}
