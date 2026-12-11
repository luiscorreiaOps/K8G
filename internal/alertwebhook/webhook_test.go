package alertwebhook

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
)

func testToken() string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i)
	}
	return hex.EncodeToString(raw)
}

func testBundle() domain.Bundle {
	return domain.Bundle{
		Cluster:   "cluster-hash",
		Namespace: "demo",
		Evidence: []domain.Evidence{{
			ID: "ev-1",
			Observation: domain.Observation{
				Ref:   domain.ResourceRef{Cluster: "cluster-hash", APIVersion: "v1", Kind: "Pod", Namespace: "demo", Name: "checkout", UID: "u1"},
				Phase: "Pending",
			},
		}},
	}
}

func okCollect(context.Context) (domain.Bundle, error) { return testBundle(), nil }

func openTestStore(t *testing.T) *incidentstore.Store {
	t.Helper()
	store, err := incidentstore.Open(filepath.Join(t.TempDir(), "incidents.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

func TestNewRejectsInvalidOptions(t *testing.T) {
	store := openTestStore(t)
	cases := []Options{
		{Token: "short", Namespace: "demo", Timeout: time.Second, Collect: okCollect, Store: store},
		{Token: testToken(), Namespace: "", Timeout: time.Second, Collect: okCollect, Store: store},
		{Token: testToken(), Namespace: "demo", Timeout: 0, Collect: okCollect, Store: store},
		{Token: testToken(), Namespace: "demo", Timeout: time.Second, Collect: nil, Store: store},
		{Token: testToken(), Namespace: "demo", Timeout: time.Second, Collect: okCollect, Store: nil},
	}
	for i, c := range cases {
		if _, err := New(c); err == nil {
			t.Fatalf("case %d: expected invalid options to be rejected", i)
		}
	}
}

func newTestHandler(t *testing.T, notify func(int, error)) (*Handler, string, *incidentstore.Store) {
	t.Helper()
	token := testToken()
	store := openTestStore(t)
	h, err := New(Options{Token: token, Namespace: "demo", Timeout: 5 * time.Second, Collect: okCollect, Store: store, Notify: notify})
	if err != nil {
		t.Fatal(err)
	}
	return h, token, store
}

func TestTokenReviewerAcceptsAFallbackCredentialWhenStaticTokenDoesNotMatch(t *testing.T) {
	token := testToken()
	store := openTestStore(t)
	var sawToken string
	h, err := New(Options{
		Token: token, Namespace: "demo", Timeout: 5 * time.Second, Collect: okCollect, Store: store,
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

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/alertmanager-webhook", bytes.NewReader([]byte(`{"alerts":[]}`)))
	req.Header.Set("Authorization", "Bearer real-k8s-token")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected the TokenReviewer fallback to authenticate, got %d", resp.StatusCode)
	}
	if sawToken != "real-k8s-token" {
		t.Fatalf("expected the raw bearer value forwarded to TokenReviewer, got %q", sawToken)
	}

	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/alertmanager-webhook", bytes.NewReader([]byte(`{"alerts":[]}`)))
	req.Header.Set("Authorization", "Bearer some-other-garbage")
	resp, err = srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 401 {
		t.Fatalf("expected a token neither matching the static secret nor accepted by TokenReviewer to be rejected, got %d", resp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/alertmanager-webhook", bytes.NewReader([]byte(`{"alerts":[]}`)))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err = srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected the original static token to still authenticate, got %d", resp.StatusCode)
	}
}

func TestServeHTTPRequiresAuth(t *testing.T) {
	h, token, _ := newTestHandler(t, nil)
	srv := httptest.NewServer(h)
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/alertmanager-webhook", bytes.NewReader([]byte(`{"alerts":[]}`)))
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing auth: got %d", resp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/alertmanager-webhook", bytes.NewReader([]byte(`{"alerts":[]}`)))
	req.Header.Set("Authorization", "Bearer wrong")
	resp, err = srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong token: got %d", resp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/alertmanager-webhook", bytes.NewReader([]byte(`{"alerts":[]}`)))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err = srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("correct auth: got %d", resp.StatusCode)
	}
}

func TestServeHTTPRejectsWrongPathAndMethod(t *testing.T) {
	h, token, _ := newTestHandler(t, nil)
	srv := httptest.NewServer(h)
	defer srv.Close()
	authed := func(method, path string) *http.Response {
		req, _ := http.NewRequest(method, srv.URL+path, bytes.NewReader([]byte(`{"alerts":[]}`)))
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	if resp := authed(http.MethodPost, "/wrong"); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("wrong path: got %d", resp.StatusCode)
	}
	if resp := authed(http.MethodGet, "/alertmanager-webhook"); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("wrong method: got %d", resp.StatusCode)
	}
}

func TestServeHTTPRejectsOversizedAndInvalidBody(t *testing.T) {
	h, token, _ := newTestHandler(t, nil)
	srv := httptest.NewServer(h)
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/alertmanager-webhook", bytes.NewReader([]byte("not json")))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid json: got %d", resp.StatusCode)
	}

	oversized := bytes.Repeat([]byte("a"), maxBodyBytes+1)
	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/alertmanager-webhook", bytes.NewReader(oversized))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err = srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body: got %d", resp.StatusCode)
	}
}

func waitForNotify(t *testing.T, timeout time.Duration) (func() (int, error, bool), func(int, error)) {
	t.Helper()
	var mu sync.Mutex
	var accepted int
	var notifyErr error
	var called bool
	done := make(chan struct{})
	notify := func(a int, e error) {
		mu.Lock()
		accepted, notifyErr, called = a, e, true
		mu.Unlock()
		close(done)
	}
	wait := func() (int, error, bool) {
		select {
		case <-done:
		case <-time.After(timeout):
		}
		mu.Lock()
		defer mu.Unlock()
		return accepted, notifyErr, called
	}
	return wait, notify
}

func TestFiringAlertInOwnNamespaceTriggersPersistedIncident(t *testing.T) {
	wait, notify := waitForNotify(t, 5*time.Second)
	h, token, store := newTestHandler(t, notify)
	srv := httptest.NewServer(h)
	defer srv.Close()

	body := `{"alerts":[{"status":"firing","labels":{"namespace":"demo","pod":"checkout"}}]}`
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/alertmanager-webhook", bytes.NewReader([]byte(body)))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202, got %d", resp.StatusCode)
	}

	accepted, notifyErr, called := wait()
	if !called {
		t.Fatal("expected Notify to be called after the background investigation finished")
	}
	if accepted != 1 {
		t.Fatalf("expected 1 accepted alert, got %d", accepted)
	}
	if notifyErr != nil {
		t.Fatalf("expected no error, got %v", notifyErr)
	}

	records, err := store.List(context.Background(), incidentstore.ListFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 {
		t.Fatalf("expected exactly 1 persisted incident record, got %d: %+v", len(records), records)
	}
	if records[0].Namespace != "demo" || records[0].ResourceName != "checkout" {
		t.Fatalf("unexpected persisted record: %+v", records[0])
	}
}

// TestResolvedAlertAlsoTriggersAFreshInvestigation reproduces a real
// gap: a resolved-only batch used to be silently dropped before the
// namespace check even ran (accepted stayed 0, Notify/investigate never
// called at all) -- so a resolved alert could never promptly update the
// persisted incidentstore; only some LATER, unrelated firing alert's own
// re-scan would eventually catch up to reality. A resolved alert in this
// server's own namespace must trigger the exact same fresh
// collect-analyze-persist pass a firing one does.
func TestResolvedAlertAlsoTriggersAFreshInvestigation(t *testing.T) {
	wait, notify := waitForNotify(t, 5*time.Second)
	h, token, store := newTestHandler(t, notify)
	srv := httptest.NewServer(h)
	defer srv.Close()

	body := `{"alerts":[{"status":"resolved","labels":{"namespace":"demo","pod":"checkout"}}]}`
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/alertmanager-webhook", bytes.NewReader([]byte(body)))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]int
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if out["accepted"] != 1 {
		t.Fatalf("expected a resolved alert in this server's own namespace to be accepted, got %d", out["accepted"])
	}

	accepted, notifyErr, called := wait()
	if !called {
		t.Fatal("expected Notify to be called after the background investigation finished for a resolved alert too")
	}
	if accepted != 1 || notifyErr != nil {
		t.Fatalf("expected accepted=1 and no error, got accepted=%d err=%v", accepted, notifyErr)
	}

	records, err := store.List(context.Background(), incidentstore.ListFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].Namespace != "demo" || records[0].ResourceName != "checkout" {
		t.Fatalf("expected the same fresh re-scan a firing alert would trigger, got %+v", records)
	}
}

// TestAlertWithUnrecognizedStatusIsIgnored confirms status filtering
// still exists for a value that is neither "firing" nor "resolved" --
// the fix is "accept firing AND resolved," not "accept everything."
func TestAlertWithUnrecognizedStatusIsIgnored(t *testing.T) {
	wait, notify := waitForNotify(t, 500*time.Millisecond)
	h, token, _ := newTestHandler(t, notify)
	srv := httptest.NewServer(h)
	defer srv.Close()

	body := `{"alerts":[{"status":"suppressed","labels":{"namespace":"demo","pod":"checkout"}}]}`
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/alertmanager-webhook", bytes.NewReader([]byte(body)))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]int
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if out["accepted"] != 0 {
		t.Fatalf("expected an unrecognized alert status to never be accepted, got %d", out["accepted"])
	}
	if _, _, called := wait(); called {
		t.Fatal("an unrecognized-status-only batch (accepted=0) must never invoke the investigation/Notify path at all")
	}
}

func TestAlertForAnotherNamespaceIsFilteredOut(t *testing.T) {
	wait, notify := waitForNotify(t, 500*time.Millisecond)
	h, token, store := newTestHandler(t, notify)
	srv := httptest.NewServer(h)
	defer srv.Close()

	body := `{"alerts":[{"status":"firing","labels":{"namespace":"some-other-namespace","pod":"evil"}}]}`
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/alertmanager-webhook", bytes.NewReader([]byte(body)))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]int
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if out["accepted"] != 0 {
		t.Fatalf("expected an alert for a different namespace to never be accepted, got %d", out["accepted"])
	}
	if _, _, called := wait(); called {
		t.Fatal("a fully-filtered batch must never invoke the investigation/Notify path")
	}
	records, err := store.List(context.Background(), incidentstore.ListFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 0 {
		t.Fatalf("this server's own namespace-scoped ServiceAccount must never collect outside its namespace, got %d persisted records", len(records))
	}
}

func TestServeRejectsNonLoopbackByDefault(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	if err := Serve(context.Background(), "0.0.0.0:0", h, false, nil); err == nil {
		t.Fatal("expected a non-loopback bind to be rejected by default")
	}
}
