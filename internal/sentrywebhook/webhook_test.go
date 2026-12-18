package sentrywebhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
)

func testSecret() []byte {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i)
	}
	return raw
}

func sign(secret, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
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
		{Secret: []byte("short"), Namespace: "demo", Timeout: time.Second, Collect: okCollect, Store: store},
		{Secret: testSecret(), Namespace: "", Timeout: time.Second, Collect: okCollect, Store: store},
		{Secret: testSecret(), Namespace: "demo", Timeout: 0, Collect: okCollect, Store: store},
		{Secret: testSecret(), Namespace: "demo", Timeout: time.Second, Collect: nil, Store: store},
		{Secret: testSecret(), Namespace: "demo", Timeout: time.Second, Collect: okCollect, Store: nil},
	}
	for i, c := range cases {
		if _, err := New(c); err == nil {
			t.Fatalf("case %d: expected invalid options to be rejected", i)
		}
	}
}

func newTestHandler(t *testing.T, notify func(int, error)) (*Handler, []byte, *incidentstore.Store) {
	t.Helper()
	secret := testSecret()
	store := openTestStore(t)
	h, err := New(Options{Secret: secret, Namespace: "demo", Timeout: 5 * time.Second, Collect: okCollect, Store: store, Notify: notify})
	if err != nil {
		t.Fatal(err)
	}
	return h, secret, store
}

func post(t *testing.T, srv *httptest.Server, secret []byte, resource, body string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/sentry-webhook", bytes.NewReader([]byte(body)))
	if resource != "" {
		req.Header.Set("Sentry-Hook-Resource", resource)
	}
	req.Header.Set("Sentry-Hook-Signature", sign(secret, []byte(body)))
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestServeHTTPRequiresResourceHeader(t *testing.T) {
	wait, notify := waitForNotify(t, 5*time.Second)
	h, secret, _ := newTestHandler(t, notify)
	srv := httptest.NewServer(h)
	defer srv.Close()
	body := `{"action":"created","data":{"issue":{"id":"1","tags":[["namespace","demo"]]}}}`

	if resp := post(t, srv, secret, "", body); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing resource header: got %d", resp.StatusCode)
	}
	if resp := post(t, srv, secret, "error", body); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("wrong resource header: got %d", resp.StatusCode)
	}
	if resp := post(t, srv, secret, "issue", body); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("correct resource header: got %d", resp.StatusCode)
	}
	// The third request above triggers a real async h.investigate goroutine
	// (valid resource + first sighting of this issue ID) -- wait for it to
	// finish before returning, otherwise it can still be writing to the
	// store when t.Cleanup closes it and removes the backing TempDir.
	if _, _, called := wait(); !called {
		t.Fatal("expected Notify to be called after the background investigation finished")
	}
}

func TestServeHTTPRequiresValidSignature(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	srv := httptest.NewServer(h)
	defer srv.Close()
	body := `{"action":"created","data":{"issue":{"id":"1","tags":[["namespace","demo"]]}}}`

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/sentry-webhook", bytes.NewReader([]byte(body)))
	req.Header.Set("Sentry-Hook-Resource", "issue")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing signature: got %d", resp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/sentry-webhook", bytes.NewReader([]byte(body)))
	req.Header.Set("Sentry-Hook-Resource", "issue")
	req.Header.Set("Sentry-Hook-Signature", "deadbeef")
	resp, err = srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong signature: got %d", resp.StatusCode)
	}
}

func TestServeHTTPRejectsWrongPathAndMethod(t *testing.T) {
	h, secret, _ := newTestHandler(t, nil)
	srv := httptest.NewServer(h)
	defer srv.Close()
	body := `{"action":"created","data":{"issue":{"id":"1","tags":[["namespace","demo"]]}}}`

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/wrong", bytes.NewReader([]byte(body)))
	req.Header.Set("Sentry-Hook-Resource", "issue")
	req.Header.Set("Sentry-Hook-Signature", sign(secret, []byte(body)))
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("wrong path: got %d", resp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodGet, srv.URL+"/sentry-webhook", nil)
	req.Header.Set("Sentry-Hook-Resource", "issue")
	resp, err = srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("wrong method: got %d", resp.StatusCode)
	}
}

func TestServeHTTPRejectsOversizedAndInvalidBody(t *testing.T) {
	h, secret, _ := newTestHandler(t, nil)
	srv := httptest.NewServer(h)
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/sentry-webhook", bytes.NewReader([]byte("not json")))
	req.Header.Set("Sentry-Hook-Resource", "issue")
	req.Header.Set("Sentry-Hook-Signature", sign(secret, []byte("not json")))
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid json: got %d", resp.StatusCode)
	}

	oversized := bytes.Repeat([]byte("a"), maxBodyBytes+1)
	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/sentry-webhook", bytes.NewReader(oversized))
	req.Header.Set("Sentry-Hook-Resource", "issue")
	req.Header.Set("Sentry-Hook-Signature", sign(secret, oversized))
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

func TestCreatedIssueInOwnNamespaceTriggersPersistedIncident(t *testing.T) {
	wait, notify := waitForNotify(t, 5*time.Second)
	h, secret, store := newTestHandler(t, notify)
	srv := httptest.NewServer(h)
	defer srv.Close()

	body := `{"action":"created","data":{"issue":{"id":"issue-1","tags":[["namespace","demo"]]}}}`
	resp := post(t, srv, secret, "issue", body)
	var out map[string]int
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if out["accepted"] != 1 {
		t.Fatalf("expected a created issue in this server's own namespace to be accepted, got %d", out["accepted"])
	}

	accepted, notifyErr, called := wait()
	if !called {
		t.Fatal("expected Notify to be called after the background investigation finished")
	}
	if accepted != 1 || notifyErr != nil {
		t.Fatalf("expected accepted=1 and no error, got accepted=%d err=%v", accepted, notifyErr)
	}

	incidentsOut, err := store.List(context.Background(), incidentstore.ListFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(incidentsOut) == 0 {
		t.Fatal("expected the investigation to persist at least one incident")
	}
}

// TestResolvedIssueAlsoTriggersAFreshInvestigation mirrors
// internal/alertwebhook's own resolved-alert test: a resolved Sentry issue
// carries no new evidence of its own, but the persisted incident still
// needs a fresh collect-analyze-persist pass to promptly reflect the
// resolution.
func TestResolvedIssueAlsoTriggersAFreshInvestigation(t *testing.T) {
	wait, notify := waitForNotify(t, 5*time.Second)
	h, secret, _ := newTestHandler(t, notify)
	srv := httptest.NewServer(h)
	defer srv.Close()

	body := `{"action":"resolved","data":{"issue":{"id":"issue-1","tags":[["namespace","demo"]]}}}`
	resp := post(t, srv, secret, "issue", body)
	var out map[string]int
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if out["accepted"] != 1 {
		t.Fatalf("expected a resolved issue in this server's own namespace to be accepted, got %d", out["accepted"])
	}
	if _, _, called := wait(); !called {
		t.Fatal("expected Notify to be called after the background investigation finished for a resolved issue too")
	}
}

func TestIgnoredAndAssignedActionsAreNeverAccepted(t *testing.T) {
	h, secret, _ := newTestHandler(t, nil)
	srv := httptest.NewServer(h)
	defer srv.Close()

	for _, action := range []string{"ignored", "assigned", "something-unknown"} {
		body := `{"action":"` + action + `","data":{"issue":{"id":"issue-1","tags":[["namespace","demo"]]}}}`
		resp := post(t, srv, secret, "issue", body)
		var out map[string]int
		_ = json.NewDecoder(resp.Body).Decode(&out)
		if out["accepted"] != 0 {
			t.Fatalf("action %q: expected it never to be accepted, got %d", action, out["accepted"])
		}
	}
}

func TestNamespaceMismatchIsSkippedAndAbsentNamespaceIsAccepted(t *testing.T) {
	wait, notify := waitForNotify(t, 5*time.Second)
	h, secret, _ := newTestHandler(t, notify)
	srv := httptest.NewServer(h)
	defer srv.Close()

	mismatch := `{"action":"created","data":{"issue":{"id":"issue-1","tags":[["namespace","other"]]}}}`
	resp := post(t, srv, secret, "issue", mismatch)
	var out map[string]int
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if out["accepted"] != 0 {
		t.Fatalf("expected a different namespace's issue to be skipped, got %d", out["accepted"])
	}

	absent := `{"action":"created","data":{"issue":{"id":"issue-2","tags":[]}}}`
	resp = post(t, srv, secret, "issue", absent)
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if out["accepted"] != 1 {
		t.Fatalf("expected an issue with no namespace tag to be accepted, got %d", out["accepted"])
	}
	// Wait for the background investigation triggered by the accepted
	// delivery to finish before the test's store is closed -- otherwise
	// its goroutine can still be writing when t.Cleanup closes the store.
	if _, _, called := wait(); !called {
		t.Fatal("expected Notify to be called after the background investigation finished")
	}
}

func countingNotify() (notify func(int, error), count func() int, waitForAtLeast func(n int, timeout time.Duration) bool) {
	var mu sync.Mutex
	var calls int
	notify = func(int, error) {
		mu.Lock()
		calls++
		mu.Unlock()
	}
	count = func() int {
		mu.Lock()
		defer mu.Unlock()
		return calls
	}
	waitForAtLeast = func(n int, timeout time.Duration) bool {
		deadline := time.Now().Add(timeout)
		for time.Now().Before(deadline) {
			if count() >= n {
				return true
			}
			time.Sleep(5 * time.Millisecond)
		}
		return false
	}
	return
}

// TestDuplicateDeliveryWithinWindowIsNotReinvestigated confirms the
// receipt-time dedup window suppresses an exact repeat delivery of the
// same (issue ID, action) -- noise suppression for Sentry's own routine
// redeliveries, documented in package doc as NOT a replay-protection
// mechanism (Sentry's signing scheme has no timestamp to bind against).
func TestDuplicateDeliveryWithinWindowIsNotReinvestigated(t *testing.T) {
	notify, count, waitForAtLeast := countingNotify()
	h, secret, _ := newTestHandler(t, notify)
	srv := httptest.NewServer(h)
	defer srv.Close()

	body := `{"action":"created","data":{"issue":{"id":"issue-1","tags":[["namespace","demo"]]}}}`
	if resp := post(t, srv, secret, "issue", body); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("first delivery: got %d", resp.StatusCode)
	}
	if !waitForAtLeast(1, 5*time.Second) {
		t.Fatal("expected the first delivery to trigger exactly one investigation")
	}
	if resp := post(t, srv, secret, "issue", body); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("duplicate delivery: got %d", resp.StatusCode)
	}
	time.Sleep(200 * time.Millisecond)
	if n := count(); n != 1 {
		t.Fatalf("expected the duplicate (same issue+action, within dedupWindow) to trigger no additional investigation, got %d total", n)
	}
}

// TestActionTransitionAlwaysTriggersEvenForSameIssue confirms the dedup
// key includes the action: a real created->resolved transition for the
// same issue must never be swallowed by the duplicate suppression meant
// only for exact repeats.
func TestActionTransitionAlwaysTriggersEvenForSameIssue(t *testing.T) {
	notify, count, waitForAtLeast := countingNotify()
	h, secret, _ := newTestHandler(t, notify)
	srv := httptest.NewServer(h)
	defer srv.Close()

	created := `{"action":"created","data":{"issue":{"id":"issue-1","tags":[["namespace","demo"]]}}}`
	resolved := `{"action":"resolved","data":{"issue":{"id":"issue-1","tags":[["namespace","demo"]]}}}`
	post(t, srv, secret, "issue", created)
	if !waitForAtLeast(1, 5*time.Second) {
		t.Fatal("expected the created delivery to trigger an investigation")
	}
	post(t, srv, secret, "issue", resolved)
	if !waitForAtLeast(2, 5*time.Second) {
		t.Fatalf("expected a status transition for the same issue to trigger its own investigation, got %d total", count())
	}
}

func TestResumeReinvestigatesAfterSimulatedRestart(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "incidents.db")
	store1, err := incidentstore.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	// Simulates the process being killed after accepting a webhook (which
	// durably marks an investigation owed) but before that investigation
	// ever ran to completion -- store1 is closed with the marker still
	// set, exactly as an unclean process exit would leave it.
	if err := store1.SetPendingInvestigation(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := store1.Close(); err != nil {
		t.Fatal(err)
	}

	store2, err := incidentstore.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store2.Close()
	wait, notify := waitForNotify(t, 5*time.Second)
	h, err := New(Options{Secret: testSecret(), Namespace: "demo", Timeout: 5 * time.Second, Collect: okCollect, Store: store2, Notify: notify})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Resume(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, _, called := wait(); !called {
		t.Fatal("expected Resume to re-trigger the owed investigation left pending by the simulated restart")
	}
}
