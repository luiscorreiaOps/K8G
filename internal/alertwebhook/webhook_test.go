package alertwebhook

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/luiscorreiaOps/K8G/internal/servetls"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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

// TestResolvedAlertAlsoTriggersAFreshInvestigation checks that a
// resolved-only batch triggers a re-scan, which is what lets the store
// resolve the persisted incident promptly.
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

// countingNotify returns a Notify callback that records every call, plus
// a helper that waits until at least n calls have landed or timeout.
func countingNotify() (notify func(int, error), count func() int, waitForAtLeast func(n int, timeout time.Duration) bool) {
	var mu sync.Mutex
	var calls []struct {
		accepted int
		err      error
	}
	notify = func(a int, e error) {
		mu.Lock()
		calls = append(calls, struct {
			accepted int
			err      error
		}{a, e})
		mu.Unlock()
	}
	count = func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(calls)
	}
	waitForAtLeast = func(n int, timeout time.Duration) bool {
		deadline := time.Now().Add(timeout)
		for time.Now().Before(deadline) {
			if count() >= n {
				return true
			}
			time.Sleep(5 * time.Millisecond)
		}
		return count() >= n
	}
	return notify, count, waitForAtLeast
}

func postAlert(t *testing.T, srv *httptest.Server, token, body string) int {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/alertmanager-webhook", bytes.NewReader([]byte(body)))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode
}

// TestDuplicateFingerprintWithinWindowIsNotReinvestigated checks that
// Alertmanager re-deliveries of the same (fingerprint, status) within
// dedupWindow trigger one investigation while each is still accepted.
func TestDuplicateFingerprintWithinWindowIsNotReinvestigated(t *testing.T) {
	notify, count, waitForAtLeast := countingNotify()
	h, token, _ := newTestHandler(t, notify)
	srv := httptest.NewServer(h)
	defer srv.Close()

	body := `{"alerts":[{"status":"firing","fingerprint":"fp-1","labels":{"namespace":"demo","pod":"checkout"}}]}`
	if status := postAlert(t, srv, token, body); status != http.StatusAccepted {
		t.Fatalf("first delivery: got %d", status)
	}
	if !waitForAtLeast(1, 5*time.Second) {
		t.Fatal("expected the first delivery to trigger exactly one investigation")
	}
	if status := postAlert(t, srv, token, body); status != http.StatusAccepted {
		t.Fatalf("duplicate delivery: got %d", status)
	}
	time.Sleep(200 * time.Millisecond)
	if n := count(); n != 1 {
		t.Fatalf("expected the duplicate (same fingerprint+status, within dedupWindow) to trigger no additional investigation, got %d total", n)
	}
}

func TestStatusTransitionAlwaysTriggersEvenForSameFingerprint(t *testing.T) {
	notify, _, waitForAtLeast := countingNotify()
	h, token, _ := newTestHandler(t, notify)
	srv := httptest.NewServer(h)
	defer srv.Close()

	firing := `{"alerts":[{"status":"firing","fingerprint":"fp-2","labels":{"namespace":"demo","pod":"checkout"}}]}`
	resolved := `{"alerts":[{"status":"resolved","fingerprint":"fp-2","labels":{"namespace":"demo","pod":"checkout"}}]}`
	if status := postAlert(t, srv, token, firing); status != http.StatusAccepted {
		t.Fatalf("firing delivery: got %d", status)
	}
	if !waitForAtLeast(1, 5*time.Second) {
		t.Fatal("expected the firing delivery to trigger an investigation")
	}
	if status := postAlert(t, srv, token, resolved); status != http.StatusAccepted {
		t.Fatalf("resolved delivery: got %d", status)
	}
	if !waitForAtLeast(2, 5*time.Second) {
		t.Fatal("expected the resolved transition for the same fingerprint to still trigger a second, independent investigation")
	}
}

// TestConcurrentInvestigationsAreCoalesced checks that a delivery arriving
// mid-investigation is dropped, not queued, so no second collection runs.
func TestConcurrentInvestigationsAreCoalesced(t *testing.T) {
	var calls int32
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	collect := func(context.Context) (domain.Bundle, error) {
		n := atomic.AddInt32(&calls, 1)
		if n == 1 {
			entered <- struct{}{}
			<-release
		}
		return testBundle(), nil
	}
	notify, count, waitForAtLeast := countingNotify()
	token := testToken()
	store := openTestStore(t)
	h, err := New(Options{Token: token, Namespace: "demo", Timeout: 5 * time.Second, Collect: collect, Store: store, Notify: notify})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	bodyA := `{"alerts":[{"status":"firing","fingerprint":"fp-a","labels":{"namespace":"demo","pod":"checkout"}}]}`
	if status := postAlert(t, srv, token, bodyA); status != http.StatusAccepted {
		t.Fatalf("first delivery: got %d", status)
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("expected the first investigation to start collecting")
	}

	bodyB := `{"alerts":[{"status":"firing","fingerprint":"fp-b","labels":{"namespace":"demo","pod":"checkout"}}]}`
	if status := postAlert(t, srv, token, bodyB); status != http.StatusAccepted {
		t.Fatalf("second delivery (different fingerprint, concurrent): got %d", status)
	}
	time.Sleep(200 * time.Millisecond)
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Fatalf("expected the concurrent second delivery to be coalesced (no second Collect call) while the first is in flight, got %d Collect calls", n)
	}

	close(release)
	if !waitForAtLeast(1, 5*time.Second) {
		t.Fatal("expected the first investigation to eventually finish and Notify")
	}
	time.Sleep(100 * time.Millisecond)
	if n := count(); n != 1 {
		t.Fatalf("expected exactly one investigation to have run end-to-end (the coalesced one never called Notify), got %d", n)
	}
}

// TestPendingInvestigationClearedAfterSuccess: a marker left set would
// re-trigger a stale investigation on every restart.
func TestPendingInvestigationClearedAfterSuccess(t *testing.T) {
	wait, notify := waitForNotify(t, 5*time.Second)
	h, token, store := newTestHandler(t, notify)
	srv := httptest.NewServer(h)
	defer srv.Close()

	body := `{"alerts":[{"status":"firing","labels":{"namespace":"demo","pod":"checkout"}}]}`
	if status := postAlert(t, srv, token, body); status != http.StatusAccepted {
		t.Fatalf("expected 202, got %d", status)
	}
	if _, _, called := wait(); !called {
		t.Fatal("expected Notify to be called after the background investigation finished")
	}

	pending, err := store.HasPendingInvestigation(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if pending {
		t.Fatal("expected the durable pending-investigation marker to be cleared once the investigation returned")
	}
}

// TestResumeReinvestigatesAfterSimulatedRestart simulates a restart by
// opening a second Store and Handler on the same on-disk file.
func TestResumeReinvestigatesAfterSimulatedRestart(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "incidents.db")
	store1, err := incidentstore.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	// Close store1 with the pending marker still set, as an unclean exit
	// would leave it.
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
	t.Cleanup(func() { store2.Close() })
	wait, notify := waitForNotify(t, 5*time.Second)
	h, err := New(Options{Token: testToken(), Namespace: "demo", Timeout: 5 * time.Second, Collect: okCollect, Store: store2, Notify: notify})
	if err != nil {
		t.Fatal(err)
	}

	if err := h.Resume(context.Background()); err != nil {
		t.Fatal(err)
	}
	accepted, notifyErr, called := wait()
	if !called {
		t.Fatal("expected Resume to re-trigger the investigation left pending by the simulated prior run")
	}
	if accepted != 1 {
		t.Fatalf("expected Resume's catch-up investigation to report 1, got %d", accepted)
	}
	if notifyErr != nil {
		t.Fatalf("expected no error, got %v", notifyErr)
	}

	pending, err := store2.HasPendingInvestigation(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if pending {
		t.Fatal("expected Resume's own investigation to clear the marker once it returned")
	}
}

func TestResumeIsNoopWhenNothingPending(t *testing.T) {
	notify, count, _ := countingNotify()
	h, _, _ := newTestHandler(t, notify)
	if err := h.Resume(context.Background()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if n := count(); n != 0 {
		t.Fatalf("expected Resume to be a no-op with nothing pending, got %d investigation(s)", n)
	}
}

func TestServeRejectsNonLoopbackByDefault(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	if err := Serve(context.Background(), "0.0.0.0:0", h, false, servetls.Config{}, nil); err == nil {
		t.Fatal("expected a non-loopback bind to be rejected by default")
	}
}

// TestDedupMemoryIsBounded: every distinct fingerprint used to be kept for
// the whole dedup window, and each alert swept the whole map, so requests
// full of new fingerprints grew it without limit and cost quadratic time
// under the lock.
func TestDedupMemoryIsBounded(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	now := time.Now()
	for i := range 3 * maxDedupEntries {
		if !h.shouldTrigger(fmt.Sprintf("%016x", i), "firing", now) {
			t.Fatalf("an unseen fingerprint did not trigger at %d", i)
		}
	}
	if n := len(h.lastSeen); n > maxDedupEntries {
		t.Fatalf("dedup map holds %d entries, bound is %d", n, maxDedupEntries)
	}
	if h.shouldTrigger(fmt.Sprintf("%016x", 1), "firing", now) {
		t.Fatal("a remembered repeat triggered again")
	}
	if !h.shouldTrigger(strings.Repeat("f", maxFingerprintBytes+1), "firing", now) || len(h.lastSeen) > maxDedupEntries {
		t.Fatal("an oversized fingerprint must trigger without being remembered")
	}
	h.sweep(now.Add(dedupWindow + time.Second))
	if n := len(h.lastSeen); n != 0 {
		t.Fatalf("%d expired entries survived the sweep", n)
	}
}

// TestServeWaitsForTheInvestigationItStarted: the investigation runs
// after the response; Serve returned at shutdown without waiting, and the
// caller then closed the store under it.
func TestServeWaitsForTheInvestigationItStarted(t *testing.T) {
	release := make(chan struct{})
	collecting := make(chan struct{})
	finished := make(chan struct{})
	store := openTestStore(t)
	h, err := New(Options{Token: testToken(), Namespace: "demo", Timeout: 5 * time.Second, Store: store,
		Collect: func(ctx context.Context) (domain.Bundle, error) {
			close(collecting)
			<-release
			return okCollect(ctx)
		},
		Notify: func(int, error) { close(finished) }})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	addr := make(chan string, 1)
	served := make(chan struct{})
	go func() {
		_ = Serve(ctx, "127.0.0.1:0", h, false, servetls.Config{}, func(a string) { addr <- a })
		close(served)
	}()
	body := `{"alerts":[{"status":"firing","fingerprint":"a1","labels":{"namespace":"demo"}}]}`
	req, _ := http.NewRequest(http.MethodPost, "http://"+<-addr+"/alertmanager-webhook", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+testToken())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	<-collecting
	cancel()
	select {
	case <-served:
		t.Fatal("Serve returned while the investigation it started was still running")
	case <-time.After(300 * time.Millisecond):
	}
	close(release)
	<-finished
	select {
	case <-served:
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after the investigation finished")
	}
}
