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

// countingNotify returns a Notify callback that records every call
// (unlike waitForNotify, which assumes exactly one), plus a poll helper
// that waits until at least n calls have landed or the timeout expires.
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

// TestDuplicateFingerprintWithinWindowIsNotReinvestigated reproduces the
// gap this project's own FALTA review found: Alertmanager routinely
// re-POSTs the exact same still-firing alert (group_interval,
// repeat_interval, or an unrelated alert in the same group changing)
// without anything new to report, and each delivery used to kick off a
// brand new full-cluster collection. An exact repeat of the same
// (fingerprint, status) within dedupWindow must only trigger one
// investigation, even though every delivery is still "accepted" in the
// HTTP response.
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

// TestStatusTransitionAlwaysTriggersEvenForSameFingerprint confirms the
// dedup key includes status: a real firing->resolved transition for the
// exact same alert must never be swallowed by the duplicate-suppression
// meant only for exact repeats.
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

// TestConcurrentInvestigationsAreCoalesced reproduces the other half of
// the same gap: a burst of webhook deliveries arriving while a
// collect-analyze-persist pass is still in flight used to spawn an
// unbounded number of concurrent full-cluster collections. A second
// delivery arriving mid-investigation must be coalesced (dropped, not
// queued) rather than starting a second concurrent collection.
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

// TestPendingInvestigationClearedAfterSuccess confirms the durable marker
// set before an investigation starts is gone once it returns -- it must
// not accumulate forever, or every restart would re-trigger a stale,
// already-handled investigation.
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

// TestResumeReinvestigatesAfterSimulatedRestart reproduces the gap this
// feature closes: a process killed between accepting a webhook and its
// spawned investigation returning used to lose that investigation forever
// (the in-memory inFlight guard and lastSeen dedup map do not survive a
// restart). Opening a fresh Store against the same on-disk file a second
// Handler instance is built against simulates exactly that restart.
func TestResumeReinvestigatesAfterSimulatedRestart(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "incidents.db")
	store1, err := incidentstore.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	// Simulates the process being killed after accepting a webhook (which
	// durably marks an investigation owed) but before that investigation
	// ever ran to completion -- store1 is closed with the marker still set,
	// exactly as an unclean process exit would leave it.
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

// TestResumeIsNoopWhenNothingPending confirms the common case (a clean
// shutdown, or a process that has never had a webhook delivered) never
// spuriously re-triggers an investigation on startup.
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
	if err := Serve(context.Background(), "0.0.0.0:0", h, false, nil); err == nil {
		t.Fatal("expected a non-loopback bind to be rejected by default")
	}
}
