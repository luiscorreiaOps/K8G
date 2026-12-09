package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestSendDeliversSignedPayload(t *testing.T) {
	var gotBody []byte
	var gotSig string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		gotSig = r.Header.Get("X-K8G-Signature")
		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("unexpected content-type: %s", r.Header.Get("Content-Type"))
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	secret := []byte("s3cr3t")
	w := Webhook{URL: srv.URL, Secret: secret}
	if err := w.Send(context.Background(), "incident", map[string]string{"id": "abc"}); err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(gotBody)
	expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSig != expected {
		t.Fatalf("signature mismatch: got %s want %s", gotSig, expected)
	}
	var decoded map[string]any
	if err := json.Unmarshal(gotBody, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["event"] != "incident" {
		t.Fatalf("unexpected event: %v", decoded["event"])
	}
}

func TestSendNoSignatureHeaderWithoutSecret(t *testing.T) {
	var gotSig string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("X-K8G-Signature")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	w := Webhook{URL: srv.URL}
	if err := w.Send(context.Background(), "incident", map[string]string{"id": "abc"}); err != nil {
		t.Fatal(err)
	}
	if gotSig != "" {
		t.Fatalf("expected no signature header without a secret, got %q", gotSig)
	}
}

func TestSendRejectsInvalidURL(t *testing.T) {
	for _, u := range []string{"", "not-a-url", "ftp://example.com/hook", "http://user:pass@example.com/hook"} {
		w := Webhook{URL: u}
		if err := w.Send(context.Background(), "incident", nil); err == nil {
			t.Fatalf("expected %q to be rejected", u)
		}
	}
}

func TestSendRetriesOnServerErrorThenSucceeds(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) < 2 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	w := Webhook{URL: srv.URL, MaxAttempts: 3}
	if err := w.Send(context.Background(), "incident", nil); err != nil {
		t.Fatal(err)
	}
	if attempts.Load() != 2 {
		t.Fatalf("expected exactly 2 attempts, got %d", attempts.Load())
	}
}

func TestSendNeverRetriesClientError(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()
	w := Webhook{URL: srv.URL, MaxAttempts: 3}
	if err := w.Send(context.Background(), "incident", nil); err == nil {
		t.Fatal("expected an error for a 400 response")
	}
	if attempts.Load() != 1 {
		t.Fatalf("expected exactly 1 attempt for a 4xx (non-429) response, got %d", attempts.Load())
	}
}

func TestSendRetriesOn429(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) < 2 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	w := Webhook{URL: srv.URL, MaxAttempts: 3}
	if err := w.Send(context.Background(), "incident", nil); err != nil {
		t.Fatal(err)
	}
	if attempts.Load() != 2 {
		t.Fatalf("expected a retry on 429, got %d attempts", attempts.Load())
	}
}

func TestSendExhaustsRetriesAndReturnsError(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	w := Webhook{URL: srv.URL, MaxAttempts: 2}
	if err := w.Send(context.Background(), "incident", nil); err == nil {
		t.Fatal("expected an error after exhausting retries")
	}
	if attempts.Load() != 2 {
		t.Fatalf("expected exactly 2 attempts (MaxAttempts), got %d", attempts.Load())
	}
}

func TestSendRejectsOversizedPayload(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("server should never be contacted for an oversized payload")
	}))
	defer srv.Close()
	w := Webhook{URL: srv.URL}
	huge := make([]byte, 300<<10)
	if err := w.Send(context.Background(), "incident", map[string]string{"pad": string(huge)}); err == nil {
		t.Fatal("expected the oversized payload to be rejected before sending")
	}
}

func TestSendRespectsContextCancellationDuringBackoff(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	w := Webhook{URL: srv.URL, MaxAttempts: 5}
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	err := w.Send(ctx, "incident", nil)
	if err == nil {
		t.Fatal("expected an error when the context is cancelled mid-backoff")
	}
}

func TestDedupAllowsFirstSendAndBlocksRepeat(t *testing.T) {
	d := NewDedup(time.Minute, 10)
	now := time.Now()
	if !d.ShouldSend("fp1", now) {
		t.Fatal("first send for a fingerprint must be allowed")
	}
	if d.ShouldSend("fp1", now.Add(time.Second)) {
		t.Fatal("repeat within the TTL window must be blocked")
	}
}

func TestDedupAllowsAgainAfterTTL(t *testing.T) {
	d := NewDedup(time.Second, 10)
	now := time.Now()
	if !d.ShouldSend("fp1", now) {
		t.Fatal("first send must be allowed")
	}
	if !d.ShouldSend("fp1", now.Add(2*time.Second)) {
		t.Fatal("send after the TTL has elapsed must be allowed again")
	}
}

func TestDedupMarkFailedAllowsImmediateRetry(t *testing.T) {
	d := NewDedup(time.Minute, 10)
	now := time.Now()
	if !d.ShouldSend("fp1", now) {
		t.Fatal("first send must be allowed")
	}
	// Simulate a failed delivery attempt: the caller must be able to undo
	// the mark ShouldSend just made, so the SAME fingerprint is retried on
	// the very next sample instead of being silently discarded for the
	// rest of the TTL window just because delivery failed everywhere.
	d.MarkFailed("fp1")
	if !d.ShouldSend("fp1", now.Add(time.Second)) {
		t.Fatal("a fingerprint whose only delivery attempt failed must be retried, not discarded for the rest of the TTL window")
	}
}

func TestDedupMarkFailedOnUnknownFingerprintIsSafe(t *testing.T) {
	d := NewDedup(time.Minute, 10)
	d.MarkFailed("never-sent") // must not panic
}

func TestDedupBoundedBudgetRefusesNewFingerprintsWhenFull(t *testing.T) {
	d := NewDedup(time.Hour, 2)
	now := time.Now()
	if !d.ShouldSend("fp1", now) || !d.ShouldSend("fp2", now) {
		t.Fatal("expected the first two distinct fingerprints to be allowed")
	}
	if d.ShouldSend("fp3", now) {
		t.Fatal("expected a third fingerprint to be refused once the bounded budget is full and nothing has expired")
	}
}

func TestSendTestDeliversRealEventLabeledTest(t *testing.T) {
	var gotEvent string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var decoded map[string]any
		if err := json.Unmarshal(body, &decoded); err != nil {
			t.Fatal(err)
		}
		gotEvent, _ = decoded["event"].(string)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	if err := (Webhook{URL: srv.URL}).SendTest(context.Background()); err != nil {
		t.Fatal(err)
	}
	if gotEvent != "test" {
		t.Fatalf(`expected event "test", got %q`, gotEvent)
	}
}
