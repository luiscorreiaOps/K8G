package genericwebhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

const testSecret = "01234567890123456789012345678901"

func sign(secret, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func newTestHandler(t *testing.T, handle func(ctx context.Context, event string, data json.RawMessage) error) *Handler {
	t.Helper()
	if handle == nil {
		handle = func(context.Context, string, json.RawMessage) error { return nil }
	}
	h, err := New(Options{Secret: []byte(testSecret), Handle: handle, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func signedRequest(t *testing.T, secret string, ts time.Time, body []byte) *http.Request {
	t.Helper()
	timestamp := strconv.FormatInt(ts.Unix(), 10)
	req := httptest.NewRequest(http.MethodPost, "/generic-webhook", strings.NewReader(string(body)))
	req.Header.Set("X-K8G-Timestamp", timestamp)
	req.Header.Set("X-K8G-Signature", "sha256="+sign(secret, timestamp, body))
	req.RemoteAddr = "203.0.113.5:12345"
	return req
}

func TestValidSignedRequestIsAccepted(t *testing.T) {
	var gotEvent string
	h := newTestHandler(t, func(_ context.Context, event string, data json.RawMessage) error {
		gotEvent = event
		return nil
	})
	body := []byte(`{"event":"custom-detector","data":{"foo":"bar"}}`)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, signedRequest(t, testSecret, time.Now(), body))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", rec.Code, rec.Body.String())
	}
	if gotEvent != "custom-detector" {
		t.Fatalf("expected Handle to receive the event, got %q", gotEvent)
	}
}

func TestInvalidSignatureIsRejected(t *testing.T) {
	h := newTestHandler(t, nil)
	body := []byte(`{"event":"x","data":{}}`)
	req := signedRequest(t, "wrong-secret-that-is-at-least-32b", time.Now(), body)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for a wrong signature, got %d", rec.Code)
	}
}

func TestTamperedBodyFailsSignatureCheck(t *testing.T) {
	h := newTestHandler(t, nil)
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	original := []byte(`{"event":"x","data":{}}`)
	req := httptest.NewRequest(http.MethodPost, "/generic-webhook", strings.NewReader(`{"event":"y","data":{}}`))
	req.Header.Set("X-K8G-Timestamp", timestamp)
	req.Header.Set("X-K8G-Signature", "sha256="+sign(testSecret, timestamp, original))
	req.RemoteAddr = "203.0.113.5:1"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for a body that does not match its own signature, got %d", rec.Code)
	}
}

func TestStaleTimestampIsRejected(t *testing.T) {
	h := newTestHandler(t, nil)
	body := []byte(`{"event":"x","data":{}}`)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, signedRequest(t, testSecret, time.Now().Add(-10*time.Minute), body))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for a stale timestamp, got %d", rec.Code)
	}
}

func TestFutureDatedTimestampIsRejected(t *testing.T) {
	h := newTestHandler(t, nil)
	body := []byte(`{"event":"x","data":{}}`)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, signedRequest(t, testSecret, time.Now().Add(10*time.Minute), body))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for a future-dated timestamp, got %d", rec.Code)
	}
}

func TestExactReplayWithinFreshnessWindowIsRejected(t *testing.T) {
	calls := 0
	h := newTestHandler(t, func(context.Context, string, json.RawMessage) error {
		calls++
		return nil
	})
	body := []byte(`{"event":"x","data":{}}`)
	ts := time.Now()
	first := httptest.NewRecorder()
	h.ServeHTTP(first, signedRequest(t, testSecret, ts, body))
	if first.Code != http.StatusAccepted {
		t.Fatalf("expected the first delivery to be accepted, got %d", first.Code)
	}
	// Resend the identical request within the freshness window; it must be
	// rejected as a replay.
	second := httptest.NewRecorder()
	h.ServeHTTP(second, signedRequest(t, testSecret, ts, body))
	if second.Code != http.StatusUnauthorized {
		t.Fatalf("expected the replayed request to be rejected, got %d", second.Code)
	}
	if calls != 1 {
		t.Fatalf("expected Handle to run exactly once despite the replay, ran %d times", calls)
	}
}

func TestHandlerFailureDoesNotUnmarkRequestAsSeen(t *testing.T) {
	calls := 0
	h := newTestHandler(t, func(context.Context, string, json.RawMessage) error {
		calls++
		return errUnavailable
	})
	body := []byte(`{"event":"x","data":{}}`)
	ts := time.Now()
	first := httptest.NewRecorder()
	h.ServeHTTP(first, signedRequest(t, testSecret, ts, body))
	if first.Code != http.StatusInternalServerError {
		t.Fatalf("expected the failing handler to surface as 500, got %d", first.Code)
	}
	second := httptest.NewRecorder()
	h.ServeHTTP(second, signedRequest(t, testSecret, ts, body))
	if second.Code != http.StatusUnauthorized {
		t.Fatalf("expected a resend of the same (timestamp, signature) to be rejected as a replay even after a failed Handle, got %d", second.Code)
	}
	if calls != 1 {
		t.Fatalf("expected Handle to run exactly once, ran %d times", calls)
	}
}

func TestOversizedBodyIsRejected(t *testing.T) {
	h := newTestHandler(t, nil)
	big := make([]byte, maxBodyBytes+1024)
	for i := range big {
		big[i] = 'a'
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, signedRequest(t, testSecret, time.Now(), big))
	if rec.Code != http.StatusRequestEntityTooLarge && rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected an oversized body to be rejected, got %d", rec.Code)
	}
}

func TestEmptyOrOverlongEventIsRejected(t *testing.T) {
	h := newTestHandler(t, nil)
	cases := []string{
		`{"event":"","data":{}}`,
		`{"event":"` + strings.Repeat("x", 200) + `","data":{}}`,
	}
	for _, body := range cases {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, signedRequest(t, testSecret, time.Now(), []byte(body)))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for payload %q, got %d", body, rec.Code)
		}
	}
}

func TestRateLimitRejectsExcessRequestsFromTheSameAddress(t *testing.T) {
	h, err := New(Options{Secret: []byte(testSecret), Handle: func(context.Context, string, json.RawMessage) error { return nil }, Timeout: 5 * time.Second, RateLimit: 2, RateLimitWindow: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	accepted := 0
	rejected := 0
	for i := 0; i < 5; i++ {
		body := []byte(`{"event":"e` + strconv.Itoa(i) + `","data":{}}`)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, signedRequest(t, testSecret, time.Now(), body))
		switch rec.Code {
		case http.StatusAccepted:
			accepted++
		case http.StatusTooManyRequests:
			rejected++
		default:
			t.Fatalf("unexpected status %d on request %d: %s", rec.Code, i, rec.Body.String())
		}
	}
	if accepted != 2 || rejected != 3 {
		t.Fatalf("expected 2 accepted and 3 rate-limited, got accepted=%d rejected=%d", accepted, rejected)
	}
}

func TestMissingSignatureOrTimestampIsRejected(t *testing.T) {
	h := newTestHandler(t, nil)
	req := httptest.NewRequest(http.MethodPost, "/generic-webhook", strings.NewReader(`{"event":"x","data":{}}`))
	req.RemoteAddr = "203.0.113.5:1"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for a request with no signature/timestamp, got %d", rec.Code)
	}
}

func TestNewRejectsShortSecret(t *testing.T) {
	if _, err := New(Options{Secret: []byte("short"), Handle: func(context.Context, string, json.RawMessage) error { return nil }, Timeout: 5 * time.Second}); err == nil {
		t.Fatal("expected a secret under 32 bytes to be rejected")
	}
}

func TestNewRequiresHandle(t *testing.T) {
	if _, err := New(Options{Secret: []byte(testSecret), Timeout: 5 * time.Second}); err == nil {
		t.Fatal("expected a nil Handle to be rejected")
	}
}

type staticErr string

func (e staticErr) Error() string { return string(e) }

const errUnavailable = staticErr("handler unavailable")

func TestRateLimitTableIsBounded(t *testing.T) {
	h := newTestHandler(t, func(context.Context, string, json.RawMessage) error { return nil })
	now := time.Now()
	for i := 0; i < maxTrackedSources; i++ {
		if !h.allow(fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255), now) {
			t.Fatalf("source %d refused before the table was full", i)
		}
	}
	if h.allow("192.0.2.1", now) {
		t.Fatal("a new source beyond the table bound must be refused")
	}
	if !h.allow("10.0.0.0", now) {
		t.Fatal("an already tracked source keeps its own budget")
	}
	if !h.allow("192.0.2.1", now.Add(h.options.RateLimitWindow+time.Second)) {
		t.Fatal("expired windows must free the table")
	}
	if len(h.windows) > maxTrackedSources {
		t.Fatalf("table grew past its bound: %d", len(h.windows))
	}
}

// TestHandlerErrorIsNotSentToTheCaller: a handler error can name files,
// the database or what the cluster refused; it goes to the log only.
func TestHandlerErrorIsNotSentToTheCaller(t *testing.T) {
	h := newTestHandler(t, func(context.Context, string, json.RawMessage) error {
		return staticErr("open /srv/private/incidents.db: permission denied")
	})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, signedRequest(t, testSecret, time.Now(), []byte(`{"event":"deploy"}`)))
	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "/srv/private") {
		t.Fatalf("got %d %q", rec.Code, rec.Body.String())
	}
}
