// Package genericwebhook is a reusable, source-agnostic authenticated
// receiver for external signals that do not have a dedicated adapter of
// their own (see internal/alertwebhook for Alertmanager's own
// webhook_config payload shape, which this package does NOT replace).
// Unlike alertwebhook's static bearer token, every request here must
// carry a valid HMAC-SHA256 signature over its own body plus an
// X-K8G-Timestamp header -- the same signing primitive
// internal/notify.Webhook already uses for OUTBOUND deliveries, applied
// here to verify an INBOUND one instead. A valid signature alone is not
// enough: the timestamp must be fresh (rejecting both a stale request and
// one whose exact (timestamp, signature) pair was already accepted once,
// which is what makes a captured-and-resent request fail even within the
// freshness window, i.e. genuine replay protection, not just an
// expiry check) and the caller's address is rate-limited independent of
// signature validity, so a flood of requests -- valid or not -- cannot
// turn this receiver into an unbounded collection trigger.
//
// This package deliberately carries no opinion on what a valid signed
// event should DO: Options.Handle is the caller's own callback, so this
// receiver can front a cluster re-scan (see internal/cli's
// "generic-webhook-serve", which wires Handle to the exact same
// collect-analyze-persist pipeline alertwebhook already runs), a
// different sink (internal/incidentstore's outbox, a log), or anything
// else a future adapter needs -- the authentication, replay-protection
// and rate-limiting guarantees below apply identically regardless.
package genericwebhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// maxBodyBytes bounds how much of a request body this handler will ever
// read, independent of what the caller claims to send -- the same
// defense-in-depth already applied to every other external read in this
// project.
const maxBodyBytes = 1 << 20

// maxEventLen bounds the "event" label's length: it is a short
// identifier passed on to Options.Handle (and plausibly logged by it),
// never a place for arbitrary free text.
const maxEventLen = 128

// maxClockSkew is how far into the future a request's own timestamp may
// claim to be before it is rejected outright (a clock far ahead of this
// receiver's own is not "fresh," it is either a misconfigured clock or
// an attempt to pre-sign requests for later replay past this window).
const maxClockSkew = 1 * time.Minute

// maxAge is how far into the past a request's timestamp may be before it
// is rejected as stale.
const maxAge = 5 * time.Minute

// replaySweepBound caps how many (signature, seenAt) pairs this handler
// tracks for replay detection at once -- entries older than maxAge are
// swept opportunistically on every request, so this is only ever reached
// under a sustained flood of distinct, individually-valid-looking
// signatures within the same window, at which point new ones are
// rejected rather than growing this map without bound.
const replaySweepBound = 10000

// DefaultRateLimit and DefaultRateLimitWindow are the receiver's own
// fallback when Options leaves RateLimit unset: a generous but real cap,
// never "unbounded."
const (
	DefaultRateLimit       = 30
	DefaultRateLimitWindow = time.Minute
)

type Options struct {
	// Secret is the shared HMAC-SHA256 key every request must be signed
	// with. Required, at least 32 bytes.
	Secret []byte
	// Handle is called once per accepted (authenticated, fresh, not a
	// replay, within the rate limit) request. Its error is surfaced to
	// the caller as an HTTP 500 but does NOT retroactively un-mark the
	// request as seen -- a legitimate resend must sign a fresh request
	// with a new timestamp, exactly like any other replay-protected
	// receiver; this prevents an attacker from using repeated identical
	// deliveries to retry a side effect that intentionally failed once.
	Handle func(ctx context.Context, event string, data json.RawMessage) error
	// Timeout bounds a single Handle call.
	Timeout time.Duration
	// RateLimit and RateLimitWindow bound how many requests a single
	// remote address may make per window; 0 for either falls back to
	// DefaultRateLimit/DefaultRateLimitWindow.
	RateLimit       int
	RateLimitWindow time.Duration
}

type Handler struct {
	options Options

	mu   sync.Mutex
	seen map[string]time.Time

	rlMu    sync.Mutex
	windows map[string]*rateWindow
}

type rateWindow struct {
	start time.Time
	count int
}

func New(o Options) (*Handler, error) {
	if len(o.Secret) < 32 {
		return nil, errors.New("genericwebhook requires a Secret of at least 32 bytes")
	}
	if o.Handle == nil {
		return nil, errors.New("genericwebhook requires Handle")
	}
	if o.Timeout < time.Second || o.Timeout > 10*time.Minute {
		return nil, errors.New("genericwebhook requires a Timeout between 1s and 10m")
	}
	if o.RateLimit <= 0 {
		o.RateLimit = DefaultRateLimit
	}
	if o.RateLimitWindow <= 0 {
		o.RateLimitWindow = DefaultRateLimitWindow
	}
	return &Handler{options: o, seen: map[string]time.Time{}, windows: map[string]*rateWindow{}}, nil
}

// sign computes this handler's own expected signature for (timestamp,
// body): sha256 HMAC over the literal bytes "<timestamp>.<body>", hex
// encoded. Binding the timestamp into the signed material (rather than
// signing the body alone) is what makes a captured, unmodified body
// unable to be replayed under a DIFFERENT timestamp -- changing the
// timestamp without the secret invalidates the signature.
func (h *Handler) sign(timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, h.options.Secret)
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func (h *Handler) allow(remoteAddr string, now time.Time) bool {
	h.rlMu.Lock()
	defer h.rlMu.Unlock()
	for k, w := range h.windows {
		if now.Sub(w.start) > h.options.RateLimitWindow {
			delete(h.windows, k)
		}
	}
	w, ok := h.windows[remoteAddr]
	if !ok || now.Sub(w.start) > h.options.RateLimitWindow {
		h.windows[remoteAddr] = &rateWindow{start: now, count: 1}
		return true
	}
	if w.count >= h.options.RateLimit {
		return false
	}
	w.count++
	return true
}

// freshAndUnseen reports whether (timestamp, signature) is within this
// handler's freshness window AND has never been accepted before --
// recording it as seen when it is. A second call with the exact same
// signature, even while still inside the freshness window, returns
// false: that is the genuine replay-protection case a timestamp check
// alone cannot catch (a captured request resent verbatim, seconds
// later, still carries a "fresh" timestamp).
func (h *Handler) freshAndUnseen(signature string, timestamp time.Time, now time.Time) bool {
	if now.Sub(timestamp) > maxAge || timestamp.Sub(now) > maxClockSkew {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for k, seenAt := range h.seen {
		if now.Sub(seenAt) > maxAge {
			delete(h.seen, k)
		}
	}
	if _, ok := h.seen[signature]; ok {
		return false
	}
	if len(h.seen) >= replaySweepBound {
		return false
	}
	h.seen[signature] = now
	return true
}

type requestPayload struct {
	Event string          `json:"event"`
	Data  json.RawMessage `json:"data"`
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.URL.Path != "/generic-webhook" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	now := time.Now()
	remoteAddr, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		remoteAddr = r.RemoteAddr
	}
	if !h.allow(remoteAddr, now) {
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	timestampHeader := r.Header.Get("X-K8G-Timestamp")
	signatureHeader := strings.TrimPrefix(r.Header.Get("X-K8G-Signature"), "sha256=")
	if timestampHeader == "" || signatureHeader == "" {
		http.Error(w, "missing signature or timestamp", http.StatusUnauthorized)
		return
	}
	unixSeconds, err := strconv.ParseInt(timestampHeader, 10, 64)
	if err != nil {
		http.Error(w, "invalid timestamp", http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil {
		http.Error(w, "cannot read request body", http.StatusBadRequest)
		return
	}
	if len(body) > maxBodyBytes {
		http.Error(w, "request body exceeded size budget", http.StatusRequestEntityTooLarge)
		return
	}
	expected := h.sign(timestampHeader, body)
	if subtle.ConstantTimeCompare([]byte(expected), []byte(signatureHeader)) != 1 {
		http.Error(w, "invalid signature", http.StatusUnauthorized)
		return
	}
	if !h.freshAndUnseen(signatureHeader, time.Unix(unixSeconds, 0), now) {
		http.Error(w, "stale, future-dated, or replayed request", http.StatusUnauthorized)
		return
	}
	var payload requestPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		http.Error(w, "invalid JSON payload", http.StatusBadRequest)
		return
	}
	if payload.Event == "" || len(payload.Event) > maxEventLen {
		http.Error(w, "event must be non-empty and at most 128 bytes", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.options.Timeout)
	defer cancel()
	if err := h.options.Handle(ctx, payload.Event, payload.Data); err != nil {
		http.Error(w, "handler failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

// Serve binds and serves h, identical in shape to this project's other
// per-mode Serve functions (internal/alertwebhook, internal/metrics,
// internal/a2a, internal/localapi): loopback-only unless allowNonLoopback
// is explicitly set.
func Serve(ctx context.Context, address string, h *Handler, allowNonLoopback bool, ready func(string)) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return errors.New("listen address must include a literal IP and port")
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return errors.New("listen address must include a literal IP and port")
	}
	if !allowNonLoopback && !ip.IsLoopback() {
		return errors.New("generic-webhook server may bind only to a literal loopback IP unless --allow-nonloopback-bind is explicitly set")
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	server := &http.Server{Handler: h, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192, BaseContext: func(net.Listener) context.Context { return ctx }}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			server.Shutdown(shutdown)
		case <-done:
		}
	}()
	if ready != nil {
		ready(listener.Addr().String())
	}
	err = server.Serve(listener)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
