// Package genericwebhook is a source-agnostic authenticated receiver for
// signals without a dedicated adapter. Each request carries an
// HMAC-SHA256 signature over "<X-K8G-Timestamp>.<body>" (the scheme
// internal/notify.Webhook uses for outbound deliveries). The timestamp must
// be fresh and each signature is accepted only once, which gives replay
// protection within the freshness window. Callers are rate-limited by
// remote address before signature checks, so a flood cannot become an
// unbounded collection trigger.
//
// Options.Handle decides what an accepted event does; "generic-webhook-serve"
// wires it to the collect-analyze-persist pipeline.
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

	"github.com/luiscorreiaOps/K8G/internal/httpserve"
	"github.com/luiscorreiaOps/K8G/internal/logx"
)

// maxBodyBytes caps the request body regardless of Content-Length.
const maxBodyBytes = 1 << 20

// maxEventLen bounds the "event" label, a short identifier that Handle
// may log.
const maxEventLen = 128

// maxClockSkew is how far in the future a timestamp may be; more suggests a
// bad clock or requests pre-signed for later replay.
const maxClockSkew = 1 * time.Minute

// maxAge is how far into the past a request's timestamp may be before it
// is rejected as stale.
const maxAge = 5 * time.Minute

// replaySweepBound caps the replay table. Entries older than maxAge are
// swept on each request; once full, new signatures are rejected rather
// than growing the map.
const replaySweepBound = 10000

// DefaultRateLimit and DefaultRateLimitWindow apply when Options leaves
// RateLimit or RateLimitWindow unset.
const (
	DefaultRateLimit       = 30
	DefaultRateLimitWindow = time.Minute
)

type Options struct {
	// Logger reports limits that refused work and timeouts that cut it
	// short (rate limited); nil discards them.
	Logger *logx.Logger

	// Secret is the shared HMAC-SHA256 key every request must be signed
	// with. Required, at least 32 bytes.
	Secret []byte
	// Handle is called once per accepted request. An error returns HTTP
	// 500 but the request stays marked as seen: a retry must be re-signed
	// with a new timestamp, so a replay cannot retry a failed side effect.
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

// sign returns hex(HMAC-SHA256(secret, "<timestamp>.<body>")). Signing the
// timestamp prevents replaying a captured body under a new timestamp.
func (h *Handler) sign(timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, h.options.Secret)
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// maxTrackedSources bounds the per-source rate limit table.
const maxTrackedSources = 4096

func (h *Handler) allow(remoteAddr string, now time.Time) bool {
	h.rlMu.Lock()
	defer h.rlMu.Unlock()
	for k, w := range h.windows {
		if now.Sub(w.start) > h.options.RateLimitWindow {
			delete(h.windows, k)
		}
	}
	w, ok := h.windows[remoteAddr]
	if !ok && len(h.windows) >= maxTrackedSources {
		// Too many distinct sources inside one window: refuse new ones
		// rather than grow without bound.
		return false
	}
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

// freshAndUnseen reports whether timestamp is within the freshness window
// and signature has not been accepted before, recording it if so. This
// catches a verbatim resend that still carries a fresh timestamp.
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
		h.options.Logger.WarnEvery("rate", "a source exceeded %d requests per %s, or %d sources are already tracked; requests are refused with 429", h.options.RateLimit, h.options.RateLimitWindow, maxTrackedSources)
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
	err = h.options.Handle(ctx, payload.Event, payload.Data)
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		h.options.Logger.WarnEvery("timeout", "handling an event hit the %s timeout (raise --timeout)", h.options.Timeout)
	}
	if err != nil {
		// The handler logs its own error; the sender learns only that the
		// event failed, not cluster, file or database details.
		http.Error(w, "handler failed; see the receiver's log", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

// Serve binds and serves h on a literal loopback IP unless
// allowNonLoopback is set.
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
	listener, err := httpserve.Listen(address)
	if err != nil {
		return err
	}
	server := &http.Server{Handler: logx.AccessLog(h.options.Logger, h), ErrorLog: logx.ServerErrorLog(h.options.Logger), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192, BaseContext: func(net.Listener) context.Context { return ctx }}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = server.Shutdown(shutdown) // Serve reports the outcome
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
