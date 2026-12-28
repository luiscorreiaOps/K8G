// Package alertwebhook receives Alertmanager webhook_config POSTs
// (https://prometheus.io/docs/alerting/latest/configuration/#webhook_config)
// and runs the read-only collect-analyze-group pipeline of "k8g incidents",
// persisting the result to an incidentstore.Store. Resolved alerts trigger
// the same re-scan as firing ones so Store.Upsert can resolve the incident
// promptly. It never starts an LLM investigation: that stays an explicit,
// human-triggered action.
package alertwebhook

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/analyzers"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/httpserve"
	"github.com/luiscorreiaOps/K8G/internal/incidents"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/logx"
)

// maxBodyBytes caps the request body regardless of Content-Length; an
// Alertmanager batch is small JSON.
const maxBodyBytes = 1 << 20

// dedupWindow suppresses repeat triggers for an unchanged (fingerprint,
// status) pair. Alertmanager re-POSTs on group_interval, repeat_interval or
// any change in the group; a status transition always triggers.
const dedupWindow = 2 * time.Minute

// maxInFlightInvestigations limits concurrent investigations so a burst of
// deliveries cannot start parallel full collections; extra requests are
// coalesced into the running one.
const maxInFlightInvestigations = 1

// alertmanagerPayload is the subset of the webhook payload this package
// reads: status, the namespace label and the opaque fingerprint.
// Annotations and other fields are never read, stored or logged.
type alertmanagerPayload struct {
	Alerts []struct {
		Status      string            `json:"status"`
		Labels      map[string]string `json:"labels"`
		Fingerprint string            `json:"fingerprint"`
	} `json:"alerts"`
}

type Options struct {
	// Logger reports limits that refused work and timeouts that cut it
	// short (rate limited); nil discards them.
	Logger *logx.Logger

	Token     string
	Namespace string
	Timeout   time.Duration
	Collect   func(context.Context) (domain.Bundle, error)
	Store     *incidentstore.Store
	// Notify, if set, is called after each background investigation with
	// the number of accepted (firing or resolved, in-namespace) alerts and
	// the collection or persistence error, if any.
	Notify func(acceptedCount int, err error)
	// TokenReviewer, if set, accepts bearer tokens in addition to Token
	// (typically internal/k8sauth.Verifier.Verify).
	TokenReviewer func(ctx context.Context, token string) (string, error)
}

type Handler struct {
	options  Options
	mu       sync.Mutex
	lastSeen map[string]time.Time
	inFlight chan struct{}
	// background tracks investigations started after a response, so
	// Serve can wait for them before the caller closes the store.
	background sync.WaitGroup
}

func New(o Options) (*Handler, error) {
	if len(o.Token) != 64 || o.Namespace == "" || o.Timeout < time.Second || o.Timeout > 10*time.Minute || o.Collect == nil || o.Store == nil {
		return nil, errors.New("invalid alertmanager-webhook server configuration")
	}
	return &Handler{options: o, lastSeen: map[string]time.Time{}, inFlight: make(chan struct{}, maxInFlightInvestigations)}, nil
}

// maxDedupEntries bounds the dedup map. A request body holds thousands of
// alerts at most, but requests keep coming within dedupWindow; when the
// map is full an unseen alert still triggers, it is only not remembered,
// and investigations are coalesced by inFlight anyway.
const maxDedupEntries = 4096

// maxFingerprintBytes bounds a remembered key; Alertmanager fingerprints
// are 16 hex digits.
const maxFingerprintBytes = 64

// sweep drops expired dedup entries; it runs once per request, not once
// per alert, so a request with many alerts costs one pass over the map.
func (h *Handler) sweep(now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for k, seen := range h.lastSeen {
		if now.Sub(seen) > dedupWindow {
			delete(h.lastSeen, k)
		}
	}
}

// shouldTrigger reports false for a (fingerprint, status) repeat seen
// within dedupWindow. Alerts without a usable fingerprint always trigger.
func (h *Handler) shouldTrigger(fingerprint, status string, now time.Time) bool {
	if fingerprint == "" || len(fingerprint) > maxFingerprintBytes {
		return true
	}
	key := fingerprint + "\x00" + status
	h.mu.Lock()
	defer h.mu.Unlock()
	if seen, ok := h.lastSeen[key]; ok && now.Sub(seen) <= dedupWindow {
		return false
	}
	if len(h.lastSeen) < maxDedupEntries {
		h.lastSeen[key] = now
	}
	return true
}

func (h *Handler) authenticate(r *http.Request) bool {
	expected := "Bearer " + h.options.Token
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte(expected)) == 1 {
		return true
	}
	if h.options.TokenReviewer == nil {
		return false
	}
	const prefix = "Bearer "
	header := r.Header.Get("Authorization")
	if len(header) <= len(prefix) || header[:len(prefix)] != prefix {
		return false
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	_, err := h.options.TokenReviewer(ctx, header[len(prefix):])
	return err == nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !h.authenticate(r) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}
	if r.URL.Path != "/alertmanager-webhook" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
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
	var payload alertmanagerPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		http.Error(w, "invalid Alertmanager webhook payload", http.StatusBadRequest)
		return
	}
	accepted, repeats := 0, 0
	trigger := false
	now := time.Now()
	h.sweep(now)
	for _, a := range payload.Alerts {
		// Resolved alerts also re-scan: a complete snapshot without the
		// incident is what lets Store.Upsert resolve it.
		if a.Status != "firing" && a.Status != "resolved" {
			continue
		}
		// The ServiceAccount is scoped to the configured namespace or
		// namespaces; alerts labeled for another namespace are ignored.
		if ns, ok := a.Labels["namespace"]; ok && !domain.InScope(h.options.Namespace, ns) {
			continue
		}
		accepted++
		// Repeats still count as accepted but do not trigger on their own.
		if h.shouldTrigger(a.Fingerprint, a.Status, now) {
			trigger = true
		} else {
			repeats++
		}
	}
	if repeats > 0 {
		h.options.Logger.Infof("%d repeat alert(s) seen within the %s dedup window; they start no investigation of their own", repeats, dedupWindow)
	}
	// Investigate after responding: Alertmanager's notifier has a short
	// timeout and a collection can take seconds.
	if trigger {
		// Mark the investigation pending before spawning it so Resume can
		// restart it after a crash. Best-effort: on failure the request
		// still runs, only without restart durability.
		_ = h.options.Store.SetPendingInvestigation(context.WithoutCancel(r.Context()), now)
		h.background.Go(func() { h.investigate(r.Context(), accepted) })
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(evidence.JSONWriter(w)).Encode(map[string]int{"accepted": accepted})
}

// investigate runs after the request that triggered it has returned, so it
// keeps parent's values but not its cancellation.
func (h *Handler) investigate(parent context.Context, accepted int) {
	if accepted == 0 {
		return
	}
	select {
	case h.inFlight <- struct{}{}:
		defer func() { <-h.inFlight }()
	default:
		h.options.Logger.WarnEvery("coalesced", "an investigation is already running; this one is merged into it")
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), h.options.Timeout)
	defer cancel()
	b, err := h.options.Collect(ctx)
	if err == nil {
		r := analyzers.Analyze(b)
		r.Incidents = incidents.Group(r)
		err = h.options.Store.Upsert(ctx, b.Cluster, b.Namespace, r.Incidents, time.Now().UTC(), domain.ResolvableCoverage(r.Coverage), "")
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		h.options.Logger.WarnEvery("timeout", "investigation hit the %s timeout (raise --timeout)", h.options.Timeout)
	}
	// Clear before Notify: Notify is the completion signal and callers may
	// close the store as soon as it returns. The marker provides restart
	// durability, not retries of failed collections.
	_ = h.options.Store.ClearPendingInvestigation(context.WithoutCancel(parent))
	if h.options.Notify != nil {
		h.options.Notify(accepted, err)
	}
}

// Resume starts one investigation if a previous process left one marked
// pending (Store.SetPendingInvestigation), e.g. after being killed
// mid-investigation. Call once after New, before Serve.
func (h *Handler) Resume(ctx context.Context) error {
	pending, err := h.options.Store.HasPendingInvestigation(ctx)
	if err != nil {
		return err
	}
	if pending {
		h.background.Go(func() { h.investigate(ctx, 1) })
	}
	return nil
}

// Serve binds and serves h. The address must be a literal loopback IP
// unless allowNonLoopback is set; Alertmanager normally runs in another
// Pod, so deployments reach it through a mesh sidecar or a routable bind.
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
		return errors.New("alertmanager-webhook server may bind only to a literal loopback IP unless --allow-nonloopback-bind is explicitly set")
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
	if !httpserve.WaitBackground(&h.background, backgroundGrace) {
		h.options.Logger.Warnf("an investigation was still running at shutdown; it is resumed at the next start if it was marked pending")
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// backgroundGrace is how long a shutdown waits for a running
// investigation before the caller closes the store.
const backgroundGrace = 10 * time.Second
