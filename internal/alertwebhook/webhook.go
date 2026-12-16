// Package alertwebhook receives Alertmanager's own webhook_config POST
// payload (https://prometheus.io/docs/alerting/latest/configuration/#webhook_config)
// and turns a firing OR resolved alert into exactly the same read-only
// collect-analyze-group pipeline "k8g incidents" already runs, persisted
// to an incidentstore.Store -- automating that existing, already-validated
// pipeline rather than inventing a new one. A resolved alert triggers the
// exact same fresh re-scan a firing one does: it carries no new evidence
// of its own, but the re-scan is what lets Store.Upsert's own lifecycle
// logic actually reflect the resolution in the persisted incident
// promptly, rather than waiting on some later, unrelated firing alert.
// It deliberately does not run a
// bounded LLM investigation (internal/planner.RunBounded): that remains an
// explicit, human-triggered CLI action with its own cancellation/model-
// endpoint guardrails, not something an inbound webhook payload should be
// able to kick off on its own.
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
	"github.com/luiscorreiaOps/K8G/internal/incidents"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
)

// maxBodyBytes bounds how much of a request body this handler will ever
// read, independent of what the caller claims to send -- the same
// defense-in-depth already used for Prometheus/Loki query responses and
// webhook deliveries elsewhere in this project. An Alertmanager webhook
// batch is small JSON, never raw evidence.
const maxBodyBytes = 1 << 20

// dedupWindow bounds how often an unchanged (fingerprint, status) pair is
// allowed to trigger a fresh investigation: Alertmanager re-POSTs a batch
// on group_interval, repeat_interval, or any unrelated alert in the same
// group changing, routinely re-delivering an alert that itself carries no
// new evidence at all. A real status transition (firing -> resolved, or
// vice versa after flapping) always triggers regardless of this window --
// only an exact repeat is deduplicated.
const dedupWindow = 2 * time.Minute

// maxInFlightInvestigations bounds concurrent investigate() goroutines to
// exactly one: a second investigation request arriving while one is
// already collecting/analyzing/persisting adds no value (the in-flight
// one already reflects the latest cluster state it can see) and would
// otherwise let a burst of webhook deliveries spawn unbounded concurrent
// full-cluster collections.
const maxInFlightInvestigations = 1

// alertmanagerPayload is the subset of Alertmanager's own webhook_config
// payload this package reads. Only label VALUES this project already
// treats as safe identifiers (namespace) and the alert's own fingerprint
// (an opaque Alertmanager-assigned identifier, never attacker-influenced
// evidence) are ever read; annotations and every other field are not read
// at all, let alone stored or logged.
type alertmanagerPayload struct {
	Alerts []struct {
		Status      string            `json:"status"`
		Labels      map[string]string `json:"labels"`
		Fingerprint string            `json:"fingerprint"`
	} `json:"alerts"`
}

type Options struct {
	Token     string
	Namespace string
	Timeout   time.Duration
	Collect   func(context.Context) (domain.Bundle, error)
	Store     *incidentstore.Store
	// Notify, if set, is called once per request after its background
	// investigation finishes (acceptedCount firing alerts matched this
	// server's own namespace; err is the first failure from collection or
	// persistence, nil on success). Optional: purely an observability hook
	// (e.g. logging), never required for correctness.
	Notify func(acceptedCount int, err error)
	// TokenReviewer, if set, is an additional accepted credential alongside
	// the static Token above -- see internal/localapi.Options.TokenReviewer
	// for the full rationale (typically internal/k8sauth.Verifier.Verify).
	// Optional: nil preserves the exact prior static-token-only behavior.
	TokenReviewer func(ctx context.Context, token string) (string, error)
}

type Handler struct {
	options  Options
	mu       sync.Mutex
	lastSeen map[string]time.Time
	inFlight chan struct{}
}

func New(o Options) (*Handler, error) {
	if len(o.Token) != 64 || o.Namespace == "" || o.Timeout < time.Second || o.Timeout > 10*time.Minute || o.Collect == nil || o.Store == nil {
		return nil, errors.New("invalid alertmanager-webhook server configuration")
	}
	return &Handler{options: o, lastSeen: map[string]time.Time{}, inFlight: make(chan struct{}, maxInFlightInvestigations)}, nil
}

// shouldTrigger reports whether (fingerprint, status) is new enough to
// warrant a fresh investigation -- false for an exact repeat seen within
// dedupWindow. An alert with no fingerprint (a malformed or unusually old
// Alertmanager payload) is never deduplicated: there is nothing safe to
// key on, so it always triggers, the same as before this change existed.
// Opportunistically sweeps every entry older than dedupWindow on each
// call, keeping the map bounded by the number of currently-distinct
// (fingerprint, status) pairs rather than growing for the life of the
// process.
func (h *Handler) shouldTrigger(fingerprint, status string, now time.Time) bool {
	if fingerprint == "" {
		return true
	}
	key := fingerprint + "\x00" + status
	h.mu.Lock()
	defer h.mu.Unlock()
	for k, seen := range h.lastSeen {
		if now.Sub(seen) > dedupWindow {
			delete(h.lastSeen, k)
		}
	}
	if seen, ok := h.lastSeen[key]; ok && now.Sub(seen) <= dedupWindow {
		return false
	}
	h.lastSeen[key] = now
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
	accepted := 0
	trigger := false
	now := time.Now()
	for _, a := range payload.Alerts {
		// A resolved alert carries no new evidence of its own, but it
		// still warrants a fresh collect-analyze-persist pass: that is
		// what lets incidentstore.Store.Upsert's own already-correct
		// lifecycle logic (a complete snapshot's absence of a prior
		// incident resolves it) actually reflect the resolution
		// promptly, instead of the persisted incident silently staying
		// "open" until some unrelated LATER firing alert happens to
		// trigger the next re-scan. Both firing and resolved are
		// accepted identically; only an unrecognized status (neither)
		// is skipped.
		if a.Status != "firing" && a.Status != "resolved" {
			continue
		}
		// This server's own read-only ServiceAccount is scoped to exactly
		// one namespace (the same single-namespace-per-release model as
		// every other mode this chart ships) -- an alert labeled for a
		// different namespace is never collected, regardless of how it was
		// routed to this receiver.
		if ns, ok := a.Labels["namespace"]; ok && ns != h.options.Namespace {
			continue
		}
		accepted++
		// An exact repeat of the same (fingerprint, status) within
		// dedupWindow is Alertmanager re-delivering, not new information;
		// it is still counted as accepted (the response honestly reflects
		// what matched this namespace) but does not, on its own, warrant
		// another fresh collection.
		if h.shouldTrigger(a.Fingerprint, a.Status, now) {
			trigger = true
		}
	}
	// The actual collect-analyze-persist work happens after responding:
	// Alertmanager's own notifier has a short timeout budget, and this
	// handler's job is only to accept the alert, not to block on a
	// potentially multi-second cluster collection.
	if trigger {
		// Durably record that an investigation is owed BEFORE spawning it,
		// so a process killed anytime between now and investigate()
		// returning still resumes it on next startup via Resume -- the
		// in-memory inFlight guard alone does not survive a restart.
		// Best-effort: a transient failure here still lets this request's
		// investigation run exactly as it always has, it only loses the
		// restart-durability guarantee for this one request.
		_ = h.options.Store.SetPendingInvestigation(context.Background(), now)
		go h.investigate(accepted)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]int{"accepted": accepted})
}

func (h *Handler) investigate(accepted int) {
	if accepted == 0 {
		return
	}
	select {
	case h.inFlight <- struct{}{}:
		defer func() { <-h.inFlight }()
	default:
		// An investigation is already in flight; it will already reflect
		// whatever prompted this one, so this request is coalesced into
		// it rather than piling up a second concurrent full-cluster
		// collection.
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), h.options.Timeout)
	defer cancel()
	b, err := h.options.Collect(ctx)
	if err == nil {
		r := analyzers.Analyze(b)
		r.Incidents = incidents.Group(r)
		err = h.options.Store.Upsert(ctx, b.Cluster, b.Namespace, r.Incidents, time.Now().UTC(), r.Status != "partial", "")
	}
	// Cleared before Notify, not deferred after it: Notify is this
	// goroutine's only visible completion signal to callers (tests included),
	// so any store write that happens after Notify returns is invisible to
	// whoever is waiting on it and can still be in flight when they close
	// the store right behind it. An error already surfaces through Notify
	// below; this marker's only job is restart durability for the window
	// before this point, not automatic retry of a failed collection.
	_ = h.options.Store.ClearPendingInvestigation(context.Background())
	if h.options.Notify != nil {
		h.options.Notify(accepted, err)
	}
}

// Resume re-triggers exactly one investigation if a prior process run left
// one durably marked owed (internal/incidentstore.Store.SetPendingInvestigation)
// but never cleared it -- e.g. the process was killed between accepting a
// webhook and the investigation it spawned returning. Call once right
// after New, before Serve starts accepting new requests; a no-op when
// nothing was left pending.
func (h *Handler) Resume(ctx context.Context) error {
	pending, err := h.options.Store.HasPendingInvestigation(ctx)
	if err != nil {
		return err
	}
	if pending {
		go h.investigate(1)
	}
	return nil
}

// Serve binds and serves h, identical in shape to this project's other
// per-mode Serve functions (internal/metrics, internal/a2a,
// internal/localapi): loopback-only unless allowNonLoopback is explicitly
// set, since a mesh sidecar or an explicitly routable listenAddress is the
// documented, deliberate way to make this reachable from Alertmanager
// (which is virtually never in the same Pod).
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
