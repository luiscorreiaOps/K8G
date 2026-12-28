// Package sentrywebhook receives Sentry Internal Integration issue webhooks
// (https://docs.sentry.io/product/integrations/integration-platform/webhooks/),
// self-hosted or SaaS. A created, unresolved (reopened) or resolved issue
// in this server's namespace re-runs the read-only collect-analyze-group
// pipeline of "k8g incidents", persisted to an incidentstore.Store. It
// never starts an LLM investigation.
//
// Requests are authenticated by "Sentry-Hook-Signature", hex(HMAC-SHA256(
// client secret, raw body)). Sentry signs no timestamp, so there is no
// replay protection: a captured request verifies again. shouldTrigger only
// suppresses duplicate deliveries; the client secret is the real control.
package sentrywebhook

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

// maxBodyBytes caps the request body; a Sentry issue webhook is small JSON.
const maxBodyBytes = 1 << 20

// dedupWindow suppresses repeat triggers for the same (issue ID, action):
// Sentry redelivers on receiver failure and alert rules can fire repeatedly.
// Measured from receive time; it is noise suppression, not a security
// control.
const dedupWindow = 2 * time.Minute

// maxInFlightInvestigations limits concurrent investigations; extra
// requests are coalesced into the running one.
const maxInFlightInvestigations = 1

// sentryIssuePayload is the subset of the issue webhook payload this
// package reads. Tags arrive as [key, value] pairs; only "namespace" is
// read.
type sentryIssuePayload struct {
	Action string `json:"action"`
	Data   struct {
		Issue struct {
			ID   string      `json:"id"`
			Tags [][2]string `json:"tags"`
		} `json:"issue"`
	} `json:"data"`
}

func (p sentryIssuePayload) namespaceTag() (string, bool) {
	for _, kv := range p.Data.Issue.Tags {
		if kv[0] == "namespace" {
			return kv[1], true
		}
	}
	return "", false
}

type Options struct {
	// Logger reports limits that refused work and timeouts that cut it
	// short (rate limited); nil discards them.
	Logger *logx.Logger

	// Secret is the Internal Integration client secret that verifies
	// "Sentry-Hook-Signature". At least 32 bytes.
	Secret    []byte
	Namespace string
	Timeout   time.Duration
	Collect   func(context.Context) (domain.Bundle, error)
	Store     *incidentstore.Store
	// Notify, if set, is called after each background investigation with
	// the accepted count and the collection or persistence error, if any.
	Notify func(acceptedCount int, err error)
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
	if len(o.Secret) < 32 || o.Namespace == "" || o.Timeout < time.Second || o.Timeout > 10*time.Minute || o.Collect == nil || o.Store == nil {
		return nil, errors.New("invalid sentry-webhook server configuration")
	}
	return &Handler{options: o, lastSeen: map[string]time.Time{}, inFlight: make(chan struct{}, maxInFlightInvestigations)}, nil
}

func (h *Handler) sign(body []byte) string {
	mac := hmac.New(sha256.New, h.options.Secret)
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// shouldTrigger reports false for an (issue ID, action) repeat seen within
// dedupWindow. Issues without an ID always trigger. The table is swept on
// each call and capped at maxDedupKeys by evicting the oldest entry.
func (h *Handler) shouldTrigger(issueID, action string, now time.Time) bool {
	if issueID == "" {
		return true
	}
	key := issueID + "\x00" + action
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
	if len(h.lastSeen) >= maxDedupKeys {
		// Forget the oldest key so the table stays bounded.
		var oldest string
		var oldestAt time.Time
		for k, seen := range h.lastSeen {
			if oldest == "" || seen.Before(oldestAt) {
				oldest, oldestAt = k, seen
			}
		}
		delete(h.lastSeen, oldest)
	}
	h.lastSeen[key] = now
	return true
}

// maxDedupKeys bounds the (issue ID, action) deduplication table.
const maxDedupKeys = 4096

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.URL.Path != "/sentry-webhook" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Only the "issue" resource is supported.
	if r.Header.Get("Sentry-Hook-Resource") != "issue" {
		http.Error(w, "unsupported or missing Sentry-Hook-Resource", http.StatusBadRequest)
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
	expected := h.sign(body)
	if subtle.ConstantTimeCompare([]byte(expected), []byte(r.Header.Get("Sentry-Hook-Signature"))) != 1 {
		http.Error(w, "invalid signature", http.StatusUnauthorized)
		return
	}
	var payload sentryIssuePayload
	if err := json.Unmarshal(body, &payload); err != nil {
		http.Error(w, "invalid Sentry issue webhook payload", http.StatusBadRequest)
		return
	}
	accepted := 0
	trigger := false
	now := time.Now()
	// "created" and "unresolved" signal an ongoing problem; "resolved"
	// re-scans so the persisted incident resolves promptly. Triage actions
	// ("ignored", "assigned") say nothing about cluster health.
	switch payload.Action {
	case "created", "unresolved", "resolved":
	default:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(evidence.JSONWriter(w)).Encode(map[string]int{"accepted": 0})
		return
	}
	if ns, ok := payload.namespaceTag(); ok && !domain.InScope(h.options.Namespace, ns) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(evidence.JSONWriter(w)).Encode(map[string]int{"accepted": 0})
		return
	}
	accepted = 1
	if h.shouldTrigger(payload.Data.Issue.ID, payload.Action, now) {
		trigger = true
	} else {
		h.options.Logger.Infof("repeat Sentry %q event for an issue seen within the %s dedup window; it starts no investigation of its own", payload.Action, dedupWindow)
	}
	if trigger {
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
	// close the store as soon as it returns.
	_ = h.options.Store.ClearPendingInvestigation(context.WithoutCancel(parent))
	if h.options.Notify != nil {
		h.options.Notify(accepted, err)
	}
}

// Resume starts one investigation if a previous process left one marked
// pending. Call once after New, before Serve.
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
		return errors.New("sentry-webhook server may bind only to a literal loopback IP unless --allow-nonloopback-bind is explicitly set")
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
