// Package sentrywebhook receives Sentry's own Internal Integration issue
// webhook (https://docs.sentry.io/product/integrations/integration-platform/webhooks/),
// identical whether the sending Sentry is self-hosted or SaaS -- the
// Integration Platform webhook contract is the same payload shape and
// signing scheme either way. A created, reopened (unresolved) or resolved
// issue in this server's own namespace re-runs the exact same read-only
// collect-analyze-group pipeline "k8g incidents" already runs, persisted
// to an incidentstore.Store -- automating that existing, already-validated
// pipeline rather than inventing a new one, the same approach already
// taken for internal/alertwebhook (Alertmanager) and internal/genericwebhook.
// It deliberately does not run a bounded LLM investigation: that stays an
// explicit, human-triggered CLI action.
//
// Authentication is Sentry's own real scheme for this webhook: the
// "Sentry-Hook-Signature" header is hex(HMAC-SHA256(client secret, raw
// request body)) -- the Integration's client secret IS the shared Secret
// below. Unlike internal/genericwebhook's own inbound HMAC scheme, Sentry
// does not bind a timestamp into the signed material at all: there is no
// protocol-level freshness guarantee to check, so (unlike genericwebhook)
// this package cannot offer genuine cryptographic replay protection -- a
// captured, validly-signed request can be resent verbatim and will verify
// again. shouldTrigger below only deduplicates REPEATED DELIVERIES of the
// same (issue, action) within a short window (Sentry, like Alertmanager,
// routinely redelivers the same webhook), it does not and cannot defend
// against a deliberately resent, captured request -- treat the client
// secret's secrecy as the only real protection here, exactly as Sentry's
// own documentation does.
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
	"github.com/luiscorreiaOps/K8G/internal/incidents"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
)

// maxBodyBytes bounds how much of a request body this handler will ever
// read, the same defense-in-depth already applied to every other external
// read in this project. A Sentry issue webhook is small JSON, never raw
// evidence.
const maxBodyBytes = 1 << 20

// dedupWindow bounds how often an exact repeat delivery of the same
// (issue ID, action) is allowed to trigger a fresh investigation -- Sentry
// redelivers a webhook on transient receiver failure and, independently,
// an Internal Integration alert rule can fire more than once for the same
// issue state in close succession. This window is measured from this
// server's own receive time, not any signed timestamp (Sentry's scheme has
// none); it exists purely to suppress noisy duplicate deliveries, not as a
// security control.
const dedupWindow = 2 * time.Minute

// maxInFlightInvestigations bounds concurrent investigate() goroutines to
// exactly one, identical rationale to internal/alertwebhook's own constant.
const maxInFlightInvestigations = 1

// sentryIssuePayload is the subset of Sentry's own Internal Integration
// issue webhook payload this package reads
// (https://docs.sentry.io/product/integrations/integration-platform/webhooks/issue-alerts/).
// Tags are delivered as an array of [key, value] pairs, not a JSON object;
// only the "namespace" tag value (a safe identifier this project already
// treats as such elsewhere, e.g. internal/alertwebhook's own
// Labels["namespace"]) is ever read out of it.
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
	// Secret is the Sentry Internal Integration's own client secret, used
	// to verify "Sentry-Hook-Signature". Required, at least 32 bytes --
	// Sentry's own generated client secrets are well past this length.
	Secret    []byte
	Namespace string
	Timeout   time.Duration
	Collect   func(context.Context) (domain.Bundle, error)
	Store     *incidentstore.Store
	// Notify, if set, is called once per request after its background
	// investigation finishes. Optional: purely an observability hook, same
	// shape as internal/alertwebhook.Options.Notify.
	Notify func(acceptedCount int, err error)
}

type Handler struct {
	options  Options
	mu       sync.Mutex
	lastSeen map[string]time.Time
	inFlight chan struct{}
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

// shouldTrigger mirrors internal/alertwebhook.Handler.shouldTrigger exactly:
// false for an exact repeat (issue ID, action) seen within dedupWindow of
// this server's own receive time; an issue with no ID is never
// deduplicated (nothing safe to key on).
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
	h.lastSeen[key] = now
	return true
}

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
	// Sentry sends this header on every Integration Platform webhook
	// naming which resource the payload describes; this package only
	// understands the "issue" resource (created/resolved/unresolved/
	// ignored/assigned issue state transitions).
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
	// "created" and "unresolved" (a previously resolved/ignored issue
	// reopening) are both new evidence of an ongoing problem, the same
	// "firing" treatment internal/alertwebhook gives Alertmanager.
	// "resolved" carries no new evidence of its own but still warrants a
	// fresh collect-analyze-persist pass so the persisted incident
	// promptly reflects the resolution, exactly the same rationale
	// internal/alertwebhook already documents for a resolved Alertmanager
	// alert. "ignored" and "assigned" are triage actions, not an issue
	// state transition evidencing cluster health one way or the other, and
	// are deliberately never accepted.
	switch payload.Action {
	case "created", "unresolved", "resolved":
	default:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]int{"accepted": 0})
		return
	}
	if ns, ok := payload.namespaceTag(); ok && ns != h.options.Namespace {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]int{"accepted": 0})
		return
	}
	accepted = 1
	if h.shouldTrigger(payload.Data.Issue.ID, payload.Action, now) {
		trigger = true
	}
	if trigger {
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
	// the store right behind it.
	_ = h.options.Store.ClearPendingInvestigation(context.Background())
	if h.options.Notify != nil {
		h.options.Notify(accepted, err)
	}
}

// Resume re-triggers exactly one investigation if a prior process run left
// one durably marked owed but never cleared it, identical in shape to
// internal/alertwebhook.Handler.Resume.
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
// per-mode Serve functions (internal/alertwebhook, internal/genericwebhook,
// internal/metrics, internal/a2a, internal/localapi): loopback-only unless
// allowNonLoopback is explicitly set.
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
