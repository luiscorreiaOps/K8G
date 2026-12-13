// Package execgateway exposes a small, authenticated, loopback-only HTTP
// execution gateway in front of internal/remediation.Execute/AutoApprove
// -- "external agents" (anything holding this gateway's own bearer
// credential, never the signing keys themselves) can request a
// remediation be carried out without local shell/kubeconfig access to
// the lab cluster. This is a new TRANSPORT only, mirroring
// internal/mcp's http.go: every safety property (target/operation
// allowlist, template-digest precondition, dry-run-then-apply,
// independent verification, hash-chained audit, and -- for /auto-execute
// -- cooldown/budget) is enforced by the exact same, completely
// unmodified remediation.Execute/AutoApprove this package calls.
package execgateway

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/actionplan"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/remediation"
	"github.com/luiscorreiaOps/K8G/internal/telemetry"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/time/rate"
)

// maxBodyBytes bounds one request body -- a plan (<=actionplan.MaxBytes)
// plus a small approval envelope, the same budget reasoning
// internal/mcp/http.go already applies to its own, much smaller bodies.
const maxBodyBytes = actionplan.MaxBytes + 4<<10

// Options configures one gateway instance. Connect returns fresh,
// narrowly-scoped Clients for exactly one plan's own target -- normally
// a small closure around remediation.Connect(executorPath, verifierPath,
// kubeContext, scope) built by the CLI, never one broad, long-lived privileged client
// shared across requests (exactly like internal/cli/remediate.go's own
// preflight/execute commands already reconnect per invocation). Tests
// substitute a fake-clientset-backed implementation directly, the same
// way internal/remediation's own engine_test.go injects Clients without
// reading real kubeconfig files.
type Options struct {
	Token      string
	PolicyPath string
	Timeout    time.Duration
	Connect    func(scope remediation.TargetScope) (remediation.Clients, error)
	// AutoApproveKeyPath, if set, enables POST /auto-execute: the gateway
	// itself signs (via remediation.AutoApprove, the exact same bounded
	// cooldown/budget path 'lab-remediate auto-approve' uses) instead of
	// requiring the caller to already hold a signed Approval. The key is
	// read fresh for every request from this path (never cached in
	// memory across requests) and never returned to any caller.
	AutoApproveKeyPath string
	// TokenReviewer, if set, is an additional accepted credential
	// alongside the static Token above -- see internal/a2a.Options'
	// identical field. The shared static Token has exactly one trust
	// domain by construction and maps to the "" sentinel identity; a
	// TokenReviewer-verified credential maps to whatever distinct
	// identity string it returns, letting external agents that share one
	// gateway but hold different credentials be told apart for the
	// kill-switch/budget/no-progress checks below.
	TokenReviewer func(ctx context.Context, token string) (string, error)
	// IdentityBudgetMax/IdentityBudgetWindow, if both set, bound how many
	// /execute or /auto-execute requests ONE identity may make across ALL
	// targets in the trailing IdentityBudgetWindow -- a burst/loop guard
	// distinct from remediation.Policy's own AutoBudgetMax (which is
	// per-TARGET, not per-caller, and only applies to /auto-execute).
	// Exceeding it refuses the request with 429, before it ever reaches
	// Connect/Execute. Zero (either field) disables this check.
	IdentityBudgetMax    int
	IdentityBudgetWindow time.Duration
	// IncidentStore, if set, persists every execution attempt (mirroring
	// internal/cli/remediate.go's own optional --db path) with the
	// caller's identity attached, and enables the NoProgress* fields
	// below.
	IncidentStore *incidentstore.Store
	// NoProgressMinAttempts/NoProgressWindow, if both set (and
	// IncidentStore is configured), automatically suspend an identity
	// (remediation.State.Suspend) the moment it has made at least
	// NoProgressMinAttempts remediation attempts against the SAME
	// actionplan.Plan.IncidentID within the trailing NoProgressWindow
	// while that incident's own lifecycle has never reached resolved --
	// see incidentstore.Store.IdentityNoProgress. Zero (either field)
	// disables this automatic kill switch; the manual one (State.Suspend/
	// Resume via the CLI) always applies regardless.
	NoProgressMinAttempts int
	NoProgressWindow      time.Duration
}

func (o Options) reload() (remediation.Policy, error) {
	var p remediation.Policy
	err := remediation.ReadPrivate(o.PolicyPath, &p)
	return p, err
}

type Handler struct {
	options Options
	limit   *rate.Limiter
	slots   chan struct{}
}

func New(o Options) (*Handler, error) {
	if len(o.Token) != 64 || o.PolicyPath == "" || o.Connect == nil || o.Timeout < time.Second || o.Timeout > 2*time.Minute {
		return nil, errors.New("invalid execution gateway configuration")
	}
	if _, err := o.reload(); err != nil {
		return nil, errors.New("cannot read policy: " + err.Error())
	}
	return &Handler{options: o, limit: rate.NewLimiter(rate.Every(2*time.Second), 1), slots: make(chan struct{}, 1)}, nil
}

// authenticate returns the caller's identity alongside whether it is
// accepted at all -- see internal/a2a.Handler.authenticate, mirrored here
// exactly: the shared static Token maps to the "" sentinel identity, a
// TokenReviewer-verified credential maps to its own distinct identity
// string.
func (h *Handler) authenticate(r *http.Request) (identity string, ok bool) {
	const prefix = "Bearer "
	header := r.Header.Get("Authorization")
	if len(header) == len(prefix)+64 && header[:len(prefix)] == prefix && subtle.ConstantTimeCompare([]byte(header[len(prefix):]), []byte(h.options.Token)) == 1 {
		return "", true
	}
	if h.options.TokenReviewer == nil {
		return "", false
	}
	if len(header) <= len(prefix) || header[:len(prefix)] != prefix {
		return "", false
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	reviewed, err := h.options.TokenReviewer(ctx, header[len(prefix):])
	if err != nil {
		return "", false
	}
	return reviewed, true
}

// executeRequest's Plan is decoded via actionplan.Decode (the exact same
// hardened path 'k8g plan validate'/'lab-remediate execute --plan' already
// use -- duplicate-key rejection, trailing-data rejection, size bound,
// full actionplan.Validate), never a bare json.Unmarshal into the typed
// struct directly.
type executeRequest struct {
	Plan     json.RawMessage      `json:"plan"`
	Approval remediation.Approval `json:"approval,omitempty"`
	DryRun   bool                 `json:"dryRun"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	identity, authed := h.authenticate(r)
	if !authed {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeError(w, 401, "authentication required")
		return
	}
	if r.Header.Get("Origin") != "" {
		writeError(w, 403, "browser cross-origin requests are not supported")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeError(w, 405, "method not allowed")
		return
	}
	autoExecute := r.URL.Path == "/auto-execute"
	if r.URL.Path != "/execute" && !autoExecute {
		writeError(w, 404, "route not found")
		return
	}
	if autoExecute && h.options.AutoApproveKeyPath == "" {
		writeError(w, 404, "auto-execute is disabled on this gateway")
		return
	}
	if !h.limit.Allow() {
		w.Header().Set("Retry-After", "2")
		writeError(w, 429, "request rate exhausted")
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		writeError(w, 429, "concurrency budget exhausted")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil || len(raw) > maxBodyBytes {
		writeError(w, 413, "request exceeds the execution gateway's byte budget")
		return
	}
	var req executeRequest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil {
		writeError(w, 400, "malformed request body")
		return
	}
	now := time.Now().UTC()
	plan, err := actionplan.Decode(bytes.NewReader(req.Plan), now)
	if err != nil {
		writeError(w, 400, "invalid plan: "+err.Error())
		return
	}
	policy, err := h.options.reload()
	if err != nil {
		writeError(w, 500, "cannot read policy")
		return
	}
	if refused, status, message := h.admitIdentity(identity, policy, now); refused {
		writeError(w, status, message)
		return
	}
	approval := req.Approval
	scope, err := remediation.ScopeForPlan(plan, policy.Node)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	clients, err := h.options.Connect(scope)
	if err != nil {
		writeError(w, 500, "cannot connect to cluster")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.options.Timeout)
	defer cancel()
	if autoExecute {
		var key remediation.SigningKey
		if err := remediation.ReadPrivate(h.options.AutoApproveKeyPath, &key); err != nil {
			writeError(w, 500, "cannot read auto-approve key")
			return
		}
		state, err := remediation.OpenState(policy)
		if err != nil {
			writeError(w, 500, "cannot open state")
			return
		}
		approval, err = remediation.AutoApprove(ctx, plan, policy, key, state, clients.Verifier, clients.Metrics, now)
		state.Close()
		if err != nil {
			writeError(w, 403, "automatic remediation denied: "+err.Error())
			return
		}
	}
	state, err := remediation.OpenState(policy)
	if err != nil {
		writeError(w, 500, "cannot open state")
		return
	}
	defer state.Close()
	ctx, span := telemetry.Tracer().Start(ctx, "k8g.execgateway.execute", trace.WithAttributes(
		telemetry.String("operation", plan.Operation), telemetry.Bool("autoExecute", autoExecute), telemetry.Bool("dryRun", req.DryRun)))
	result, execErr := remediation.Execute(ctx, plan, policy, approval, clients, state, h.options.reload, req.DryRun)
	status := 200
	if execErr != nil {
		if result.Status == "denied" {
			status = 403
		} else {
			status = 500
		}
	}
	span.SetAttributes(telemetry.String("status", result.Status), telemetry.Bool("failed", execErr != nil))
	span.End()
	counter, _ := telemetry.Meter().Int64Counter("k8g.execgateway.executions", metric.WithDescription("Execution gateway requests, by operation and outcome"))
	counter.Add(ctx, 1, metric.WithAttributes(telemetry.String("operation", plan.Operation), telemetry.Bool("autoExecute", autoExecute), telemetry.String("status", result.Status)))
	h.persistAttempt(plan, policy, identity, result)
	writeJSON(w, status, result)
}

// admitIdentity is the kill-switch/budget gate every /execute and
// /auto-execute request passes through before Connect/Execute ever runs:
// a manually (CLI) or automatically (persistAttempt's own no-progress
// check) suspended identity is refused outright; otherwise, if
// IdentityBudgetMax/Window are configured, exceeding the cross-target
// attempt budget in the trailing window is refused too. A successful
// pass through this gate durably records the attempt (RecordIdentityAttempt)
// before returning, so the budget is consumed even if the request later
// fails authorization/precheck/apply -- exactly the same "record before
// signing" discipline remediation.AutoApprove already applies to its own,
// per-target budget.
func (h *Handler) admitIdentity(identity string, policy remediation.Policy, now time.Time) (refused bool, status int, message string) {
	state, err := remediation.OpenState(policy)
	if err != nil {
		return true, 500, "cannot open state"
	}
	defer state.Close()
	suspended, rec, err := state.Suspended(identity)
	if err != nil {
		return true, 500, "cannot read suspension state"
	}
	if suspended {
		return true, 403, "identity is suspended: " + rec.Reason
	}
	if h.options.IdentityBudgetMax > 0 && h.options.IdentityBudgetWindow > 0 {
		count, _, err := state.IdentityAttemptsSince(identity, now.Add(-h.options.IdentityBudgetWindow))
		if err != nil {
			return true, 500, "cannot read identity attempt history"
		}
		if count >= h.options.IdentityBudgetMax {
			return true, 429, "identity execution budget exhausted for the current window"
		}
		if err := state.RecordIdentityAttempt(identity, now); err != nil {
			return true, 500, "cannot durably record identity attempt"
		}
	}
	return false, 0, ""
}

// persistAttempt mirrors internal/cli/remediate.go's own optional --db
// persistence (never performed before this gateway existed) and, when
// IncidentStore is configured, additionally checks IdentityNoProgress and
// trips the automatic kill switch (State.Suspend) the moment it fires --
// closing FALTA's "repeated remediation without progress" requirement
// end to end, not just detecting it. Persistence failures are
// deliberately non-fatal to the already-decided HTTP response: a caller
// who successfully executed (or was correctly denied) must still see
// that real outcome even if the store write itself fails.
func (h *Handler) persistAttempt(plan actionplan.Plan, policy remediation.Policy, identity string, result remediation.Result) {
	if h.options.IncidentStore == nil {
		return
	}
	planJSON, err := json.Marshal(plan)
	if err != nil {
		return
	}
	resultJSON, err := json.Marshal(result)
	if err != nil {
		return
	}
	rec := incidentstore.RemediationRecord{
		PlanID: plan.ID, Operation: plan.Operation, ResourceKind: plan.Target.Kind,
		ResourceNamespace: policy.Namespace, ResourceName: plan.Target.Name,
		Status: result.Status, Stage: result.Stage, StartedAt: result.StartedAt,
		Plan: planJSON, Result: resultJSON, IncidentID: plan.IncidentID, Identity: identity,
	}
	if !result.FinishedAt.IsZero() {
		finishedAt := result.FinishedAt
		rec.FinishedAt = &finishedAt
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := h.options.IncidentStore.UpsertRemediation(ctx, rec); err != nil {
		return
	}
	if plan.IncidentID == "" || h.options.NoProgressMinAttempts <= 0 || h.options.NoProgressWindow <= 0 {
		return
	}
	now := time.Now().UTC()
	noProgress, err := h.options.IncidentStore.IdentityNoProgress(ctx, plan.IncidentID, identity, now.Add(-h.options.NoProgressWindow), h.options.NoProgressMinAttempts)
	if err != nil || !noProgress {
		return
	}
	state, err := remediation.OpenState(policy)
	if err != nil {
		return
	}
	defer state.Close()
	_ = state.Suspend(identity, "repeated remediation without progress on incident "+plan.IncidentID, now)
}

// Serve binds a literal loopback address (unless allowNonLoopback is
// set) and serves h until ctx is cancelled -- the exact same posture
// internal/mcp/http.go's ServeHTTPTransport already uses.
func Serve(ctx context.Context, address string, h *Handler, allowNonLoopback bool, ready func(string)) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return errors.New("listen address must include a literal IP and port")
	}
	if !allowNonLoopback && !ip.IsLoopback() {
		return errors.New("execution gateway may bind only to a literal loopback IP unless explicitly allowed")
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	server := &http.Server{Handler: h, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: h.options.Timeout + 5*time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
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
