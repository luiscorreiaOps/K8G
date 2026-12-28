// Package execgateway is an authenticated HTTP transport, loopback-only by
// default, in front of remediation.Execute and remediation.AutoApprove. It
// lets bearer-token holders request a remediation without cluster
// credentials. All safety checks (allowlists, preconditions, dry-run,
// verification, audit, cooldown/budget) are enforced by the remediation
// package, not here.
package execgateway

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/actionplan"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/httpserve"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/remediation"
	"github.com/luiscorreiaOps/K8G/internal/telemetry"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/time/rate"
)

// maxBodyBytes bounds a request body: one plan plus a small approval
// envelope.
const maxBodyBytes = actionplan.MaxBytes + 8<<10

// Options configures one gateway instance. Connect returns fresh clients
// scoped to a single plan's target; a broad, long-lived privileged client
// must not be shared across requests.
type Options struct {
	// Logger reports refused or timed-out work (rate limited); nil discards.
	Logger *logx.Logger
	// AuditSink, when set, receives a copy of every audit record the gateway
	// writes (see remediation.State.SetAuditSink).
	AuditSink remediation.AuditSink

	Token      string
	PolicyPath string
	Timeout    time.Duration
	Connect    func(scope remediation.TargetScope) (remediation.Clients, error)
	// AutoApproveKeyPath, if set, enables POST /auto-execute: the gateway
	// signs through remediation.AutoApprove (cooldown and budget apply)
	// instead of requiring a caller-signed Approval. The key is read per
	// request, never cached, and never returned.
	AutoApproveKeyPath string
	// AutoApproveSignerConfigPath is AutoApproveKeyPath for a key held
	// outside K8G (remediation.SignerConfig); at most one of the two is set.
	AutoApproveSignerConfigPath string
	// TokenReviewer, if set, accepts credentials in addition to Token. Token
	// maps to the "" identity; a reviewed credential maps to the identity it
	// returns, so callers sharing a gateway can be told apart for the
	// suspension, budget and no-progress checks.
	TokenReviewer func(ctx context.Context, token string) (string, error)
	// IdentityBudgetMax/IdentityBudgetWindow, if both set, cap the
	// /execute and /auto-execute requests one identity may make across all
	// targets within the window (429 when exceeded). This is separate from
	// Policy.AutoBudgetMax, which is per target and only for /auto-execute.
	IdentityBudgetMax    int
	IdentityBudgetWindow time.Duration
	// IncidentStore, if set, persists every execution attempt with the
	// caller's identity and enables the NoProgress* checks.
	IncidentStore *incidentstore.Store
	// NoProgressMinAttempts/NoProgressWindow, if both set and IncidentStore
	// is configured, suspend an identity once it makes at least
	// NoProgressMinAttempts attempts on the same Plan.IncidentID within the
	// window without the incident resolving
	// (incidentstore.Store.IdentityNoProgress). Manual suspension via the
	// CLI always applies.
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
	if o.AutoApproveKeyPath != "" && o.AutoApproveSignerConfigPath != "" {
		return nil, errors.New("auto-approve key and auto-approve signer config are mutually exclusive")
	}
	if _, err := o.reload(); err != nil {
		return nil, errors.New("cannot read policy: " + err.Error())
	}
	return &Handler{options: o, limit: rate.NewLimiter(rate.Every(2*time.Second), 1), slots: make(chan struct{}, 1)}, nil
}

// authenticate returns the caller's identity and whether it is accepted.
// The static Token maps to the "" identity.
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

// executeRequest.Plan is decoded with actionplan.Decode (size bound,
// duplicate-key and trailing-data rejection, full validation), not a plain
// json.Unmarshal.
type executeRequest struct {
	Plan     json.RawMessage      `json:"plan"`
	Approval remediation.Approval `json:"approval,omitempty"`
	DryRun   bool                 `json:"dryRun"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.WriteHeader(status)
	_ = json.NewEncoder(evidence.JSONWriter(w)).Encode(v)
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
	if autoExecute && h.options.AutoApproveKeyPath == "" && h.options.AutoApproveSignerConfigPath == "" {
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
		h.options.Logger.WarnEvery("concurrency", "all concurrent request slots are busy; requests are refused with 429")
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
	// A reviewed identity (ServiceAccount or OIDC) proves only that the
	// caller may read Pods in the namespace. Automatic execution turns a
	// request into a signed write, so a reviewed caller may ask for it only
	// under a policy that names what each identity may do; the gateway's own
	// token keeps its previous behaviour.
	if autoExecute && identity != "" && len(policy.IdentityScopes) == 0 {
		writeError(w, 403, "automatic execution for a ServiceAccount or OIDC identity requires identityScopes in the remediation policy")
		return
	}
	// Per-identity scope, when the policy declares one: checked before any
	// connection or state is opened, and before auto-approval records an
	// attempt, so a refused identity spends nothing.
	if err := policy.AllowsIdentity(identity, plan.Target.Kind, plan.Target.Name, plan.Operation); err != nil {
		h.options.Logger.WarnEvery("identity-scope", "an identity was refused by its policy scope: %s", err)
		writeError(w, 403, "denied by the identity's policy scope: "+err.Error())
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
	ctx, cancel := context.WithTimeout(remediation.WithRequester(r.Context(), gatewayRequester(identity)), h.options.Timeout)
	defer cancel()
	if autoExecute {
		// Checked before AutoApprove records the attempt, so a guard that
		// is not applied yet does not spend cooldown or budget.
		if err := remediation.CheckClusterGuard(ctx, clients, policy); err != nil {
			writeError(w, 403, "automatic remediation denied at cluster-guard: "+err.Error())
			return
		}
		signer, err := remediation.LoadSigner(h.options.AutoApproveKeyPath, h.options.AutoApproveSignerConfigPath, nil)
		if err != nil {
			writeError(w, 500, "cannot load auto-approve signer")
			return
		}
		state, err := h.openState(policy)
		if err != nil {
			writeError(w, 500, "cannot open state")
			return
		}
		approval, err = remediation.AutoApproveWith(ctx, plan, policy, signer, state, clients.Verifier, clients.Metrics, now)
		_ = state.Close()
		if err != nil {
			writeError(w, 403, "automatic remediation denied: "+err.Error())
			return
		}
	}
	state, err := h.openState(policy)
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

// admitIdentity refuses suspended identities and, when the identity budget
// is configured, identities over budget. It records the attempt before
// returning so the budget is consumed even if the request later fails.
func (h *Handler) admitIdentity(identity string, policy remediation.Policy, now time.Time) (refused bool, status int, message string) {
	state, err := h.openState(policy)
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
			h.options.Logger.WarnEvery("identity-budget", "an identity reached its %d executions per %s budget; its requests are refused with 429", h.options.IdentityBudgetMax, h.options.IdentityBudgetWindow)
			return true, 429, "identity execution budget exhausted for the current window"
		}
		if err := state.RecordIdentityAttempt(identity, now); err != nil {
			return true, 500, "cannot durably record identity attempt"
		}
	}
	return false, 0, ""
}

// persistAttempt stores the attempt in IncidentStore, if configured, and
// suspends the identity when IdentityNoProgress fires. Failures are
// ignored: the response has already been decided and must reflect the
// real outcome.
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
	state, err := h.openState(policy)
	if err != nil {
		return
	}
	defer state.Close()
	reason := "repeated remediation without progress on incident " + plan.IncidentID
	if state.Suspend(identity, reason, now) == nil {
		_ = state.AuditAdmin(remediation.WithRequester(ctx, "gateway:no-progress-check"), "suspend", fmt.Sprintf("identity %q", identity), reason, now)
	}
}

// gatewayRequester is the audit requester of a gateway caller: its
// reviewed identity, or the shared token file.
func gatewayRequester(identity string) string {
	if identity == "" {
		return "gateway:token-file"
	}
	return "gateway:" + identity
}

// Serve listens on a literal loopback IP (unless allowNonLoopback is set)
// and serves h until ctx is cancelled.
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
	listener, err := httpserve.Listen(address)
	if err != nil {
		return err
	}
	server := &http.Server{Handler: logx.AccessLog(h.options.Logger, h), ErrorLog: logx.ServerErrorLog(h.options.Logger), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: h.options.Timeout + 5*time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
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

// openState opens the policy's state with the configured audit sink.
func (h *Handler) openState(policy remediation.Policy) (*remediation.State, error) {
	state, err := remediation.OpenState(policy)
	if err != nil {
		return nil, err
	}
	state.SetAuditSink(h.options.AuditSink)
	return state, nil
}
