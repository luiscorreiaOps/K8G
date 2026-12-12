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
	"github.com/luiscorreiaOps/K8G/internal/remediation"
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

func (h *Handler) authenticate(r *http.Request) bool {
	const prefix = "Bearer "
	header := r.Header.Get("Authorization")
	return len(header) == len(prefix)+64 && header[:len(prefix)] == prefix && subtle.ConstantTimeCompare([]byte(header[len(prefix):]), []byte(h.options.Token)) == 1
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
	if !h.authenticate(r) {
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
	approval := req.Approval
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
		approval, err = remediation.AutoApprove(plan, policy, key, state, now)
		state.Close()
		if err != nil {
			writeError(w, 403, "automatic remediation denied: "+err.Error())
			return
		}
	}
	scope, err := remediation.ScopeForPlan(plan)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	clients, err := h.options.Connect(scope)
	if err != nil {
		writeError(w, 500, "cannot connect to cluster")
		return
	}
	state, err := remediation.OpenState(policy)
	if err != nil {
		writeError(w, 500, "cannot open state")
		return
	}
	defer state.Close()
	ctx, cancel := context.WithTimeout(r.Context(), h.options.Timeout)
	defer cancel()
	result, execErr := remediation.Execute(ctx, plan, policy, approval, clients, state, h.options.reload, req.DryRun)
	status := 200
	if execErr != nil {
		if result.Status == "denied" {
			status = 403
		} else {
			status = 500
		}
	}
	writeJSON(w, status, result)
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
