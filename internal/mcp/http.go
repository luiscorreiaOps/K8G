package mcp

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/httpserve"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/reviewbudget"
)

// HTTPOptions is Options plus the credentials the HTTP transport requires;
// stdio needs none.
type HTTPOptions struct {
	// Logger reports limits that refused work and timeouts that cut it
	// short (rate limited); nil discards them.
	Logger *logx.Logger

	Options
	// Token is the static bearer credential, in the format of
	// internal/localapi.GenerateToken/LoadToken.
	Token string
	// TokenReviewer, if set, checks bearer tokens that do not match Token
	// (see internal/localapi.Options.TokenReviewer).
	TokenReviewer func(ctx context.Context, token string) (string, error)
}

type HTTPHandler struct {
	reviews reviewbudget.Budget
	options HTTPOptions
	// limit bounds every authenticated request, protocol messages
	// included; work bounds tools/call, the only method that reads the
	// cluster or the store, so a client's handshake (initialize, the
	// initialized notification, tools/list) never spends the budget its
	// first tool call needs.
	limit    *rate.Limiter
	work     *rate.Limiter
	slots    chan struct{}
	sessions *sessionStore
}

// maxHTTPBodyBytes bounds one request body; tool calls carry only a few
// short arguments.
const maxHTTPBodyBytes = 4096

// sessionIdleTTL is how long a session survives without a request. It is
// generous so a client is not forced to re-initialize during a slow
// investigation; maxSessions bounds the cost.
const sessionIdleTTL = 30 * time.Minute

// maxSessions bounds live sessions; initialize is refused while it is reached.
const maxSessions = 1024

var errTooManySessions = errors.New("too many live sessions")

// sessionStore tracks MCP Streamable HTTP sessions: created on initialize,
// echoed in the Mcp-Session-Id header on every later request, and ended by
// idling past sessionIdleTTL or by a client DELETE.
type sessionStore struct {
	mu       sync.Mutex
	lastSeen map[string]time.Time
	idleTTL  time.Duration
}

func newSessionStore(idleTTL time.Duration) *sessionStore {
	return &sessionStore{lastSeen: make(map[string]time.Time), idleTTL: idleTTL}
}

// sweep deletes expired sessions. Callers must hold mu.
func (s *sessionStore) sweep(now time.Time) {
	for id, last := range s.lastSeen {
		if now.Sub(last) > s.idleTTL {
			delete(s.lastSeen, id)
		}
	}
}

// create records a new random session id (32 bytes, hex-encoded: visible
// ASCII, as the MCP spec requires for Mcp-Session-Id).
func (s *sessionStore) create() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	id := hex.EncodeToString(raw)
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweep(now)
	if len(s.lastSeen) >= maxSessions {
		return "", errTooManySessions
	}
	s.lastSeen[id] = now
	return id, nil
}

// touch reports whether id is a live session, refreshing its idle timer if
// so.
func (s *sessionStore) touch(id string) bool {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweep(now)
	if _, ok := s.lastSeen[id]; !ok {
		return false
	}
	s.lastSeen[id] = now
	return true
}

// terminate ends a session and reports whether it was live. It serves a
// client DELETE and discards the session of a failed initialize.
func (s *sessionStore) terminate(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweep(time.Now())
	_, ok := s.lastSeen[id]
	delete(s.lastSeen, id)
	return ok
}

func NewHTTP(o HTTPOptions) (*HTTPHandler, error) {
	if len(o.Token) != 64 || o.Collect == nil || o.Timeout < time.Second || o.Timeout > 10*time.Minute {
		return nil, errors.New("invalid MCP HTTP server configuration")
	}
	return &HTTPHandler{options: o, limit: rate.NewLimiter(rate.Every(250*time.Millisecond), 8), work: rate.NewLimiter(rate.Every(time.Second), 2), slots: make(chan struct{}, 2), sessions: newSessionStore(sessionIdleTTL)}, nil
}

func (h *HTTPHandler) authenticate(r *http.Request) bool {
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
	_, err := h.reviews.Review(ctx, h.options.TokenReviewer, header[len(prefix):])
	return err == nil
}

func (h *HTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !h.authenticate(r) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeRPCError(w, nil, 401, &rpcError{Code: -32000, Message: "authentication required"})
		return
	}
	if r.Header.Get("Origin") != "" {
		writeRPCError(w, nil, 403, &rpcError{Code: -32000, Message: "browser cross-origin requests are not supported"})
		return
	}
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		w.Header().Set("Allow", "POST, DELETE")
		writeRPCError(w, nil, 405, &rpcError{Code: -32000, Message: "method not allowed"})
		return
	}
	if r.URL.Path != "/mcp" {
		writeRPCError(w, nil, 404, &rpcError{Code: -32000, Message: "route not found"})
		return
	}
	if !h.limit.Allow() {
		h.options.Logger.WarnEvery("rate", "request rate limit reached; requests are refused with 429")
		w.Header().Set("Retry-After", "1")
		writeRPCError(w, nil, 429, &rpcError{Code: -32000, Message: "request rate exhausted"})
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		h.options.Logger.WarnEvery("concurrency", "all concurrent request slots are busy; requests are refused with 429")
		writeRPCError(w, nil, 429, &rpcError{Code: -32000, Message: "concurrency budget exhausted"})
		return
	}
	// DELETE with Mcp-Session-Id ends a session; it has no JSON-RPC body.
	if r.Method == http.MethodDelete {
		if id := r.Header.Get("Mcp-Session-Id"); id == "" || !h.sessions.terminate(id) {
			writeRPCError(w, nil, 404, &rpcError{Code: -32000, Message: "session not found"})
			return
		}
		w.WriteHeader(200)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxHTTPBodyBytes+1))
	if err != nil || len(raw) > maxHTTPBodyBytes {
		writeRPCError(w, nil, 413, &rpcError{Code: -32000, Message: "request exceeds 4 KiB or cannot be read"})
		return
	}
	var req rpcRequest
	if json.Unmarshal(raw, &req) != nil {
		writeRPCError(w, nil, 400, &rpcError{Code: -32700, Message: "parse error"})
		return
	}
	if req.JSONRPC != "2.0" {
		writeRPCError(w, req.ID, 400, &rpcError{Code: -32600, Message: "invalid request"})
		return
	}
	isNotification := len(req.ID) == 0 || string(req.ID) == "null"
	ctx, cancel := context.WithTimeout(r.Context(), h.options.Timeout)
	defer cancel()
	defer func() {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			h.options.Logger.WarnEvery("timeout", "%s %s hit the %s request timeout; results may be partial (raise --timeout)", r.Method, r.URL.Path, h.options.Timeout)
		}
	}()

	// initialize always starts a new session. Other methods must present a
	// live session id; an unknown or expired one gets HTTP 404, which tells
	// the client to re-initialize (MCP Streamable HTTP).
	if req.Method == "initialize" {
		// A notification gets no response, so a session made for one could
		// never be used or ended: it would only fill the store until it
		// idled out. initialize must be a request.
		if isNotification {
			writeRPCError(w, nil, 400, &rpcError{Code: -32600, Message: "initialize must be a request with an id"})
			return
		}
		sessionID, err := h.sessions.create()
		if errors.Is(err, errTooManySessions) {
			h.options.Logger.WarnEvery("sessions", "%d live sessions reached; initialize is refused until one ends or idles out", maxSessions)
			writeRPCError(w, req.ID, 503, &rpcError{Code: -32000, Message: "too many live sessions; end an idle one with DELETE or retry later"})
			return
		}
		if err != nil {
			writeRPCError(w, req.ID, 500, &rpcError{Code: -32000, Message: "failed to allocate a session"})
			return
		}
		result, rpcErr := handle(ctx, h.options.Options, req.Method, req.Params)
		if rpcErr != nil {
			h.sessions.terminate(sessionID)
			w.WriteHeader(400)
			_ = json.NewEncoder(evidence.JSONWriter(w)).Encode(rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: rpcErr})
			return
		}
		w.Header().Set("Mcp-Session-Id", sessionID)
		_ = json.NewEncoder(evidence.JSONWriter(w)).Encode(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: result})
		return
	}
	if sessionID := r.Header.Get("Mcp-Session-Id"); sessionID == "" {
		writeRPCError(w, req.ID, 400, &rpcError{Code: -32000, Message: "Mcp-Session-Id header is required after initialize"})
		return
	} else if !h.sessions.touch(sessionID) {
		writeRPCError(w, req.ID, 404, &rpcError{Code: -32001, Message: "session not found or expired; initialize a new one"})
		return
	}
	if req.Method == "tools/call" && !h.work.Allow() {
		h.options.Logger.WarnEvery("work-rate", "tool call rate limit reached; tool calls are refused with 429")
		w.Header().Set("Retry-After", "1")
		writeRPCError(w, req.ID, 429, &rpcError{Code: -32000, Message: "tool call rate exhausted"})
		return
	}
	result, rpcErr := handle(ctx, h.options.Options, req.Method, req.Params)
	if isNotification {
		w.WriteHeader(202)
		return
	}
	if rpcErr != nil {
		w.WriteHeader(400)
	}
	_ = json.NewEncoder(evidence.JSONWriter(w)).Encode(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: result, Error: rpcErr})
}

// writeRPCError writes status and, when rpcErr is non-nil, a JSON-RPC
// error body. Headers must already be set.
func writeRPCError(w http.ResponseWriter, id json.RawMessage, status int, rpcErr *rpcError) {
	w.WriteHeader(status)
	if rpcErr != nil {
		_ = json.NewEncoder(evidence.JSONWriter(w)).Encode(rpcResponse{JSONRPC: "2.0", ID: id, Error: rpcErr})
	}
}

// ServeHTTPTransport serves h on address, which must be a literal loopback
// IP unless allowNonLoopback is set, until ctx is canceled.
func ServeHTTPTransport(ctx context.Context, address string, h *HTTPHandler, allowNonLoopback bool, ready func(string)) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return errors.New("listen address must include a literal IP and port")
	}
	if !allowNonLoopback && !ip.IsLoopback() {
		return errors.New("MCP HTTP server may bind only to a literal loopback IP unless explicitly allowed")
	}
	listener, err := httpserve.Listen(address)
	if err != nil {
		return err
	}
	server := &http.Server{Handler: logx.AccessLog(h.options.Logger, h), ErrorLog: logx.ServerErrorLog(h.options.Logger), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: h.options.Timeout + 2*time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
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
