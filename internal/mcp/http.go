// HTTP transport for the same read-only MCP tool registry Serve (stdio)
// already exposes -- one authenticated JSON-RPC 2.0 request per POST,
// loopback-only by default, same auth/rate-limit/concurrency posture
// internal/localapi and internal/a2a already use. handle() itself (the
// actual tool dispatch) is completely transport-agnostic and shared
// unchanged with the stdio path -- this file is only ever the HTTP
// envelope around it, including the MCP Streamable HTTP session lifecycle
// (initialize issues an Mcp-Session-Id, every later request must echo it,
// and DELETE ends it) that only this transport needs.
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
)

// HTTPOptions is Options plus the credential this transport requires --
// stdio has no equivalent concept (a local process pipe is already
// trusted), so this is a distinct, additive type rather than a change to
// Options itself.
type HTTPOptions struct {
	Options
	// Token is this server's own static bearer credential (same shape and
	// generation as internal/localapi.GenerateToken/LoadToken -- reuse
	// those, do not mint a separate format).
	Token string
	// TokenReviewer, if set, is an additional accepted credential exactly
	// like internal/localapi.Options.TokenReviewer -- a real Kubernetes
	// identity, independently authorized, accepted alongside the static
	// Token. Optional: nil preserves static-token-only behavior.
	TokenReviewer func(ctx context.Context, token string) (string, error)
}

type HTTPHandler struct {
	options  HTTPOptions
	limit    *rate.Limiter
	slots    chan struct{}
	sessions *sessionStore
}

// maxHTTPBodyBytes bounds one request body -- a JSON-RPC call here is
// always small (a tool name plus a handful of short string/int
// arguments), the same reasoning internal/localapi already applies to
// its own POST bodies.
const maxHTTPBodyBytes = 4096

// sessionIdleTTL is how long a session survives without any request before
// it is treated as expired; this server's own documented concurrency
// budget (2 in-flight slots, 2 req/s) keeps the number of concurrently
// live sessions small, so a generous idle window costs little and avoids
// forcing a real client to re-initialize in the middle of a slow
// investigation.
const sessionIdleTTL = 30 * time.Minute

// sessionStore tracks the MCP sessions this server has issued, per the
// Streamable HTTP transport's session-negotiation lifecycle: a session is
// created on initialize, its id must be echoed back via the
// Mcp-Session-Id header on every subsequent request, and it can be ended
// either by idling past sessionIdleTTL or by an explicit client DELETE.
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

// create allocates a fresh, cryptographically random session id (32 bytes,
// hex-encoded -- 64 visible ASCII characters, well within what the MCP
// spec allows for Mcp-Session-Id) and records it as live.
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

// terminate ends a session immediately (idempotent: reports whether it was
// live beforehand), used both to honor an explicit client DELETE and to
// avoid leaking a session id for an initialize call that itself failed.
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
	return &HTTPHandler{options: o, limit: rate.NewLimiter(rate.Every(time.Second), 2), slots: make(chan struct{}, 2), sessions: newSessionStore(sessionIdleTTL)}, nil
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
	_, err := h.options.TokenReviewer(ctx, header[len(prefix):])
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
		w.Header().Set("Retry-After", "1")
		writeRPCError(w, nil, 429, &rpcError{Code: -32000, Message: "request rate exhausted"})
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		writeRPCError(w, nil, 429, &rpcError{Code: -32000, Message: "concurrency budget exhausted"})
		return
	}
	// DELETE Mcp-Session-Id explicitly ends a session (MCP Streamable HTTP
	// session lifecycle); it carries no JSON-RPC body.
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

	// initialize starts a new session regardless of any session id the
	// request happens to carry; every other method must present the live
	// session id that a prior initialize returned (MCP Streamable HTTP
	// session negotiation), and gets a 404 -- not a JSON-RPC error result
	// -- when it doesn't, so a real client knows to re-initialize rather
	// than retry the same call.
	if req.Method == "initialize" {
		sessionID, err := h.sessions.create()
		if err != nil {
			writeRPCError(w, req.ID, 500, &rpcError{Code: -32000, Message: "failed to allocate a session"})
			return
		}
		result, rpcErr := handle(ctx, h.options.Options, req.Method, req.Params)
		if isNotification {
			w.WriteHeader(202)
			return
		}
		if rpcErr != nil {
			h.sessions.terminate(sessionID)
			w.WriteHeader(400)
			_ = json.NewEncoder(w).Encode(rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: rpcErr})
			return
		}
		w.Header().Set("Mcp-Session-Id", sessionID)
		_ = json.NewEncoder(w).Encode(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: result})
		return
	}
	if sessionID := r.Header.Get("Mcp-Session-Id"); sessionID == "" {
		writeRPCError(w, req.ID, 400, &rpcError{Code: -32000, Message: "Mcp-Session-Id header is required after initialize"})
		return
	} else if !h.sessions.touch(sessionID) {
		writeRPCError(w, req.ID, 404, &rpcError{Code: -32001, Message: "session not found or expired; initialize a new one"})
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
	_ = json.NewEncoder(w).Encode(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: result, Error: rpcErr})
}

// writeRPCError writes the HTTP status line only (headers already set by
// the caller); when rpcErr is non-nil it also writes a complete
// JSON-RPC error body, otherwise the caller writes its own body next
// (used for the ordinary dispatch path, where the body is the full
// rpcResponse envelope including a possible Result).
func writeRPCError(w http.ResponseWriter, id json.RawMessage, status int, rpcErr *rpcError) {
	w.WriteHeader(status)
	if rpcErr != nil {
		_ = json.NewEncoder(w).Encode(rpcResponse{JSONRPC: "2.0", ID: id, Error: rpcErr})
	}
}

// ServeHTTPTransport binds a literal loopback address (unless
// allowNonLoopback is set) and serves h until ctx is cancelled -- the
// exact same posture internal/a2a.Serve already uses.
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
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	server := &http.Server{Handler: h, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: h.options.Timeout + 2*time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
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
