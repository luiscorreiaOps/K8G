// HTTP transport for the same read-only MCP tool registry Serve (stdio)
// already exposes -- one authenticated JSON-RPC 2.0 request per POST,
// loopback-only by default, same auth/rate-limit/concurrency posture
// internal/localapi and internal/a2a already use. handle() itself (the
// actual tool dispatch) is completely transport-agnostic and shared
// unchanged with the stdio path -- this file is only ever the HTTP
// envelope around it.
package mcp

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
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
	options HTTPOptions
	limit   *rate.Limiter
	slots   chan struct{}
}

// maxHTTPBodyBytes bounds one request body -- a JSON-RPC call here is
// always small (a tool name plus a handful of short string/int
// arguments), the same reasoning internal/localapi already applies to
// its own POST bodies.
const maxHTTPBodyBytes = 4096

func NewHTTP(o HTTPOptions) (*HTTPHandler, error) {
	if len(o.Token) != 64 || o.Collect == nil || o.Timeout < time.Second || o.Timeout > 10*time.Minute {
		return nil, errors.New("invalid MCP HTTP server configuration")
	}
	return &HTTPHandler{options: o, limit: rate.NewLimiter(rate.Every(time.Second), 2), slots: make(chan struct{}, 2)}, nil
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
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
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
	ctx, cancel := context.WithTimeout(r.Context(), h.options.Timeout)
	defer cancel()
	result, rpcErr := handle(ctx, h.options.Options, req.Method, req.Params)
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
