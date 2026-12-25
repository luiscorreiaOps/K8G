package aitools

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
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/llm/local"
	"github.com/luiscorreiaOps/K8G/internal/mcp"
)

// MCP is the broker served to a terminal AI agent (claude, codex, gemini,
// opencode, ...) for the life of one question: MCP over Streamable HTTP
// on 127.0.0.1 at a random port, with a random bearer token for this
// question only, offering only the broker's tools. Every call goes
// through Broker.Run with egress, exactly as a provider's tool loop does:
// validated, bounded, logged, recorded in the answer and, for an agent
// whose model is outside this machine, pseudonymized.
type MCP struct {
	// URL is the endpoint ("http://127.0.0.1:PORT/mcp") and Token the
	// bearer credential the agent must send.
	URL, Token string
	srv        *http.Server
	once       sync.Once
	done       chan struct{}
}

// mcpProtocols are the MCP revisions this server answers; an initialize
// asking for another gets the newest.
var mcpProtocols = []string{"2025-06-18", "2025-03-26", "2024-11-05"}

// maxMCPBody bounds one request: a tool call carries a few short
// arguments.
const maxMCPBody = 16 << 10

// ServeMCP serves b on a new loopback listener until ctx ends or Stop is
// called. egress is the agent's model egress path (nil when that model
// runs on this machine). It never binds to anything but 127.0.0.1.
func ServeMCP(ctx context.Context, b *Broker, egress *local.ToolEgress) (*MCP, error) {
	if b == nil {
		return nil, errors.New("no tool broker")
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	m := &MCP{Token: hex.EncodeToString(raw), done: make(chan struct{})}
	port := ln.Addr().(*net.TCPAddr).Port
	host := "127.0.0.1:" + strconv.Itoa(port)
	m.URL = "http://" + host + "/mcp"
	h := &mcpHandler{b: b, egress: egress, token: m.Token, host: host, sessions: map[string]bool{}}
	m.srv = &http.Server{Handler: h, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: b.o.TotalTimeout + 10*time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8 << 10}
	go func() { _ = m.srv.Serve(ln) }()
	go func() {
		select {
		case <-ctx.Done():
			m.Stop()
		case <-m.done:
		}
	}()
	return m, nil
}

// Stop ends the server: the listener closes and the token is dead. It is
// safe to call more than once.
func (m *MCP) Stop() {
	m.once.Do(func() {
		close(m.done)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if m.srv.Shutdown(ctx) != nil {
			_ = m.srv.Close()
		}
	})
}

// ClaudeConfig is the --mcp-config JSON of a terminal agent that takes
// Claude Code's format: this one server, named k8g, with its token.
// Write it with WriteConfig, never on a command line (other local users
// can read a process's arguments).
func (m *MCP) ClaudeConfig() ([]byte, error) {
	return json.Marshal(map[string]any{"mcpServers": map[string]any{"k8g": map[string]any{
		"type": "http", "url": m.URL, "headers": map[string]string{"Authorization": "Bearer " + m.Token},
	}}})
}

// AllowedTools is the --allowedTools pattern that allows only this
// server's tools.
const AllowedTools = "mcp__k8g__*"

// WriteConfig writes the agent's MCP configuration to a new private file
// (0600) in dir, which must be a private directory (0700) of the current
// user, and returns its path. The caller removes it when the question
// ends.
func (m *MCP) WriteConfig(dir string) (string, error) {
	st, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	if !st.IsDir() || st.Mode().Perm()&0o077 != 0 {
		return "", errors.New("the MCP configuration directory must be a private (0700) directory")
	}
	raw, err := m.ClaudeConfig()
	if err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, "k8g-mcp-*.json")
	if err != nil {
		return "", err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return "", err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(f.Name())
		return "", err
	}
	return filepath.Clean(f.Name()), nil
}

type mcpHandler struct {
	b        *Broker
	egress   *local.ToolEgress
	token    string
	host     string
	mu       sync.Mutex
	sessions map[string]bool
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func (h *mcpHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	writeErr := func(status int, id json.RawMessage, msg string) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(rpcResponse{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: -32000, Message: msg}})
	}
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+h.token)) != 1 {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeErr(http.StatusUnauthorized, nil, "authentication required")
		return
	}
	// A browser page cannot reach it: no Origin, and the Host must be
	// this listener (no DNS rebinding).
	if r.Header.Get("Origin") != "" || r.Host != h.host {
		writeErr(http.StatusForbidden, nil, "only a local agent may call this server")
		return
	}
	if r.URL.Path != "/mcp" {
		writeErr(http.StatusNotFound, nil, "route not found")
		return
	}
	switch r.Method {
	case http.MethodPost:
	case http.MethodDelete:
		h.mu.Lock()
		delete(h.sessions, r.Header.Get("Mcp-Session-Id"))
		h.mu.Unlock()
		w.WriteHeader(http.StatusOK)
		return
	default:
		w.Header().Set("Allow", "POST, DELETE")
		writeErr(http.StatusMethodNotAllowed, nil, "method not allowed")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxMCPBody+1))
	if err != nil || len(raw) > maxMCPBody {
		writeErr(http.StatusRequestEntityTooLarge, nil, "request too large")
		return
	}
	var req rpcRequest
	if json.Unmarshal(raw, &req) != nil || req.JSONRPC != "2.0" {
		writeErr(http.StatusBadRequest, nil, "invalid JSON-RPC request")
		return
	}
	notification := len(req.ID) == 0 || string(req.ID) == "null"
	if req.Method == "initialize" {
		id := make([]byte, 16)
		_, _ = rand.Read(id)
		session := hex.EncodeToString(id)
		h.mu.Lock()
		if len(h.sessions) >= 8 {
			h.mu.Unlock()
			writeErr(http.StatusServiceUnavailable, req.ID, "too many sessions")
			return
		}
		h.sessions[session] = true
		h.mu.Unlock()
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		version := mcpProtocols[0]
		for _, v := range mcpProtocols {
			if v == p.ProtocolVersion {
				version = v
			}
		}
		w.Header().Set("Mcp-Session-Id", session)
		_ = json.NewEncoder(w).Encode(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{
			"protocolVersion": version,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "k8g", "version": "ai-tools"},
			"instructions":    "Read-only K8G tools for one question. " + About,
		}})
		return
	}
	h.mu.Lock()
	live := h.sessions[r.Header.Get("Mcp-Session-Id")]
	h.mu.Unlock()
	if !live {
		writeErr(http.StatusNotFound, req.ID, "session not found; initialize first")
		return
	}
	if notification {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	switch req.Method {
	case "ping":
		_ = json.NewEncoder(w).Encode(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}})
	case "tools/list":
		var tools []mcp.Tool
		for _, s := range h.b.Specs() {
			tools = append(tools, mcp.Tool{Name: s.Name, Description: s.Description, InputSchema: s.Parameters})
		}
		_ = json.NewEncoder(w).Encode(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"tools": tools}})
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if json.Unmarshal(req.Params, &p) != nil || p.Name == "" {
			_ = json.NewEncoder(w).Encode(rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid params"}})
			return
		}
		args := p.Arguments
		if len(args) == 0 || string(args) == "null" {
			args = json.RawMessage("{}")
		}
		res := h.b.Run(r.Context(), local.ToolCall{Name: p.Name, Args: args, Egress: h.egress})
		_ = json.NewEncoder(w).Encode(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: mcp.CallResult{Content: []mcp.Content{{Type: "text", Text: res.Text}}, IsError: res.IsError}})
	default:
		_ = json.NewEncoder(w).Encode(rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32601, Message: "method not found"}})
	}
}
