package a2a

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/mcp"
	"github.com/luiscorreiaOps/K8G/internal/observability/loki"
	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
	"github.com/luiscorreiaOps/K8G/internal/observability/tempo"
	"github.com/luiscorreiaOps/K8G/internal/planner"
	"github.com/luiscorreiaOps/K8G/internal/servetls"
	"github.com/luiscorreiaOps/K8G/internal/telemetry"
	"go.opentelemetry.io/otel/trace"
)

const (
	protocolVersion = "1.0"
	maxTasks        = 256
	maxBodyBytes    = 64 << 10
)

// JSON-RPC 2.0 error codes. The standard four are from the JSON-RPC 2.0
// spec itself; the three A2A-specific ones are from A2A v1.0 section 5.4
// ("Error Code Mappings").
const (
	errParse             = -32700
	errInvalidRequest    = -32600
	errMethodNotFound    = -32601
	errInvalidParams     = -32602
	errInternal          = -32603
	errTaskNotFound      = -32001
	errTaskNotCancelable = -32002
)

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

// taskStore is a bounded, in-memory, single-process task record -- not a
// durable job queue. Every task created by this server is already terminal
// by the time it is stored (see Options' synchronous-only scope note in
// types.go), so this exists only so a subsequent GetTask/CancelTask call can
// retrieve it; nothing here survives a process restart.
type taskStore struct {
	mu    sync.Mutex
	tasks map[string]Task
	order []string
}

func newTaskStore() *taskStore { return &taskStore{tasks: map[string]Task{}} }

func (s *taskStore) put(t Task) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.tasks[t.ID]; !exists {
		s.order = append(s.order, t.ID)
	}
	s.tasks[t.ID] = t
	for len(s.order) > maxTasks {
		oldest := s.order[0]
		s.order = s.order[1:]
		delete(s.tasks, oldest)
	}
}
func (s *taskStore) get(id string) (Task, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tasks[id]
	return t, ok
}

type Options struct {
	Token     string
	Timeout   time.Duration
	Version   string
	PublicURL string
	Collect   func(context.Context) (domain.Bundle, error)
	// TokenReviewer, if set, is an additional accepted credential alongside
	// the static Token above -- see internal/localapi.Options.TokenReviewer
	// for the full rationale (typically internal/k8sauth.Verifier.Verify).
	// Optional: nil preserves the exact prior static-token-only behavior.
	TokenReviewer func(ctx context.Context, token string) (string, error)
	// Advisor, LokiClient/PrometheusClient/TempoClient and IncidentStore are
	// passed straight through to mcp.CallTool (see internal/mcp.Options'
	// own doc comment for the full rationale, identical here): operator-
	// time startup options only, never a per-call, caller-supplied
	// endpoint. Optional: leaving all of them unset preserves the exact
	// prior behavior.
	Advisor                  planner.Advisor
	LokiClient               *loki.Client
	PrometheusClient         *prometheus.Client
	TempoClient              *tempo.Client
	LogLimit, TraceLimit     int
	IncidentStore            *incidentstore.Store
	MaxPriorIncidentAge      time.Duration
	ConcurrentIncidentWindow time.Duration
}

type Handler struct {
	options Options
	store   *taskStore
	card    AgentCard
}

func newID() string {
	raw := make([]byte, 16)
	_, _ = rand.Read(raw)
	return hex.EncodeToString(raw)
}

func agentCard(o Options) AgentCard {
	skills := make([]AgentSkill, 0, len(mcp.Tools))
	for _, t := range mcp.Tools {
		skills = append(skills, AgentSkill{ID: t.Name, Name: t.Name, Description: t.Description, Tags: []string{"kubernetes", "read-only", "diagnostics"}})
	}
	return AgentCard{
		Name:                 "k8g",
		Description:          "Read-only Kubernetes diagnostics (scan, incidents, investigate, plan); no execution or approval capability is exposed over this interface.",
		SupportedInterfaces:  []AgentInterface{{URL: o.PublicURL, ProtocolBinding: "JSONRPC", ProtocolVersion: protocolVersion}},
		Version:              o.Version,
		Capabilities:         AgentCapabilities{Streaming: false, PushNotifications: false, ExtendedAgentCard: false},
		SecuritySchemes:      map[string]SecurityScheme{"bearer": {HTTPAuthSecurityScheme: &HTTPAuthSecurityScheme{Scheme: "Bearer"}}},
		SecurityRequirements: []SecurityRequirement{{Schemes: map[string][]string{"bearer": {}}}},
		DefaultInputModes:    []string{"application/json"},
		DefaultOutputModes:   []string{"application/json"},
		Skills:               skills,
	}
}

func New(o Options) (*Handler, error) {
	if len(o.Token) != 64 || o.Timeout < time.Second || o.Timeout > 10*time.Minute || o.Collect == nil || o.Version == "" || o.PublicURL == "" {
		return nil, errors.New("invalid A2A server configuration")
	}
	h := &Handler{options: o, store: newTaskStore()}
	h.card = agentCard(o)
	return h, nil
}

// authenticate returns the caller's identity alongside whether it is
// accepted at all. The shared static Token has exactly one trust domain
// by construction (anyone holding it is, by definition, the same single
// caller this project's single-shared-secret deployments have always
// assumed), so it maps to the "" sentinel identity; a TokenReviewer-
// verified credential maps to whatever distinct identity string it
// returns, letting callers who share one server but hold different
// credentials be told apart for task ownership (see ownerMatches).
func (h *Handler) authenticate(r *http.Request) (identity string, ok bool) {
	expected := "Bearer " + h.options.Token
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte(expected)) == 1 {
		return "", true
	}
	if h.options.TokenReviewer == nil {
		return "", false
	}
	const prefix = "Bearer "
	header := r.Header.Get("Authorization")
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

// ownerMatches is the single access-control check GetTask/CancelTask both
// apply before returning anything about a stored Task: the identity that
// made THIS request must be the same one that created it via SendMessage.
// A mismatch is treated identically to the task never having existed
// (errTaskNotFound), never a distinct "forbidden" response, so a caller
// probing another tenant's task IDs cannot even learn whether a given ID
// is valid for someone else.
func ownerMatches(task Task, identity string) bool { return task.Owner == identity }

// skillRequest is this server's contract for a Message's one meaningful
// Part: a structured "data" Part shaped exactly like an MCP tools/call
// request, so both protocols share one request shape in addition to sharing
// dispatch logic.
type skillRequest struct {
	Skill     string          `json:"skill"`
	Arguments json.RawMessage `json:"arguments"`
}

func extractSkillRequest(m Message) (skillRequest, error) {
	for _, p := range m.Parts {
		if len(p.Data) == 0 {
			continue
		}
		var req skillRequest
		d := json.NewDecoder(bytes.NewReader(p.Data))
		d.DisallowUnknownFields()
		if err := d.Decode(&req); err != nil || req.Skill == "" {
			return skillRequest{}, errors.New(`data Part must decode to {"skill","arguments"} with a non-empty skill`)
		}
		return req, nil
	}
	return skillRequest{}, errors.New("message must contain exactly one data Part naming a skill")
}

func (h *Handler) sendMessage(ctx context.Context, identity string, req SendMessageRequest) (Task, *rpcError) {
	skillReq, err := extractSkillRequest(req.Message)
	if err != nil {
		return Task{}, &rpcError{Code: errInvalidParams, Message: err.Error()}
	}
	callCtx, cancel := context.WithTimeout(ctx, h.options.Timeout)
	defer cancel()
	mcpOpts := mcp.Options{
		Version: h.options.Version, Timeout: h.options.Timeout, Collect: h.options.Collect,
		Advisor: h.options.Advisor, LokiClient: h.options.LokiClient, PrometheusClient: h.options.PrometheusClient, TempoClient: h.options.TempoClient,
		LogLimit: h.options.LogLimit, TraceLimit: h.options.TraceLimit,
		IncidentStore: h.options.IncidentStore, MaxPriorIncidentAge: h.options.MaxPriorIncidentAge, ConcurrentIncidentWindow: h.options.ConcurrentIncidentWindow,
	}
	result := mcp.CallTool(callCtx, mcpOpts, skillReq.Skill, skillReq.Arguments)
	now := time.Now().UTC().Format(time.RFC3339)
	task := Task{ID: newID(), ContextID: req.Message.ContextID, History: []Message{req.Message}, Owner: identity}
	if result.IsError {
		text := "tool call failed"
		if len(result.Content) > 0 {
			text = result.Content[0].Text
		}
		task.Status = TaskStatus{State: TaskStateFailed, Timestamp: now, Message: &Message{MessageID: newID(), Role: RoleAgent, Parts: []Part{{Text: text}}}}
		h.store.put(task)
		return task, nil
	}
	var parts []Part
	for _, c := range result.Content {
		parts = append(parts, Part{Data: json.RawMessage(c.Text), MediaType: "application/json"})
	}
	task.Status = TaskStatus{State: TaskStateCompleted, Timestamp: now}
	task.Artifacts = []Artifact{{ArtifactID: newID(), Name: skillReq.Skill, Parts: parts}}
	h.store.put(task)
	return task, nil
}

func (h *Handler) handle(ctx context.Context, identity string, method string, params json.RawMessage) (any, *rpcError) {
	ctx, span := telemetry.Tracer().Start(ctx, "k8g.a2a.request", trace.WithAttributes(telemetry.String("method", method)))
	defer span.End()
	switch method {
	case "SendMessage":
		var req SendMessageRequest
		d := json.NewDecoder(bytes.NewReader(params))
		d.DisallowUnknownFields()
		if err := d.Decode(&req); err != nil || req.Message.MessageID == "" || len(req.Message.Parts) == 0 {
			return nil, &rpcError{Code: errInvalidParams, Message: "invalid params"}
		}
		task, rpcErr := h.sendMessage(ctx, identity, req)
		if rpcErr != nil {
			return nil, rpcErr
		}
		return SendMessageResult{Task: &task}, nil
	case "GetTask":
		var req GetTaskRequest
		if json.Unmarshal(params, &req) != nil || req.ID == "" {
			return nil, &rpcError{Code: errInvalidParams, Message: "invalid params"}
		}
		task, ok := h.store.get(req.ID)
		if !ok || !ownerMatches(task, identity) {
			return nil, &rpcError{Code: errTaskNotFound, Message: "task not found"}
		}
		return task, nil
	case "CancelTask":
		var req CancelTaskRequest
		if json.Unmarshal(params, &req) != nil || req.ID == "" {
			return nil, &rpcError{Code: errInvalidParams, Message: "invalid params"}
		}
		task, ok := h.store.get(req.ID)
		if !ok || !ownerMatches(task, identity) {
			return nil, &rpcError{Code: errTaskNotFound, Message: "task not found"}
		}
		// Every task recorded by this server is already terminal (see the
		// package doc): there is nothing in-flight to actually cancel.
		return nil, &rpcError{Code: errTaskNotCancelable, Message: "task already reached a terminal state; nothing to cancel"}
	default:
		return nil, &rpcError{Code: errMethodNotFound, Message: "method not found"}
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.URL.Path == "/.well-known/agent-card.json" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(h.card)
		return
	}
	if r.URL.Path != "/a2a" {
		http.NotFound(w, r)
		return
	}
	identity, authed := h.authenticate(r)
	if !authed {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "application/json required", http.StatusUnsupportedMediaType)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil || len(raw) > maxBodyBytes {
		http.Error(w, "request exceeds 64 KiB or cannot be read", http.StatusRequestEntityTooLarge)
		return
	}
	var req rpcRequest
	write := func(status int, resp rpcResponse) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(resp)
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		write(http.StatusOK, rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: errParse, Message: "parse error"}})
		return
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		write(http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: errInvalidRequest, Message: "invalid request"}})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.options.Timeout)
	defer cancel()
	result, rpcErr := h.handle(ctx, identity, req.Method, req.Params)
	write(http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: result, Error: rpcErr})
}

// Serve binds a literal loopback address by default, matching every other
// authenticated server in this codebase (internal/localapi, internal/metrics).
// tlsConfig is the zero value by default (plain HTTP, unchanged); set it
// to terminate TLS (optionally mutual TLS) directly -- a THIRD option
// alongside a service mesh sidecar's own mTLS or accepting plaintext via
// allowNonLoopback, see internal/servetls's package doc.
func Serve(ctx context.Context, address string, h *Handler, allowNonLoopback bool, tlsConfig servetls.Config, ready func(string)) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return errors.New("listen address must include a literal IP and port")
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return errors.New("listen address must include a literal IP and port")
	}
	if !allowNonLoopback && !ip.IsLoopback() {
		return errors.New("A2A server may bind only to a literal loopback IP unless --allow-nonloopback-bind is explicitly set")
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	server := &http.Server{Handler: h, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: h.options.Timeout + 2*time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192, BaseContext: func(net.Listener) context.Context { return ctx }}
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
	err = tlsConfig.Serve(server, listener)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Health performs one unauthenticated agent-card fetch -- the public
// endpoint by design -- confirming the process is actually listening and
// answering without spending a collection budget on every health check.
// tlsTrustFile/tlsServerName are both empty by default (plain HTTP,
// unchanged); set both when Serve was given a non-zero servetls.Config,
// since the listener then requires TLS for every connection, including
// this loopback one -- tlsServerName must match a DNS name the server's
// own certificate was actually issued for (its literal loopback IP
// never is), and tlsTrustFile is checked, never skipped, so this never
// degrades into an unauthenticated TLS connection.
func Health(ctx context.Context, address, tlsTrustFile, tlsServerName string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return errors.New("health target must be literal loopback")
	}
	scheme := "http"
	var tlsClientConfig *tls.Config
	if tlsTrustFile != "" {
		if tlsServerName == "" {
			return errors.New("tlsServerName is required alongside tlsTrustFile")
		}
		tlsClientConfig, err = servetls.TrustConfig(tlsTrustFile)
		if err != nil {
			return err
		}
		tlsClientConfig.ServerName = tlsServerName
		scheme = "https"
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+address+"/.well-known/agent-card.json", nil)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true, TLSClientConfig: tlsClientConfig}, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect denied") }}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return errors.New("A2A health check failed")
	}
	return nil
}
