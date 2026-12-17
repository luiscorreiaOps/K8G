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
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/mcp"
	"github.com/luiscorreiaOps/K8G/internal/notify"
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

// pushConfig is the push-notification delivery target set via
// SetTaskPushNotificationConfig. secret is never serialized anywhere
// (see TaskPushNotificationConfig's doc comment) -- it exists purely to
// be handed to notify.Webhook at delivery time.
type pushConfig struct {
	url    string
	secret []byte
}

// taskStore is a bounded, in-memory, single-process task record -- not a
// durable job queue. A task is stored as soon as SendMessage accepts it
// (TASK_STATE_SUBMITTED), updated in place as it progresses, and reaches a
// terminal state asynchronously (see sendMessage/run); nothing here
// survives a process restart. running and push share the same id space
// and the same maxTasks bound as tasks/order: evicting a task also drops
// its push config and, defensively, cancels and forgets any cancel func
// still recorded for it (only possible if a task somehow outlives
// maxTasks other tasks created after it, which Options.Timeout makes
// practically unreachable, but correctness must not depend on that).
type taskStore struct {
	mu      sync.Mutex
	tasks   map[string]Task
	order   []string
	running map[string]context.CancelFunc
	push    map[string]pushConfig
}

func newTaskStore() *taskStore {
	return &taskStore{tasks: map[string]Task{}, running: map[string]context.CancelFunc{}, push: map[string]pushConfig{}}
}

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
		if cancel, ok := s.running[oldest]; ok {
			cancel()
			delete(s.running, oldest)
		}
		delete(s.push, oldest)
		delete(s.tasks, oldest)
	}
}
func (s *taskStore) get(id string) (Task, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tasks[id]
	return t, ok
}

func (s *taskStore) setCancel(id string, cancel context.CancelFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.running[id] = cancel
}
func (s *taskStore) clearCancel(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.running, id)
}

// cancel invokes and forgets the running task's cancel func, reporting
// whether one was actually found -- a task with none recorded has
// already reached a terminal state (run's deferred clearCancel already
// ran), so there is nothing left to cancel.
func (s *taskStore) cancel(id string) bool {
	s.mu.Lock()
	cancel, ok := s.running[id]
	s.mu.Unlock()
	if !ok {
		return false
	}
	cancel()
	return true
}

func (s *taskStore) setPush(id string, cfg pushConfig) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.push[id] = cfg
}
func (s *taskStore) getPush(id string) (pushConfig, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, ok := s.push[id]
	return cfg, ok
}

// taskBus fans out every stored Task snapshot to whichever
// SendStreamingMessage/ResubscribeTask requests are currently subscribed
// to that task's ID, so a long-running task's real state transitions
// (Submitted -> Working -> a terminal state) can be observed as they
// happen instead of only polled via GetTask. Delivery is best-effort and
// non-blocking: a slow or gone subscriber must never hold up the task
// goroutine that is publishing, so a full subscriber channel just drops
// the update (the subscriber's next GetTask, or the terminal event it
// eventually does receive, catches it up).
type taskBus struct {
	mu   sync.Mutex
	subs map[string]map[chan Task]struct{}
}

func newTaskBus() *taskBus { return &taskBus{subs: map[string]map[chan Task]struct{}{}} }

func (b *taskBus) subscribe(id string) chan Task {
	ch := make(chan Task, 8)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.subs[id] == nil {
		b.subs[id] = map[chan Task]struct{}{}
	}
	b.subs[id][ch] = struct{}{}
	return ch
}

func (b *taskBus) unsubscribe(id string, ch chan Task) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.subs[id], ch)
	if len(b.subs[id]) == 0 {
		delete(b.subs, id)
	}
	close(ch)
}

func (b *taskBus) publish(t Task) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for ch := range b.subs[t.ID] {
		select {
		case ch <- t:
		default:
		}
	}
}

// isTerminal reports whether state is one a task never leaves once
// reached -- the signal both awaitTerminal and serveStream use to know
// when to stop waiting/streaming.
func isTerminal(state string) bool {
	switch state {
	case TaskStateCompleted, TaskStateFailed, TaskStateCanceled, TaskStateRejected:
		return true
	}
	return false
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
	bus     *taskBus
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
		Capabilities:         AgentCapabilities{Streaming: true, PushNotifications: true, ExtendedAgentCard: false},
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
	h := &Handler{options: o, store: newTaskStore(), bus: newTaskBus()}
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

// sendMessage records a TASK_STATE_SUBMITTED task and returns immediately,
// launching the actual mcp.CallTool invocation in a background goroutine
// (run) against a context detached from this request's own (ctx is only
// used to serve the HTTP response that accepted the task; the request
// ending must not cancel work that was already accepted) but bounded by
// its own fresh Options.Timeout deadline, and cancelable independently via
// CancelTask. This is what makes CancelTask/streaming/push genuinely
// meaningful: before this, every task was already terminal by the time it
// was ever stored.
func (h *Handler) sendMessage(ctx context.Context, identity string, req SendMessageRequest) (Task, *rpcError) {
	skillReq, err := extractSkillRequest(req.Message)
	if err != nil {
		return Task{}, &rpcError{Code: errInvalidParams, Message: err.Error()}
	}
	task := Task{
		ID: newID(), ContextID: req.Message.ContextID, History: []Message{req.Message}, Owner: identity,
		Status: TaskStatus{State: TaskStateSubmitted, Timestamp: time.Now().UTC().Format(time.RFC3339)},
	}
	h.store.put(task)
	h.bus.publish(task)

	execCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), h.options.Timeout)
	h.store.setCancel(task.ID, cancel)
	go h.run(execCtx, task.ID, skillReq)
	return task, nil
}

// run executes skillReq's mcp.CallTool to completion (or until execCtx is
// canceled, by CancelTask, or its own timeout expires) and stores/publishes
// every real state transition: Submitted -> Working -> exactly one terminal
// state. Once terminal, it fires any configured push notification and
// forgets the task's cancel func (see taskStore.cancel's doc comment).
func (h *Handler) run(execCtx context.Context, id string, skillReq skillRequest) {
	defer h.store.clearCancel(id)

	task, ok := h.store.get(id)
	if !ok {
		return
	}
	task.Status = TaskStatus{State: TaskStateWorking, Timestamp: time.Now().UTC().Format(time.RFC3339)}
	h.store.put(task)
	h.bus.publish(task)

	mcpOpts := mcp.Options{
		Version: h.options.Version, Timeout: h.options.Timeout, Collect: h.options.Collect,
		Advisor: h.options.Advisor, LokiClient: h.options.LokiClient, PrometheusClient: h.options.PrometheusClient, TempoClient: h.options.TempoClient,
		LogLimit: h.options.LogLimit, TraceLimit: h.options.TraceLimit,
		IncidentStore: h.options.IncidentStore, MaxPriorIncidentAge: h.options.MaxPriorIncidentAge, ConcurrentIncidentWindow: h.options.ConcurrentIncidentWindow,
	}
	result := mcp.CallTool(execCtx, mcpOpts, skillReq.Skill, skillReq.Arguments)
	now := time.Now().UTC().Format(time.RFC3339)
	switch {
	case errors.Is(execCtx.Err(), context.Canceled):
		// Only ever reached via CancelTask explicitly invoking the stored
		// cancel func -- a naturally expired Options.Timeout deadline
		// surfaces as context.DeadlineExceeded instead, which falls
		// through to the ordinary result.IsError handling below exactly
		// as it already did before this task could be canceled at all.
		task.Status = TaskStatus{State: TaskStateCanceled, Timestamp: now}
	case result.IsError:
		text := "tool call failed"
		if len(result.Content) > 0 {
			text = result.Content[0].Text
		}
		task.Status = TaskStatus{State: TaskStateFailed, Timestamp: now, Message: &Message{MessageID: newID(), Role: RoleAgent, Parts: []Part{{Text: text}}}}
	default:
		var parts []Part
		for _, c := range result.Content {
			parts = append(parts, Part{Data: json.RawMessage(c.Text), MediaType: "application/json"})
		}
		task.Status = TaskStatus{State: TaskStateCompleted, Timestamp: now}
		task.Artifacts = []Artifact{{ArtifactID: newID(), Name: skillReq.Skill, Parts: parts}}
	}
	h.store.put(task)
	h.bus.publish(task)
	h.deliverPush(task)
}

// awaitTerminal blocks until id's stored Task reaches a terminal state or
// ctx ends, whichever comes first -- used by CancelTask so its response
// actually reflects the cancellation having taken effect, rather than a
// possibly-still-Working snapshot taken before run() even observed the
// cancellation. Bounded by ctx (the RPC's own Options.Timeout-bounded
// context): this can never block longer than a normal request already
// could.
func (h *Handler) awaitTerminal(ctx context.Context, id string) Task {
	if t, ok := h.store.get(id); ok && isTerminal(t.Status.State) {
		return t
	}
	ch := h.bus.subscribe(id)
	defer h.bus.unsubscribe(id, ch)
	// A terminal publish may have landed in the gap between the check
	// above and subscribing -- re-check now that no subsequent publish
	// can be missed, closing that race.
	if t, ok := h.store.get(id); ok && isTerminal(t.Status.State) {
		return t
	}
	for {
		select {
		case t, ok := <-ch:
			if !ok {
				t, _ := h.store.get(id)
				return t
			}
			if isTerminal(t.Status.State) {
				return t
			}
		case <-ctx.Done():
			t, _ := h.store.get(id)
			return t
		}
	}
}

// deliverPush fires a best-effort, bounded, signed webhook when task
// reaches a terminal state, reusing internal/notify.Webhook's existing
// HMAC-SHA256 signing/retry/size-cap behavior rather than a second
// delivery implementation. Runs detached from any request: a push
// failure must never affect the task's own already-stored result, and no
// caller is still waiting on this by the time a task goes terminal.
func (h *Handler) deliverPush(task Task) {
	cfg, ok := h.store.getPush(task.ID)
	if !ok {
		return
	}
	wh := notify.Webhook{URL: cfg.url, Secret: cfg.secret, MaxAttempts: 3}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = wh.Send(ctx, "task", task)
	}()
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
		if !h.store.cancel(req.ID) {
			return nil, &rpcError{Code: errTaskNotCancelable, Message: "task already reached a terminal state; nothing to cancel"}
		}
		return h.awaitTerminal(ctx, req.ID), nil
	case "SetTaskPushNotificationConfig":
		var req SetTaskPushNotificationConfigRequest
		d := json.NewDecoder(bytes.NewReader(params))
		d.DisallowUnknownFields()
		if err := d.Decode(&req); err != nil || req.TaskID == "" || req.URL == "" {
			return nil, &rpcError{Code: errInvalidParams, Message: "invalid params"}
		}
		if u, err := url.Parse(req.URL); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
			return nil, &rpcError{Code: errInvalidParams, Message: "invalid push notification URL"}
		}
		task, ok := h.store.get(req.TaskID)
		if !ok || !ownerMatches(task, identity) {
			return nil, &rpcError{Code: errTaskNotFound, Message: "task not found"}
		}
		h.store.setPush(req.TaskID, pushConfig{url: req.URL, secret: []byte(req.Secret)})
		return TaskPushNotificationConfig{TaskID: req.TaskID, URL: req.URL}, nil
	case "GetTaskPushNotificationConfig":
		var req GetTaskPushNotificationConfigRequest
		if json.Unmarshal(params, &req) != nil || req.TaskID == "" {
			return nil, &rpcError{Code: errInvalidParams, Message: "invalid params"}
		}
		task, ok := h.store.get(req.TaskID)
		if !ok || !ownerMatches(task, identity) {
			return nil, &rpcError{Code: errTaskNotFound, Message: "task not found"}
		}
		cfg, ok := h.store.getPush(req.TaskID)
		if !ok {
			return nil, &rpcError{Code: errTaskNotFound, Message: "no push notification config set for this task"}
		}
		return TaskPushNotificationConfig{TaskID: req.TaskID, URL: cfg.url}, nil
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
	if req.Method == "SendStreamingMessage" || req.Method == "ResubscribeTask" {
		h.serveStream(w, r, identity, req, write)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.options.Timeout)
	defer cancel()
	result, rpcErr := h.handle(ctx, identity, req.Method, req.Params)
	write(http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: result, Error: rpcErr})
}

// serveStream backs SendStreamingMessage (accepts a new message exactly
// like SendMessage, then streams its task's state) and ResubscribeTask
// (streams an already-existing task's remaining state, or just its
// current terminal snapshot if it already finished) over Server-Sent
// Events: each event's data is one JSON-RPC response carrying a Task
// snapshot (the simpler of the two StreamResponse oneof shapes this
// server could emit -- a TaskStatusUpdateEvent/TaskArtifactUpdateEvent
// pair would convey the same information no more precisely, since every
// state change this server produces changes Status and, at most once at
// completion, Artifacts together). write is still used for the
// validation-failure path, before any stream has actually been opened --
// an ordinary single JSON response is the right shape for a request that
// was never accepted.
func (h *Handler) serveStream(w http.ResponseWriter, r *http.Request, identity string, req rpcRequest, write func(int, rpcResponse)) {
	var taskID string
	switch req.Method {
	case "SendStreamingMessage":
		var smReq SendMessageRequest
		d := json.NewDecoder(bytes.NewReader(req.Params))
		d.DisallowUnknownFields()
		if err := d.Decode(&smReq); err != nil || smReq.Message.MessageID == "" || len(smReq.Message.Parts) == 0 {
			write(http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: errInvalidParams, Message: "invalid params"}})
			return
		}
		ctx, span := telemetry.Tracer().Start(r.Context(), "k8g.a2a.request", trace.WithAttributes(telemetry.String("method", req.Method)))
		task, rpcErr := h.sendMessage(ctx, identity, smReq)
		span.End()
		if rpcErr != nil {
			write(http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: rpcErr})
			return
		}
		taskID = task.ID
	case "ResubscribeTask":
		var rReq GetTaskRequest
		if json.Unmarshal(req.Params, &rReq) != nil || rReq.ID == "" {
			write(http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: errInvalidParams, Message: "invalid params"}})
			return
		}
		task, ok := h.store.get(rReq.ID)
		if !ok || !ownerMatches(task, identity) {
			write(http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: errTaskNotFound, Message: "task not found"}})
			return
		}
		taskID = rReq.ID
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		write(http.StatusInternalServerError, rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: errInternal, Message: "streaming unsupported"}})
		return
	}
	// Subscribe before the headers switch to event-stream mode: anything
	// published from here on must not be missed, even one published in
	// the instant before the first snapshot below is read.
	ch := h.bus.subscribe(taskID)
	defer h.bus.unsubscribe(taskID, ch)

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	writeEvent := func(t Task) (terminal bool) {
		raw, err := json.Marshal(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: SendMessageResult{Task: &t}})
		if err != nil {
			return true
		}
		if _, err := fmt.Fprintf(w, "data: %s\n\n", raw); err != nil {
			return true
		}
		flusher.Flush()
		return isTerminal(t.Status.State)
	}

	if current, ok := h.store.get(taskID); ok && writeEvent(current) {
		return
	}
	for {
		select {
		case t, ok := <-ch:
			if !ok || writeEvent(t) {
				return
			}
		case <-r.Context().Done():
			return
		}
	}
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
