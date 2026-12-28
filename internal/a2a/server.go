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
	"sync"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/httpserve"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/mcp"
	"github.com/luiscorreiaOps/K8G/internal/notify"
	"github.com/luiscorreiaOps/K8G/internal/observability/loki"
	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
	"github.com/luiscorreiaOps/K8G/internal/observability/tempo"
	"github.com/luiscorreiaOps/K8G/internal/planner"
	"github.com/luiscorreiaOps/K8G/internal/servetls"
	"github.com/luiscorreiaOps/K8G/internal/telemetry"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/time/rate"
)

const (
	protocolVersion = "1.0"
	maxTasks        = 256
	maxBodyBytes    = 64 << 10
	// maxRunningTasks bounds tool calls running at once. Each reads the
	// cluster; without it, one caller could start maxTasks collections at
	// once, and by submitting maxTasks more evict other callers' tasks.
	maxRunningTasks = 4
)

// JSON-RPC 2.0 error codes; the last two are A2A-specific (A2A v1.0
// section 5.4, "Error Code Mappings").
const (
	errParse             = -32700
	errInvalidRequest    = -32600
	errMethodNotFound    = -32601
	errInvalidParams     = -32602
	errInternal          = -32603
	errTaskNotFound      = -32001
	errTaskNotCancelable = -32002
	// errBusy is in the JSON-RPC server error range: no task was accepted,
	// and the same request may be retried later.
	errBusy = -32000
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

// pushConfig is the delivery target set via SetTaskPushNotificationConfig.
// secret is never serialized; it is only handed to notify.Webhook.
type pushConfig struct {
	url    string
	secret []byte
}

// taskStore is a bounded, in-memory task record; nothing survives a
// restart. running, push and pushed share the maxTasks bound with tasks:
// evicting a task drops its push config and cancels any cancel func still
// recorded for it.
type taskStore struct {
	mu      sync.Mutex
	tasks   map[string]Task
	order   []string
	running map[string]context.CancelFunc
	push    map[string]pushConfig
	// pushed records tasks whose terminal push was already claimed, so a
	// config set while the task finishes still delivers exactly once.
	pushed map[string]bool
}

func newTaskStore() *taskStore {
	return &taskStore{tasks: map[string]Task{}, running: map[string]context.CancelFunc{}, push: map[string]pushConfig{}, pushed: map[string]bool{}}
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
		delete(s.pushed, oldest)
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

// cancel aborts id's in-flight call and reports whether it did. A task whose
// terminal state is already stored is not cancelable even while its cancel
// func is still registered (run clears it only after storing and publishing
// the result).
func (s *taskStore) cancel(id string) bool {
	s.mu.Lock()
	cancel, ok := s.running[id]
	if t, stored := s.tasks[id]; stored && isTerminal(t.Status.State) {
		ok = false
	}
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

// claimPush returns id's push config once; later calls report false.
func (s *taskStore) claimPush(id string) (pushConfig, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, ok := s.push[id]
	if !ok || s.pushed[id] {
		return pushConfig{}, false
	}
	s.pushed[id] = true
	return cfg, true
}

func (s *taskStore) getPush(id string) (pushConfig, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg, ok := s.push[id]
	return cfg, ok
}

// taskBus fans out stored Task snapshots to the streaming requests
// subscribed to that task. Delivery is non-blocking: a full subscriber
// channel drops the update so a slow subscriber never stalls the task
// goroutine.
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

// isTerminal reports whether state is one a task never leaves.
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
	// TokenReviewer, if set, accepts bearer tokens in addition to Token
	// (typically internal/k8sauth.Verifier.Verify) and returns the caller's
	// identity.
	TokenReviewer func(ctx context.Context, token string) (string, error)
	// The fields below through ConcurrentIncidentWindow are passed to
	// mcp.CallTool (see mcp.Options). They are operator configuration, never
	// caller-supplied; all are optional.
	Advisor                  planner.Advisor
	LokiClient               *loki.Client
	PrometheusClient         *prometheus.Client
	TempoClient              *tempo.Client
	LogLimit, TraceLimit     int
	IncidentStore            *incidentstore.Store
	MaxPriorIncidentAge      time.Duration
	ConcurrentIncidentWindow time.Duration
	// RunbookSearch, Ranking and RankingScope have mcp.Options' meaning:
	// the search_runbooks skill and learned ranking for the incidents
	// skill, both configured only at startup.
	RunbookSearch mcp.RunbookSearcher
	Ranking       bool
	RankingScope  string
	// PushDestinations limits push notification URLs: https to public
	// addresses only, except for the hosts it explicitly allows.
	PushDestinations notify.Destinations
	// Logger reports push deliveries that failed or timed out and tasks cut
	// short by Timeout (rate limited); nil discards them.
	Logger *logx.Logger
}

type Handler struct {
	options Options
	store   *taskStore
	bus     *taskBus
	card    AgentCard
	// submit and running bound how fast tasks are accepted and how many
	// run at once; a refusal accepts no task.
	submit     *rate.Limiter
	running    chan struct{}
	pushClient *http.Client
	pushes     sync.WaitGroup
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
	h := &Handler{options: o, store: newTaskStore(), bus: newTaskBus(), pushClient: o.PushDestinations.Client(10 * time.Second),
		submit: rate.NewLimiter(rate.Every(time.Second), maxRunningTasks), running: make(chan struct{}, maxRunningTasks)}
	h.card = agentCard(o)
	return h, nil
}

// authenticate returns the caller's identity and whether it is accepted.
// The static Token maps to the "" identity; a TokenReviewer-verified
// credential maps to the identity it returns, so callers holding different
// credentials own separate tasks (see ownerMatches).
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

// ownerMatches reports whether identity created task. Callers answer a
// mismatch with errTaskNotFound rather than "forbidden", so another
// caller's task IDs cannot be probed.
func ownerMatches(task Task, identity string) bool { return task.Owner == identity }

// skillRequest is the expected content of a Message's data Part. It mirrors
// an MCP tools/call request so both protocols share one request shape.
type skillRequest struct {
	Skill     string          `json:"skill"`
	Arguments json.RawMessage `json:"arguments"`
}

func extractSkillRequest(m Message) (skillRequest, error) {
	var found []json.RawMessage
	for _, p := range m.Parts {
		if len(p.Data) > 0 {
			found = append(found, p.Data)
		}
	}
	// Exactly one data Part, holding one JSON value: a second Part or
	// trailing bytes would be content one reader acts on and another
	// ignores.
	if len(found) != 1 {
		return skillRequest{}, errors.New("message must contain exactly one data Part naming a skill")
	}
	var req skillRequest
	d := json.NewDecoder(bytes.NewReader(found[0]))
	d.DisallowUnknownFields()
	if err := d.Decode(&req); err != nil || req.Skill == "" {
		return skillRequest{}, errors.New(`data Part must decode to {"skill","arguments"} with a non-empty skill`)
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return skillRequest{}, errors.New("data Part must hold a single JSON object")
	}
	return req, nil
}

// sendMessage stores a submitted task and runs the tool call in the
// background. The execution context is detached from the request (its end
// must not cancel accepted work), bounded by Options.Timeout and cancelable
// via CancelTask.
func (h *Handler) sendMessage(ctx context.Context, identity string, req SendMessageRequest) (Task, *rpcError) {
	skillReq, err := extractSkillRequest(req.Message)
	if err != nil {
		return Task{}, &rpcError{Code: errInvalidParams, Message: err.Error()}
	}
	if !h.submit.Allow() {
		h.options.Logger.WarnEvery("submit-rate", "tasks are submitted faster than one a second; the excess is refused")
		return Task{}, &rpcError{Code: errBusy, Message: "tasks are submitted too fast; retry later"}
	}
	select {
	case h.running <- struct{}{}:
	default:
		h.options.Logger.WarnEvery("running", "%d tasks are running; new ones are refused until one ends", maxRunningTasks)
		return Task{}, &rpcError{Code: errBusy, Message: "too many tasks running; retry when one has finished"}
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

// run executes the tool call and stores and publishes each state transition
// (Working, then one terminal state). It then fires any configured push
// notification and forgets the task's cancel func.
func (h *Handler) run(execCtx context.Context, id string, skillReq skillRequest) {
	defer func() { <-h.running }()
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
		RunbookSearch: h.options.RunbookSearch, Ranking: h.options.Ranking, RankingScope: h.options.RankingScope,
	}
	result := mcp.CallTool(execCtx, mcpOpts, skillReq.Skill, skillReq.Arguments)
	if errors.Is(execCtx.Err(), context.DeadlineExceeded) {
		h.options.Logger.WarnEvery("timeout", "a %s task hit the %s timeout (raise --timeout)", skillReq.Skill, h.options.Timeout)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	switch {
	case errors.Is(execCtx.Err(), context.Canceled):
		// Only CancelTask causes Canceled; an expired Options.Timeout is
		// DeadlineExceeded and is handled as an ordinary tool error.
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

// awaitTerminal blocks until id's stored Task is terminal or ctx ends, so
// CancelTask returns the canceled state rather than a stale Working one. It
// reports false when the task is gone from the store, evicted meanwhile.
func (h *Handler) awaitTerminal(ctx context.Context, id string) (Task, bool) {
	if t, ok := h.store.get(id); !ok || isTerminal(t.Status.State) {
		return t, ok
	}
	ch := h.bus.subscribe(id)
	defer h.bus.unsubscribe(id, ch)
	// Re-check: a terminal publish may have landed before subscribing.
	if t, ok := h.store.get(id); !ok || isTerminal(t.Status.State) {
		return t, ok
	}
	for {
		select {
		case t, ok := <-ch:
			if !ok {
				return h.store.get(id)
			}
			if isTerminal(t.Status.State) {
				return t, true
			}
		case <-ctx.Done():
			return h.store.get(id)
		}
	}
}

// deliverPush sends a signed notify.Webhook (HMAC-SHA256, retried) for a
// terminal task, at most once per task. It runs detached from any request;
// a failure is only logged and never affects the stored result.
func (h *Handler) deliverPush(task Task) {
	cfg, ok := h.store.claimPush(task.ID)
	if !ok {
		return
	}
	wh := notify.Webhook{URL: cfg.url, Secret: cfg.secret, MaxAttempts: 3, Client: h.pushClient}
	h.pushes.Add(1)
	go func() {
		defer h.pushes.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := wh.Send(ctx, "task", task); err != nil {
			h.options.Logger.WarnEvery("push", "push notification for a task failed after retries: %s", err)
		}
	}()
}

// waitPushes waits up to limit for push deliveries still in flight, so a
// shutdown does not cut them off.
func (h *Handler) waitPushes(limit time.Duration) {
	done := make(chan struct{})
	go func() { h.pushes.Wait(); close(done) }()
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		h.options.Logger.WarnEvery("push-shutdown", "push notifications still in flight after %s at shutdown were abandoned", limit)
	}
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
		task, ok = h.awaitTerminal(ctx, req.ID)
		if !ok {
			return nil, &rpcError{Code: errTaskNotFound, Message: "task not found"}
		}
		return task, nil
	case "SetTaskPushNotificationConfig":
		var req SetTaskPushNotificationConfigRequest
		d := json.NewDecoder(bytes.NewReader(params))
		d.DisallowUnknownFields()
		if err := d.Decode(&req); err != nil || req.TaskID == "" || req.URL == "" {
			return nil, &rpcError{Code: errInvalidParams, Message: "invalid params"}
		}
		if err := h.options.PushDestinations.Check(req.URL); err != nil {
			return nil, &rpcError{Code: errInvalidParams, Message: "invalid push notification URL: " + err.Error()}
		}
		task, ok := h.store.get(req.TaskID)
		if !ok || !ownerMatches(task, identity) {
			return nil, &rpcError{Code: errTaskNotFound, Message: "task not found"}
		}
		h.store.setPush(req.TaskID, pushConfig{url: req.URL, secret: []byte(req.Secret)})
		// A task that finished before the config arrived is notified now;
		// claimPush keeps this and run's own delivery to one notification.
		if current, ok := h.store.get(req.TaskID); ok && isTerminal(current.Status.State) {
			h.deliverPush(current)
		}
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
		_ = json.NewEncoder(evidence.JSONWriter(w)).Encode(h.card)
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
		_ = json.NewEncoder(evidence.JSONWriter(w)).Encode(resp)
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

// serveStream backs SendStreamingMessage (accept a message, then stream its
// task) and ResubscribeTask (stream an existing task's remaining states)
// over Server-Sent Events. Each event is a JSON-RPC response carrying a full
// Task snapshot; status and artifacts change together, so separate update
// events would add nothing. Validation failures get a plain JSON response
// before the stream opens.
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
	// Subscribe before reading the first snapshot so no publish is missed.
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

// Serve listens on address, which must be a literal loopback IP unless
// allowNonLoopback is set. A non-zero tlsConfig terminates TLS (optionally
// mutual TLS); see internal/servetls.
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
	listener, err := httpserve.Listen(address)
	if err != nil {
		return err
	}
	server := &http.Server{Handler: logx.AccessLog(h.options.Logger, h), ErrorLog: logx.ServerErrorLog(h.options.Logger), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: h.options.Timeout + 2*time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192, BaseContext: func(net.Listener) context.Context { return ctx }}
	if ready != nil {
		ready(listener.Addr().String())
	}
	err = httpserve.Run(ctx, server, 5*time.Second, func() error { return tlsConfig.Serve(server, listener) })
	h.waitPushes(10 * time.Second)
	return err
}

// Health fetches the public agent card from a loopback address, confirming
// the server answers without spending a collection budget. When Serve uses
// TLS, pass tlsTrustFile and tlsServerName (a DNS name on the server's
// certificate); the certificate is always verified.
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
		return fmt.Errorf("the server answered HTTP %d", response.StatusCode)
	}
	return nil
}
