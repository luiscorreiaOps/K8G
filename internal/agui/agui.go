// Package agui serves K8G's read-only work as an Agent User Interaction
// Protocol (AG-UI) event stream, so an agent UI can show a run as it
// happens instead of waiting for a report.
//
// What it streams is the deterministic engine: a collection, the analysis
// and the findings. No model is involved, nothing is mutated, and the
// request cannot ask for anything outside a closed set of read-only
// requests. A message that is not one of them ends the run with RunError
// rather than being interpreted.
//
// The wire contract follows docs.ag-ui.com: a POST carrying RunAgentInput
// as JSON, answered with server-sent events whose data lines are AG-UI
// events keyed by "type". The event names used here are the ones that
// documentation lists (RunStarted, StepStarted, StepFinished,
// TextMessageStart, TextMessageContent, TextMessageEnd, RunFinished,
// RunError). An older AG-UI spelling used SCREAMING_SNAKE_CASE; this
// server speaks the current one.
package agui

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/changes"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/httpserve"
	"github.com/luiscorreiaOps/K8G/internal/logx"
)

// Path is the endpoint an AG-UI client posts RunAgentInput to.
const Path = "/agui"

// maxBodyBytes caps RunAgentInput regardless of Content-Length.
const maxBodyBytes = 1 << 20

// maxMessages and maxMessageBytes bound what a client may send: this
// server reads only the last user message, and a closed request set needs
// no more than a short line.
const (
	maxMessages     = 64
	maxMessageBytes = 4096
	// maxIDBytes bounds threadId and runId, which every event repeats: an
	// unbounded ID would turn one request into a stream many times its
	// size. AG-UI clients use UUIDs.
	maxIDBytes = 256
)

// maxConcurrentRuns bounds how many runs collect at once. Every run reads
// the cluster, so parallel requests multiply API traffic on the served
// namespace; one at a time is enough for a UI, and a request that finds no
// free slot within runWait is refused before any stream begins.
const maxConcurrentRuns = 1

const runWait = 5 * time.Second

// streamGrace is how long past Options.Timeout the last events of a run
// may take to reach the client before the connection is cut.
const streamGrace = 2 * time.Second

// Requests are the closed set of read-only things a run may ask for. The
// text is matched exactly, after trimming and lowercasing, so no
// interpretation happens anywhere.
const (
	RequestScan      = "scan"
	RequestIncidents = "incidents"
	RequestCoverage  = "coverage"
	RequestChanges   = "changes"
)

// requests is the set in the order a refusal names them. A request is one
// word with no argument: a request that took a target would have to be
// parsed, and parsing is what this server does not do.
var requests = []string{RequestScan, RequestIncidents, RequestCoverage, RequestChanges}

// runAgentInput is the subset of AG-UI's RunAgentInput this server reads.
// Unknown fields are refused rather than ignored, so a client cannot
// believe it passed something that was dropped.
type runAgentInput struct {
	ThreadID       string            `json:"threadId"`
	RunID          string            `json:"runId"`
	ParentRunID    string            `json:"parentRunId,omitempty"`
	State          json.RawMessage   `json:"state,omitempty"`
	Messages       []message         `json:"messages"`
	Tools          []json.RawMessage `json:"tools"`
	Context        []json.RawMessage `json:"context"`
	ForwardedProps json.RawMessage   `json:"forwardedProps,omitempty"`
	Resume         []json.RawMessage `json:"resume,omitempty"`
}

type message struct {
	ID      string `json:"id"`
	Role    string `json:"role"`
	Content string `json:"content,omitempty"`
	Name    string `json:"name,omitempty"`
}

type Options struct {
	// Logger reports refused requests and limits; nil discards them.
	Logger *logx.Logger
	// Token is the bearer token every request must present (64 hex
	// characters, from "k8g agui-token").
	Token string
	// Namespace is the scope every run reads, and the only one.
	Namespace string
	// Timeout bounds one run.
	Timeout time.Duration
	// Collect and Analyze are the read-only pipeline: no mutation path is
	// reachable from this server.
	Collect func(context.Context) (domain.Bundle, error)
	Analyze func(domain.Bundle) domain.Report
	// Group turns a report into incidents, for the incidents request.
	Group func(domain.Report) []domain.Incident
}

type Handler struct {
	options Options
	// running bounds concurrent collections (maxConcurrentRuns).
	running chan struct{}
}

func New(o Options) (*Handler, error) {
	if len(o.Token) != 64 || o.Namespace == "" || o.Timeout < time.Second || o.Timeout > 10*time.Minute ||
		o.Collect == nil || o.Analyze == nil || o.Group == nil {
		return nil, errors.New("invalid agui server configuration")
	}
	return &Handler{options: o, running: make(chan struct{}, maxConcurrentRuns)}, nil
}

func (h *Handler) authenticate(r *http.Request) bool {
	expected := "Bearer " + h.options.Token
	return subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte(expected)) == 1
}

// event is one AG-UI event. Only the fields this server sets are present;
// a reader that wants timestamp or metadata gets them when set.
type event map[string]any

// writer frames events as server-sent events and flushes each one, so a UI
// sees a run progress instead of receiving it at the end.
type writer struct {
	w       http.ResponseWriter
	flusher http.Flusher
}

func (sw writer) send(e event) error {
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	// evidence.EscapeJSON keeps control and format characters out of a
	// stream a terminal or a browser may render.
	if _, err := fmt.Fprintf(sw.w, "data: %s\n\n", evidence.EscapeJSON(raw)); err != nil {
		return err
	}
	sw.flusher.Flush()
	return nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !h.authenticate(r) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}
	if r.URL.Path != Path {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming is not supported by this server", http.StatusInternalServerError)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil {
		http.Error(w, "cannot read request body", http.StatusBadRequest)
		return
	}
	if len(body) > maxBodyBytes {
		http.Error(w, "request body exceeded size budget", http.StatusRequestEntityTooLarge)
		return
	}
	// One value, every key once: a repeated key or a second value would let
	// the input say two things with one of them silently winning.
	if evidence.RejectDuplicates(body) != nil {
		http.Error(w, "invalid RunAgentInput", http.StatusBadRequest)
		return
	}
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.DisallowUnknownFields()
	var input runAgentInput
	if err := decoder.Decode(&input); err != nil {
		http.Error(w, "invalid RunAgentInput", http.StatusBadRequest)
		return
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		http.Error(w, "invalid RunAgentInput", http.StatusBadRequest)
		return
	}
	if input.ThreadID == "" || input.RunID == "" {
		http.Error(w, "RunAgentInput needs threadId and runId", http.StatusBadRequest)
		return
	}
	if len(input.ThreadID) > maxIDBytes || len(input.RunID) > maxIDBytes {
		http.Error(w, fmt.Sprintf("threadId and runId must be at most %d bytes", maxIDBytes), http.StatusBadRequest)
		return
	}
	if len(input.Messages) > maxMessages {
		http.Error(w, "too many messages", http.StatusRequestEntityTooLarge)
		return
	}
	// The slot is taken only for an input that is complete and valid, so a
	// client sending its body slowly, or an invalid one, never holds it;
	// still before any stream exists, so a refusal here is an HTTP status
	// a client can retry, not a run that started and then failed.
	wait := time.NewTimer(runWait)
	select {
	case h.running <- struct{}{}:
		wait.Stop()
	case <-wait.C:
		w.Header().Set("Retry-After", "1")
		http.Error(w, "too many runs at once", http.StatusTooManyRequests)
		return
	case <-r.Context().Done():
		wait.Stop()
		return
	}
	defer func() { <-h.running }()
	// The whole response must be written within the run's timeout: a
	// client that stops reading would otherwise block a write, and with it
	// the only run slot, for as long as it keeps the connection open.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(h.options.Timeout + streamGrace))

	// The stream starts before the request is interpreted: a refusal is
	// itself a run, reported as RunError, which is what a UI expects.
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	sw := writer{w: w, flusher: flusher}
	ids := map[string]any{"threadId": input.ThreadID, "runId": input.RunID}
	if err := sw.send(event{"type": "RunStarted", "threadId": input.ThreadID, "runId": input.RunID}); err != nil {
		return
	}

	request, err := requestOf(input.Messages)
	if err != nil {
		h.fail(sw, ids, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.options.Timeout)
	defer cancel()
	h.run(ctx, sw, ids, request)
}

// requestOf reads the last user message and matches it against the closed
// request set. Nothing else in the input decides what runs.
func requestOf(messages []message) (string, error) {
	for i := len(messages) - 1; i >= 0; i-- {
		if messages[i].Role != "user" {
			continue
		}
		if len(messages[i].Content) > maxMessageBytes {
			return "", errors.New("the message is longer than this server accepts")
		}
		asked := strings.ToLower(strings.TrimSpace(messages[i].Content))
		for _, request := range requests {
			if asked == request {
				return request, nil
			}
		}
		quoted := make([]string, len(requests))
		for i, request := range requests {
			quoted[i] = strconv.Quote(request)
		}
		return "", fmt.Errorf("this server answers only %s; it does not interpret anything else", strings.Join(quoted, ", "))
	}
	return "", errors.New("no user message in RunAgentInput")
}

func (h *Handler) fail(sw writer, ids map[string]any, message string) {
	e := event{"type": "RunError", "message": message}
	for k, v := range ids {
		e[k] = v
	}
	_ = sw.send(e)
}

// run streams the read-only pipeline: one collection step, one analysis
// step, then the result as a text message, then RunFinished.
func (h *Handler) run(ctx context.Context, sw writer, ids map[string]any, request string) {
	step := func(name, kind string) error {
		e := event{"type": kind, "stepName": name}
		for k, v := range ids {
			e[k] = v
		}
		return sw.send(e)
	}
	if err := step("collect", "StepStarted"); err != nil {
		return
	}
	bundle, err := h.options.Collect(ctx)
	if err != nil {
		h.fail(sw, ids, "collection failed: "+evidence.Safe(err.Error()))
		return
	}
	if err := step("collect", "StepFinished"); err != nil {
		return
	}
	if err := step("analyze", "StepStarted"); err != nil {
		return
	}
	report := h.options.Analyze(bundle)
	if err := step("analyze", "StepFinished"); err != nil {
		return
	}

	messageID := "k8g-" + request
	start := event{"type": "TextMessageStart", "messageId": messageID, "role": "assistant"}
	for k, v := range ids {
		start[k] = v
	}
	if err := sw.send(start); err != nil {
		return
	}
	for _, line := range h.lines(request, bundle, report) {
		content := event{"type": "TextMessageContent", "messageId": messageID, "delta": line}
		for k, v := range ids {
			content[k] = v
		}
		if err := sw.send(content); err != nil {
			return
		}
	}
	end := event{"type": "TextMessageEnd", "messageId": messageID}
	for k, v := range ids {
		end[k] = v
	}
	if err := sw.send(end); err != nil {
		return
	}
	finished := event{"type": "RunFinished"}
	for k, v := range ids {
		finished[k] = v
	}
	_ = sw.send(finished)
}

// lines is the answer, one delta per line: the findings or the incidents,
// with their own severities and rules, and never a conclusion the report
// does not carry.
func (h *Handler) lines(request string, bundle domain.Bundle, report domain.Report) []string {
	switch request {
	case RequestCoverage:
		out := []string{fmt.Sprintf("Coverage of namespace %s is %s.", h.options.Namespace, report.Status)}
		for _, c := range report.Coverage {
			line := fmt.Sprintf("%s: %s, %d object(s)", evidence.Safe(c.Resource), c.Status, c.Objects)
			if c.Reason != "" {
				line += " (" + evidence.Safe(c.Reason) + ")"
			}
			out = append(out, line)
		}
		if len(out) == 1 {
			out = append(out, "No collection target reported a coverage entry.")
		}
		return out
	case RequestChanges:
		return h.changeLines(bundle, report)
	}
	if request == RequestIncidents {
		incidents := h.options.Group(report)
		if len(incidents) == 0 {
			return []string{"No incident in namespace " + h.options.Namespace + "."}
		}
		out := make([]string, 0, len(incidents)+1)
		out = append(out, fmt.Sprintf("%d incident(s) in namespace %s, coverage %s.", len(incidents), h.options.Namespace, report.Status))
		for _, i := range incidents {
			out = append(out, fmt.Sprintf("%s %s/%s: %d finding(s), rules %s", i.Severity,
				evidence.Safe(i.Resource.Kind), evidence.Safe(i.Resource.Name), len(i.FindingRefs),
				evidence.Safe(strings.Join(i.Rules, ", "))))
		}
		return out
	}
	if len(report.Findings) == 0 {
		return []string{"No finding in namespace " + h.options.Namespace + "."}
	}
	out := make([]string, 0, len(report.Findings)+1)
	out = append(out, fmt.Sprintf("%d finding(s) in namespace %s, coverage %s.", len(report.Findings), h.options.Namespace, report.Status))
	for _, f := range report.Findings {
		out = append(out, fmt.Sprintf("%s %s on %s/%s: %s", f.Severity, f.Analyzer,
			evidence.Safe(f.Resource.Kind), evidence.Safe(f.Resource.Name), evidence.Safe(f.Explanation)))
	}
	return out
}

// changeLines reports, per failing workload, the changes that preceded its
// first failure signal and the ones that followed it. Timing only: a change
// before a failure is a supporting signal, and one after it cannot explain
// the failure at all.
func (h *Handler) changeLines(bundle domain.Bundle, report domain.Report) []string {
	var out []string
	roots := map[string]bool{}
	var set *changes.Set
	for _, f := range report.Findings {
		if f.Severity != "warning" && f.Severity != "critical" {
			continue
		}
		if set == nil {
			set = changes.NewSet(bundle, report.Topology, report.Findings)
		}
		root := set.Root(f.Resource.Key())
		if roots[root] {
			continue
		}
		roots[root] = true
		view := set.ForTarget(root, changes.DefaultWindow)
		if view == nil {
			continue
		}
		before, after := set.Suspects(view), set.Later(view)
		out = append(out, fmt.Sprintf("%s/%s: first failure signal at %s; %d change(s) before it, %d after it.",
			evidence.Safe(view.Root.Kind), evidence.Safe(view.Root.Name), view.FirstFailureAt, len(before), len(after)))
		for _, c := range before {
			out = append(out, fmt.Sprintf("  before, %ds: %s %s/%s: %s", c.BeforeFailureSeconds, c.Kind,
				evidence.Safe(c.Resource.Kind), evidence.Safe(c.Resource.Name), evidence.Safe(c.Summary)))
		}
		for _, c := range after {
			out = append(out, fmt.Sprintf("  after: %s %s/%s: %s (cannot explain a failure that preceded it)", c.Kind,
				evidence.Safe(c.Resource.Kind), evidence.Safe(c.Resource.Name), evidence.Safe(c.Summary)))
		}
	}
	if len(out) == 0 {
		return []string{"No failing workload in namespace " + h.options.Namespace + " has a timestamped failure signal to place changes against."}
	}
	return out
}

// Serve runs the AG-UI server on address until ctx is done. It binds only
// to a literal loopback IP unless allowNonLoopback is set; then only the
// token protects it.
func Serve(ctx context.Context, address string, h *Handler, allowNonLoopback bool, ready func(string)) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return errors.New("listen address must include a literal IP and port")
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return errors.New("listen address must include a literal IP and port")
	}
	if !allowNonLoopback && !ip.IsLoopback() {
		return errors.New("agui server may bind only to a literal loopback IP unless --allow-nonloopback-bind is explicitly set")
	}
	listener, err := httpserve.Listen(address)
	if err != nil {
		return err
	}
	server := &http.Server{Handler: logx.AccessLog(h.options.Logger, h), ErrorLog: logx.ServerErrorLog(h.options.Logger),
		ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 10 * time.Second,
		// No WriteTimeout: a run streams for as long as Options.Timeout
		// allows, and ServeHTTP sets the write deadline of each run.
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192,
		BaseContext: func(net.Listener) context.Context { return ctx }}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = server.Shutdown(shutdown)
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
