package local

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/telemetry"
)

// Tool calling: a model may ask K8G to run one of a closed set of
// read-only tools (internal/aitools) while it answers a fixed question.
// This file holds the provider side: the tool definitions each wire
// format takes, the loop that runs a model's calls through a ToolRunner
// and sends the results back, and the egress hooks that keep every tool
// result on the same pseudonymization, DLP, policy and audit path as the
// prompt. The model never runs anything: it names a tool and its
// arguments, and the runner (K8G) decides, validates, runs and logs.

// ToolSpec is one tool as a model sees it: a name, what it returns and
// the JSON schema of its arguments.
type ToolSpec struct {
	Name        string
	Description string
	Parameters  map[string]any
}

// ToolCall is one call a model asked for.
type ToolCall struct {
	Name string
	// Args are the arguments as the model wrote them: pseudonyms, when
	// Egress is set.
	Args json.RawMessage
	// Egress is the egress path of the model that asked: nil for a model
	// on this machine. The runner restores Args through it, refuses a
	// denied namespace and prepares its result through it before the
	// result goes back to the model.
	Egress *ToolEgress
}

// ToolResult is what goes back to the model for one call: data text, or
// an error text the model may read.
type ToolResult struct {
	Text    string
	IsError bool
}

// ToolRunner runs the calls of one question. K8G's broker
// (internal/aitools) implements it: it validates every call against a
// closed allowlist, bounds and logs it, and never runs anything a model
// could not run through a k8g read-only command.
type ToolRunner interface {
	Specs() []ToolSpec
	Run(ctx context.Context, call ToolCall) ToolResult
	// MaxRounds bounds the model requests of one question.
	MaxRounds() int
}

// ToolAttempts is implemented by a ToolRunner that tells the model
// conversations of one question apart. AnswerWithTools starts one before
// its first request, so when a Router fails over, the profile that
// answers is credited only with the results it got, never with a label an
// earlier profile received.
type ToolAttempts interface {
	StartAttempt()
}

// ToolAnswerer is the tool-calling capability of Answerer: the same
// question, with tools the model may call before it answers. Advisor,
// Guarded and Router implement it.
type ToolAnswerer interface {
	AnswerWithTools(ctx context.Context, task, system, prompt string, maxTokens int, tools ToolRunner) (string, error)
}

// ToolsUnavailableError says the model cannot call tools: its server
// refused tool definitions, or the profile has no tool support. The
// caller asks again without tools and says so.
type ToolsUnavailableError struct{ Reason string }

func (e *ToolsUnavailableError) Error() string { return "tool calling is not available: " + e.Reason }

// Bounds of the tool loop. A round is one model request; a model asking
// for more than maxCallsPerTurn calls at once is not a valid answer.
const (
	MaxToolRounds       = 13
	maxCallsPerTurn     = 16
	maxToolArgsBytes    = 2048
	maxToolResponseBody = 16 << 10
	// finalRoundNote is added to the last results, when the next request
	// is the last one the loop sends.
	finalRoundNote = "K8G: no more tool calls are allowed for this question. Answer now from the data and the tool results you have."
	// reviewNote asks for one self-check against the tool results. It is
	// deliberately narrow: correct what the results do not support, drop
	// what they contradict, and keep the answer otherwise. It never asks
	// for more reasoning, more tools or a longer answer.
	reviewNote = "K8G: review the answer you just gave against the tool results in this conversation. Remove or correct anything the results do not support, and say nothing the results do not show. No more tool calls. Reply with the corrected answer only, or repeat it unchanged if it is already supported."
)

// toolIDPattern bounds the call IDs a provider returns; they are echoed
// back in the next request.
var toolIDPattern = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)

// toolNamePattern is every wire format's rule for a tool name.
var toolNamePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// ToolEgress is the egress path of tool results for one model outside
// this machine: the same guard, pseudonym table, deny-list, DLP and audit
// file as its prompt.
type ToolEgress struct {
	guard *EgressGuard
	task  string
}

// ToolEgress returns the tool-result egress path of g for task, or nil
// for a nil guard. internal/aitools uses it for an agent that reaches the
// tools over MCP; the provider loop builds its own.
func (g *EgressGuard) ToolEgress(task string) *ToolEgress {
	if g == nil {
		return nil
	}
	return &ToolEgress{guard: g, task: task}
}

// Identity is a comparable value, equal for two egress paths that apply
// the same guard (the same policy and pseudonym table), and nil for a
// model on this machine. A tool result cache keyed by it never serves
// one model's result to a model behind another guard.
func (e *ToolEgress) Identity() any {
	if e == nil {
		return nil
	}
	return e.guard
}

// Restore puts the original names back into text a model wrote.
func (e *ToolEgress) Restore(text string) string {
	if e == nil || e.guard.Mapper == nil {
		return text
	}
	return e.guard.Mapper.Restore(text)
}

// Pseudonymize is text as the model sees it: registered names replaced,
// unless --model-send-identifiers sends them in clear.
func (e *ToolEgress) Pseudonymize(text string) string {
	if e == nil || !e.guard.Pseudonymize || e.guard.Mapper == nil {
		return text
	}
	out, _ := e.guard.Mapper.Scrub(text)
	return out
}

// NamespaceDenied reports whether the egress policy denies ns.
func (e *ToolEgress) NamespaceDenied(ns string) bool {
	return e != nil && e.guard.NamespaceDenied(ns)
}

// Register records namespaces and names a tool result carries, so they
// are pseudonymized and checked against the deny-list.
func (e *ToolEgress) Register(namespaces, names []string) {
	if e == nil {
		return
	}
	e.guard.RegisterNamespaces(namespaces...)
	e.guard.RegisterNames(names...)
}

// Prepare is a tool result as it may be sent: the deny-list,
// pseudonymization and DLP of the egress guard, exactly as a prompt gets
// them. A refusal is an *EgressPolicyError and nothing is sent.
func (e *ToolEgress) Prepare(text string) (string, error) {
	if e == nil {
		return text, nil
	}
	out, err := e.guard.prepare(e.task, []string{text})
	if err != nil {
		return "", e.guard.logged(err)
	}
	return out.texts[0], nil
}

// ToolAuditEntry is one tool call in the egress audit file: the
// arguments as the model saw them and, in this private local file only,
// the real arguments they map to. It never holds a tool result.
type ToolAuditEntry struct {
	Time       string `json:"time"`
	Kind       string `json:"kind"`
	Task       string `json:"task"`
	Question   string `json:"question,omitempty"`
	Tool       string `json:"tool"`
	Args       string `json:"args"`
	LocalArgs  string `json:"localArgs,omitempty"`
	Outcome    string `json:"outcome"`
	Reason     string `json:"reason,omitempty"`
	Bytes      int    `json:"bytes"`
	DurationMS int64  `json:"durationMs"`
}

// Audit appends one tool call to the egress audit file, when one is
// configured; it reports whether a line was written.
func (e *ToolEgress) Audit(entry ToolAuditEntry) (bool, error) {
	if e == nil || e.guard.Audit == nil {
		return false, nil
	}
	entry.Kind, entry.Task = "tool-call", e.task
	if entry.Time == "" {
		entry.Time = time.Now().UTC().Format(time.RFC3339Nano)
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return false, err
	}
	a := e.guard.Audit
	a.mu.Lock()
	defer a.mu.Unlock()
	_, err = a.f.Write(append(raw, '\n'))
	return err == nil, err
}

// wireToolCall is one call parsed from a provider response.
type wireToolCall struct {
	id, name string
	// args go to the runner: nil when the model's arguments are not one
	// JSON object within maxToolArgsBytes, so the runner refuses the
	// call; echo is what the next request repeats ({} then).
	args, echo json.RawMessage
}

// toolTurn is one parsed model turn of the loop.
type toolTurn struct {
	text                      string
	calls                     []wireToolCall
	responseModel             string
	inputTokens, outputTokens int
	hasUsage                  bool
}

// AnswerWithTools is Answer with tools: the model may call the runner's
// tools, each call's result goes back to it, and the loop ends with its
// text answer, at most tools.MaxRounds() requests later. Every request
// goes through the same endpoint checks and egress guard as Answer; a
// tool result goes to a guarded endpoint only as ToolEgress.Prepare left
// it (the runner prepares it). A server that refuses tool definitions on
// the first request gives a *ToolsUnavailableError.
func (a Advisor) AnswerWithTools(ctx context.Context, task, system, prompt string, maxTokens int, tools ToolRunner) (string, error) {
	if len(prompt) > MaxAnswerPromptBytes {
		return "", fmt.Errorf("%s prompt is %d bytes, above the %d-byte limit", task, len(prompt), MaxAnswerPromptBytes)
	}
	if tools == nil {
		return a.Answer(ctx, task, system, prompt, maxTokens)
	}
	e, err := a.policy().resolve()
	if err != nil {
		return "", err
	}
	legacy := a.Provider == "" && !a.AllowExternal && a.APIKey.IsZero()
	cfg := a.providerConfig(e.external)
	if legacy {
		if a.Model == "" || len(a.Model) > 128 {
			return "", errors.New("invalid model name: it must be 1 to 128 characters")
		}
	} else if err := cfg.validate(); err != nil {
		return "", err
	}
	prompt, out, err := a.guardPrompt(e, task, prompt)
	if err != nil {
		return "", err
	}
	var egress *ToolEgress
	if e.guarded {
		egress = a.Guard.ToolEgress(task)
	}
	specs := tools.Specs()
	for _, s := range specs {
		if !toolNamePattern.MatchString(s.Name) {
			return "", fmt.Errorf("invalid tool name %q", s.Name)
		}
	}
	rounds := tools.MaxRounds()
	if rounds < 1 || rounds > MaxToolRounds {
		rounds = MaxToolRounds
	}
	timeout := clampTimeout(ctx, a.Timeout, a.TimeoutSetting)
	opts := sendOptions{cred: a.APIKey, timeoutSetting: a.TimeoutSetting, legacy: legacy}
	if e.external {
		opts.retries = hostedRetries
	}
	if at, ok := tools.(ToolAttempts); ok {
		at.StartAttempt()
	}
	msgs := cfg.firstMessages(system, prompt)
	for round := 0; ; round++ {
		final := round == rounds-1
		raw, err := json.Marshal(cfg.toolPayload(system, msgs, specs, final, maxTokens))
		if err != nil {
			return "", errors.New("invalid model request")
		}
		req := wireRequest{url: cfg.chatURL(e.url), header: cfg.authHeader(), body: raw}
		if legacy {
			req.header = http.Header{}
		}
		rctx, cancel := withRequestTimeout(ctx, timeout)
		body, err := send(rctx, e.tls, req, timeout, maxToolResponseBody, a.guardedSend(opts, e, task, req, out))
		cancel()
		if err != nil {
			var se *StatusError
			if round == 0 && errors.As(err, &se) && (se.Code == http.StatusBadRequest || se.Code == http.StatusUnprocessableEntity || se.Code == http.StatusNotImplemented) {
				return "", &ToolsUnavailableError{Reason: fmt.Sprintf("the model server refused tool definitions (HTTP %d)", se.Code)}
			}
			return "", redactError(err, a.APIKey)
		}
		turn, err := cfg.parseToolTurn(body)
		if err != nil {
			return "", err
		}
		if sink, ok := telemetry.GenAIUsageSink(ctx); ok {
			sink.RequestModel = a.Model
			sink.ResponseModel = turn.responseModel
			sink.ProviderName = otelProviderName(cfg.Provider, e.url.Hostname())
			if turn.hasUsage {
				sink.InputTokens += turn.inputTokens
				sink.OutputTokens += turn.outputTokens
			}
			sink.Reported = true
		}
		if len(turn.calls) == 0 || final {
			if strings.TrimSpace(turn.text) == "" {
				if len(turn.calls) > 0 {
					return "", &InvalidOutputError{msg: "the model asked for more tool calls after its last allowed round and gave no answer"}
				}
				return "", &InvalidOutputError{msg: "the model gave an empty answer"}
			}
			content := StripReasoning(turn.text)
			if a.DeepReview && round > 0 {
				// Exactly one extra request, and only when tool results
				// exist to check against.
				if reviewed := a.review(ctx, cfg, e, task, system, out, opts, timeout,
					append(msgs, cfg.assistantTurn(turn)), specs, maxTokens); reviewed != "" {
					content = reviewed
				}
			}
			if a.Guard != nil && a.Guard.Mapper != nil {
				content = a.Guard.Mapper.Restore(content)
			}
			return content, nil
		}
		results := make([]ToolResult, len(turn.calls))
		for i, c := range turn.calls {
			results[i] = tools.Run(ctx, ToolCall{Name: c.name, Args: c.args, Egress: egress})
		}
		note := ""
		if round+1 == rounds-1 {
			note = finalRoundNote
		}
		msgs = append(msgs, cfg.assistantTurn(turn))
		msgs = append(msgs, cfg.resultMessages(turn.calls, results, note)...)
	}
}

// firstMessages is the conversation's opening: the user prompt, after
// the system text for the formats that carry it as a message.
func (c providerConfig) firstMessages(system, prompt string) []any {
	switch c.Provider {
	case ProviderAnthropic:
		return []any{map[string]any{"role": "user", "content": prompt}}
	case ProviderBedrock:
		return []any{map[string]any{"role": "user", "content": []any{map[string]any{"text": prompt}}}}
	}
	return []any{map[string]any{"role": "system", "content": system}, map[string]any{"role": "user", "content": prompt}}
}

// toolPayload is chatPayload with the conversation so far and the tool
// definitions. On the final round the model is told not to call tools
// (tool_choice none where the format has it).
func (c providerConfig) toolPayload(system string, msgs []any, specs []ToolSpec, final bool, maxTokens int) map[string]any {
	// Tool calling has its own typed contract; a response schema would
	// describe the wrong thing.
	payload, _ := c.chatPayload(system, "", maxTokens, nil).(map[string]any)
	payload["messages"] = msgs
	switch c.Provider {
	case ProviderAnthropic:
		var tools []any
		for _, s := range specs {
			tools = append(tools, map[string]any{"name": s.Name, "description": s.Description, "input_schema": s.Parameters})
		}
		payload["tools"] = tools
		payload["tool_choice"] = map[string]any{"type": "auto"}
		if final {
			payload["tool_choice"] = map[string]any{"type": "none"}
		}
	case ProviderBedrock:
		var tools []any
		for _, s := range specs {
			tools = append(tools, map[string]any{"toolSpec": map[string]any{"name": s.Name, "description": s.Description, "inputSchema": map[string]any{"json": s.Parameters}}})
		}
		// Converse has no "none" choice; the final round's results carry
		// finalRoundNote and a call then is not answered.
		payload["toolConfig"] = map[string]any{"tools": tools, "toolChoice": map[string]any{"auto": map[string]any{}}}
	default:
		var tools []any
		for _, s := range specs {
			tools = append(tools, map[string]any{"type": "function", "function": map[string]any{"name": s.Name, "description": s.Description, "parameters": s.Parameters}})
		}
		payload["tools"] = tools
		payload["tool_choice"] = "auto"
		if final {
			payload["tool_choice"] = "none"
		}
	}
	return payload
}

// assistantTurn is the model's turn as the next request repeats it,
// rebuilt from what was parsed: nothing else of the response is echoed.
func (c providerConfig) assistantTurn(t toolTurn) any {
	switch c.Provider {
	case ProviderAnthropic:
		var blocks []any
		if t.text != "" {
			blocks = append(blocks, map[string]any{"type": "text", "text": t.text})
		}
		for _, call := range t.calls {
			blocks = append(blocks, map[string]any{"type": "tool_use", "id": call.id, "name": call.name, "input": call.echo})
		}
		return map[string]any{"role": "assistant", "content": blocks}
	case ProviderBedrock:
		var blocks []any
		if t.text != "" {
			blocks = append(blocks, map[string]any{"text": t.text})
		}
		for _, call := range t.calls {
			blocks = append(blocks, map[string]any{"toolUse": map[string]any{"toolUseId": call.id, "name": call.name, "input": call.echo}})
		}
		return map[string]any{"role": "assistant", "content": blocks}
	}
	var calls []any
	for _, call := range t.calls {
		calls = append(calls, map[string]any{"id": call.id, "type": "function", "function": map[string]any{"name": call.name, "arguments": string(call.echo)}})
	}
	m := map[string]any{"role": "assistant", "content": nil}
	// An answer turn carries no calls; OpenAI-compatible servers differ on
	// whether they accept "tool_calls": null, so it is left out.
	if len(calls) > 0 {
		m["tool_calls"] = calls
	}
	if t.text != "" {
		m["content"] = t.text
	}
	return m
}

// reviewMessage carries reviewNote as a plain user turn, in the shape each
// provider expects.
func (c providerConfig) reviewMessage() any {
	switch c.Provider {
	case ProviderAnthropic:
		return map[string]any{"role": "user", "content": []any{map[string]any{"type": "text", "text": reviewNote}}}
	case ProviderBedrock:
		return map[string]any{"role": "user", "content": []any{map[string]any{"text": reviewNote}}}
	}
	return map[string]any{"role": "user", "content": reviewNote}
}

// resultMessages carries each call's result back, in call order, plus
// note when it is not empty.
func (c providerConfig) resultMessages(calls []wireToolCall, results []ToolResult, note string) []any {
	switch c.Provider {
	case ProviderAnthropic:
		var blocks []any
		for i, call := range calls {
			blocks = append(blocks, map[string]any{"type": "tool_result", "tool_use_id": call.id, "content": results[i].Text, "is_error": results[i].IsError})
		}
		if note != "" {
			blocks = append(blocks, map[string]any{"type": "text", "text": note})
		}
		return []any{map[string]any{"role": "user", "content": blocks}}
	case ProviderBedrock:
		var blocks []any
		for i, call := range calls {
			status := "success"
			if results[i].IsError {
				status = "error"
			}
			blocks = append(blocks, map[string]any{"toolResult": map[string]any{"toolUseId": call.id, "content": []any{map[string]any{"text": results[i].Text}}, "status": status}})
		}
		if note != "" {
			blocks = append(blocks, map[string]any{"text": note})
		}
		return []any{map[string]any{"role": "user", "content": blocks}}
	}
	var out []any
	for i, call := range calls {
		out = append(out, map[string]any{"role": "tool", "tool_call_id": call.id, "content": results[i].Text})
	}
	if note != "" {
		out = append(out, map[string]any{"role": "user", "content": note})
	}
	return out
}

// parseToolTurn parses one response of the loop: the text and the calls
// the model asked for. A response that is not one assistant turn, a call
// without a valid ID or name, arguments that are not one JSON object
// within maxToolArgsBytes, or more than maxCallsPerTurn calls is an
// invalid envelope.
func (c providerConfig) parseToolTurn(body []byte) (toolTurn, error) {
	invalid := errors.New("invalid model response envelope")
	var t toolTurn
	switch c.Provider {
	case ProviderAnthropic:
		var r struct {
			Type    string `json:"type"`
			Model   string `json:"model"`
			Content []struct {
				Type  string          `json:"type"`
				Text  string          `json:"text"`
				ID    string          `json:"id"`
				Name  string          `json:"name"`
				Input json.RawMessage `json:"input"`
			} `json:"content"`
			Usage *struct {
				InputTokens  int `json:"input_tokens"`
				OutputTokens int `json:"output_tokens"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(body, &r); err != nil || r.Type != "message" {
			return t, invalid
		}
		t.responseModel = r.Model
		for _, b := range r.Content {
			switch b.Type {
			case "text":
				t.text += b.Text
			case "tool_use":
				t.calls = append(t.calls, wireToolCall{id: b.ID, name: b.Name, args: b.Input})
			}
		}
		if r.Usage != nil {
			t.inputTokens, t.outputTokens, t.hasUsage = r.Usage.InputTokens, r.Usage.OutputTokens, true
		}
	case ProviderBedrock:
		var r struct {
			Output *struct {
				Message *struct {
					Content []struct {
						Text    *string `json:"text"`
						ToolUse *struct {
							ToolUseID string          `json:"toolUseId"`
							Name      string          `json:"name"`
							Input     json.RawMessage `json:"input"`
						} `json:"toolUse"`
					} `json:"content"`
				} `json:"message"`
			} `json:"output"`
			Usage *struct {
				InputTokens  int `json:"inputTokens"`
				OutputTokens int `json:"outputTokens"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(body, &r); err != nil || r.Output == nil || r.Output.Message == nil {
			return t, invalid
		}
		t.responseModel = c.Model
		for _, b := range r.Output.Message.Content {
			if b.Text != nil {
				t.text += *b.Text
			}
			if b.ToolUse != nil {
				t.calls = append(t.calls, wireToolCall{id: b.ToolUse.ToolUseID, name: b.ToolUse.Name, args: b.ToolUse.Input})
			}
		}
		if r.Usage != nil {
			t.inputTokens, t.outputTokens, t.hasUsage = r.Usage.InputTokens, r.Usage.OutputTokens, true
		}
	default:
		var r struct {
			Model   string `json:"model"`
			Choices []struct {
				Message struct {
					Content   *string `json:"content"`
					ToolCalls []struct {
						ID       string `json:"id"`
						Function struct {
							Name      string          `json:"name"`
							Arguments json.RawMessage `json:"arguments"`
						} `json:"function"`
					} `json:"tool_calls"`
				} `json:"message"`
			} `json:"choices"`
			Usage *struct {
				PromptTokens     int `json:"prompt_tokens"`
				CompletionTokens int `json:"completion_tokens"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(body, &r); err != nil || len(r.Choices) != 1 {
			return t, invalid
		}
		t.responseModel = r.Model
		msg := r.Choices[0].Message
		if msg.Content != nil {
			t.text = *msg.Content
		}
		for i, tc := range msg.ToolCalls {
			args := tc.Function.Arguments
			// The format sends arguments as a JSON string; some servers
			// send the object itself.
			var s string
			if json.Unmarshal(args, &s) == nil {
				args = json.RawMessage(s)
			}
			id := tc.ID
			if id == "" {
				id = fmt.Sprintf("call_%d", i+1)
			}
			t.calls = append(t.calls, wireToolCall{id: id, name: tc.Function.Name, args: args})
		}
		if r.Usage != nil {
			t.inputTokens, t.outputTokens, t.hasUsage = r.Usage.PromptTokens, r.Usage.CompletionTokens, true
		}
	}
	if len(t.calls) > maxCallsPerTurn {
		return toolTurn{}, invalid
	}
	for i, call := range t.calls {
		if !toolIDPattern.MatchString(call.id) || call.name == "" || len(call.name) > 128 {
			return toolTurn{}, invalid
		}
		args := strings.TrimSpace(string(call.args))
		if args == "" || args == "null" {
			args = "{}"
		}
		if len(args) > maxToolArgsBytes || !strings.HasPrefix(args, "{") || !json.Valid([]byte(args)) {
			// The runner refuses the call with its reason; the loop still
			// answers it, as every format requires.
			t.calls[i].args, t.calls[i].echo = nil, json.RawMessage("{}")
			continue
		}
		t.calls[i].args, t.calls[i].echo = json.RawMessage(args), json.RawMessage(args)
	}
	return t, nil
}

// AnswerWithTools implements ToolAnswerer when the wrapped advisor does,
// with the circuit breaker and concurrency limit of Choose. Answers with
// tools are never cached: a cached answer would cite tool results of
// another run.
func (g *Guarded) AnswerWithTools(ctx context.Context, task, system, prompt string, maxTokens int, tools ToolRunner) (string, error) {
	ta, ok := g.advisor.(ToolAnswerer)
	if !ok {
		return "", &ToolsUnavailableError{Reason: "this model profile cannot call tools"}
	}
	return g.do(ctx, "", func() (string, error) {
		return ta.AnswerWithTools(ctx, task, system, prompt, maxTokens, tools)
	})
}

// AnswerWithTools implements ToolAnswerer like Answer: every eligible
// profile in the usual order. A profile without tool support gives a
// *ToolsUnavailableError when no other profile answers.
func (r *Router) AnswerWithTools(ctx context.Context, task, system, prompt string, maxTokens int, tools ToolRunner) (string, error) {
	return r.firstNote(ctx, system+prompt, func(ctx context.Context, idx int, _ string) (string, error) {
		ta, ok := r.chooser(idx).(ToolAnswerer)
		if !ok {
			return "", &ToolsUnavailableError{Reason: "this model profile cannot call tools"}
		}
		return r.noteCall(ctx, idx, system+prompt, func() (string, error) {
			return ta.AnswerWithTools(ctx, task, system, prompt, maxTokens, tools)
		})
	})
}

// review spends one request asking the model to check the answer it just
// gave against the tool results in the same conversation. It returns the
// corrected answer, or "" to keep the original: a review that fails, times
// out, comes back empty or asks for more tools is not a reason to lose an
// answer that already passed. A tool call in the review is never run, so
// the model cannot start another round here.
func (a Advisor) review(ctx context.Context, cfg providerConfig, e endpoint, task, system string, out outbound, opts sendOptions, timeout time.Duration, msgs []any, specs []ToolSpec, maxTokens int) string {
	msgs = append(msgs, cfg.reviewMessage())
	// The tools stay declared, as the final round of the loop sends them:
	// the history holds tool calls, and Anthropic and Bedrock refuse such a
	// request without definitions, while OpenAI refuses tool_choice "none"
	// without tools. "none" forbids a call where the format has it; where
	// it does not (Bedrock), a review that calls a tool is discarded below.
	raw, err := json.Marshal(cfg.toolPayload(system, msgs, specs, true, maxTokens))
	if err != nil {
		return ""
	}
	req := wireRequest{url: cfg.chatURL(e.url), header: cfg.authHeader(), body: raw}
	if opts.legacy {
		req.header = http.Header{}
	}
	rctx, cancel := withRequestTimeout(ctx, timeout)
	defer cancel()
	body, err := send(rctx, e.tls, req, timeout, maxToolResponseBody, a.guardedSend(opts, e, task+"-review", req, out))
	if err != nil {
		logx.From(ctx).Named("advisor").WarnEvery(task+"-review", "the answer review request failed (%s); the unreviewed answer stands", err)
		return ""
	}
	turn, err := cfg.parseToolTurn(body)
	if err != nil {
		return ""
	}
	if sink, ok := telemetry.GenAIUsageSink(ctx); ok && turn.hasUsage {
		// The review is not free: its tokens belong to the same question.
		sink.InputTokens += turn.inputTokens
		sink.OutputTokens += turn.outputTokens
		sink.Reported = true
	}
	if len(turn.calls) > 0 {
		return ""
	}
	return strings.TrimSpace(StripReasoning(turn.text))
}
