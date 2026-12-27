// Package local implements the optional advisory model clients. By default
// they only talk plain HTTP to a literal loopback endpoint; an operator may
// instead configure an on-premises HTTPS endpoint from a fixed allowlist,
// or, with explicit consent, a hosted provider whose every request passes
// the EgressGuard. They never receive cluster credentials or provide
// operations to an executor.
package local

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/knowledge"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/telemetry"
)

// Advisor is a chat client for a local OpenAI-compatible server or, with
// Provider set, a hosted provider. Endpoint and the fields below are
// operator configuration, never per-call input.
type Advisor struct {
	Endpoint, Model string
	Timeout         time.Duration
	// TimeoutSetting names the flag or profile setting behind Timeout in
	// timeout errors and logs (e.g. "--model-timeout"); empty says "the
	// per-request model timeout".
	TimeoutSetting string
	// AllowNonLoopback permits a non-loopback endpoint. It then requires
	// HTTPS and a host:port that exactly matches an AllowedHosts entry;
	// there is deliberately no "any host over TLS" option, which would
	// amount to accepting arbitrary URLs.
	AllowNonLoopback bool
	AllowedHosts     []string
	// TLSTrustFile is an optional PEM CA bundle for a non-loopback endpoint
	// signed by a private CA. Empty means the system trust store. Ignored
	// when AllowNonLoopback is false. Certificate verification is never
	// disabled.
	TLSTrustFile string

	// Provider selects the wire format. Empty keeps the original client:
	// an origin-only endpoint, /v1/chat/completions and the
	// chat_template_kwargs extension, byte for byte.
	Provider Provider
	// ProviderName labels the provider in logs, audit and policy checks
	// (a CLI preset such as "gemini"); it defaults to Provider.
	ProviderName string
	// APIKey is sent in the provider's auth header; never logged.
	APIKey Credential
	// AllowExternal is consent to send prompts to a hosted provider. It
	// permits a non-loopback endpoint on AllowedHosts and routes every
	// request through Guard, which must be set.
	AllowExternal bool
	Guard         *EgressGuard
	// APIVersion selects Azure OpenAI deployment-style URLs.
	APIVersion string
	// ReasoningEffort, when set, is sent as reasoning_effort and the
	// temperature is omitted (reasoning models reject it).
	ReasoningEffort string
	// MaxCompletionTokens sends max_completion_tokens instead of the
	// deprecated max_tokens (OpenAI and Azure OpenAI).
	MaxCompletionTokens bool
	// StructuredOutput asks the provider for a JSON answer matching the
	// task's schema, which K8G then validates itself (see structured.go).
	// It never widens what the model may say: the schema is the same closed
	// set the plain-text contract allows.
	StructuredOutput bool
	// DeepReview spends one extra request, after the tool rounds, asking
	// the model to check its own answer against the tool results it
	// actually received. It changes nothing about what the answer must
	// pass: the reviewed text goes through the same validation, and an
	// unusable review keeps the first answer. Without tool results there
	// is nothing to check against, so it does nothing there.
	DeepReview bool
}

func (a Advisor) providerConfig(external bool) providerConfig {
	p := a.Provider
	if p == "" {
		p = ProviderOpenAICompatible
	}
	// chat_template_kwargs is a vLLM extension that llama.cpp and Ollama
	// accept; hosted APIs reject unknown fields, so it goes only to local
	// and on-premises servers.
	return providerConfig{Provider: p, Model: a.Model, APIKey: a.APIKey, APIVersion: a.APIVersion, ReasoningEffort: a.ReasoningEffort, MaxCompletionTokens: a.MaxCompletionTokens, StructuredOutput: a.StructuredOutput, sendTemplateKwargs: !external && p == ProviderOpenAICompatible}
}

// providerLabel is ProviderName, or the wire format.
func providerLabel(name string, p Provider) string {
	if name != "" {
		return name
	}
	if p == "" {
		return string(ProviderOpenAICompatible)
	}
	return string(p)
}

// CacheScope identifies the provider, host and model for response caches
// (see NewGuarded). It never includes the API key.
func (a Advisor) CacheScope() string {
	host := a.Endpoint
	if u, err := url.Parse(a.Endpoint); err == nil {
		host = u.Host
	}
	return providerLabel(a.ProviderName, a.Provider) + "\x00" + host + "\x00" + a.Model
}

// validLabels reports whether labels are two to four distinct letters
// from A to D in ascending order. Each letter names a fixed compiled query
// (see internal/planner), so a case offering only some of them skips
// letters, e.g. A and C.
func validLabels(labels []string) bool {
	if len(labels) < 2 || len(labels) > 4 {
		return false
	}
	prev := byte('A' - 1)
	for _, l := range labels {
		if len(l) != 1 || l[0] <= prev || l[0] > 'D' {
			return false
		}
		prev = l[0]
	}
	return true
}

// InvalidOutputError reports a model reply that is not an accepted
// answer. It is distinct from transport and envelope failures so callers
// such as the evaluation harness can count it separately.
type InvalidOutputError struct{ msg string }

func (e *InvalidOutputError) Error() string { return e.msg }

// AdvisorOutcome implements telemetry.AdvisorOutcomer.
func (e *InvalidOutputError) AdvisorOutcome() string { return telemetry.AdvisorInvalid }

// outcomeError is a sentinel error with a fixed advisor-metric outcome
// (telemetry.AdvisorOutcomer).
type outcomeError struct{ msg, outcome string }

func (e *outcomeError) Error() string          { return e.msg }
func (e *outcomeError) AdvisorOutcome() string { return e.outcome }

// Parse accepts exactly one of labels or "ABSTAIN" (the model declining to
// choose). Anything else, including a valid label with extra text, is
// rejected rather than guessed at.
func Parse(text string, labels []string) (string, error) {
	s := strings.TrimSpace(text)
	if s == "ABSTAIN" {
		return s, nil
	}
	for _, l := range labels {
		if s == l {
			return s, nil
		}
	}
	return "", &InvalidOutputError{msg: fmt.Sprintf("model response is not exactly one of %s or ABSTAIN", strings.Join(labels, ", "))}
}

// validateEndpoint is the advisor's whole access-control decision; see
// endpointPolicy.validate.
func (a Advisor) validateEndpoint() (*url.URL, *tls.Config, error) {
	return a.policy().validate()
}

func (a Advisor) policy() endpointPolicy {
	return endpointPolicy{Endpoint: a.Endpoint, AllowNonLoopback: a.AllowNonLoopback, AllowedHosts: a.AllowedHosts, TLSTrustFile: a.TLSTrustFile, Provider: a.Provider, AllowExternal: a.AllowExternal}
}

// Validate checks the endpoint and model configuration without dialing,
// with the same rules every call applies.
func (a Advisor) Validate() error {
	e, err := a.policy().resolve()
	if err != nil {
		return err
	}
	if a.Provider == "" {
		if a.Model == "" || len(a.Model) > 128 {
			return errors.New("invalid model name")
		}
		if a.StructuredOutput {
			return errStructuredNeedsProvider
		}
	} else if err := a.providerConfig(e.external).validate(); err != nil {
		return err
	}
	if e.guarded && a.Guard == nil {
		return errGuardRequired
	}
	return nil
}

// errGuardRequired refuses a non-loopback endpoint configured without an
// EgressGuard.
var errGuardRequired = errors.New("a model endpoint outside this machine requires the egress guard")

// guardPrompt admits a chat request to a guarded (non-loopback) endpoint
// and returns the prompt as it may be sent, after the guard's deny-list,
// pseudonymization and DLP. A loopback endpoint's prompt is unchanged.
func (a Advisor) guardPrompt(e endpoint, task, prompt string) (string, outbound, error) {
	if !e.guarded {
		return prompt, outbound{}, nil
	}
	if a.Guard == nil {
		return "", outbound{}, errGuardRequired
	}
	if err := a.Guard.admit(providerLabel(a.ProviderName, a.Provider), e.url.Host, task, e.external); err != nil {
		return "", outbound{}, a.Guard.logged(err)
	}
	out, err := a.Guard.prepare(task, []string{prompt})
	if err != nil {
		return "", outbound{}, a.Guard.logged(err)
	}
	return out.texts[0], out, nil
}

// guardedSend returns opts with the guard set for a guarded endpoint, so
// every attempt of req is admitted and audited.
func (a Advisor) guardedSend(opts sendOptions, e endpoint, task string, req wireRequest, out outbound) sendOptions {
	if e.guarded {
		opts.guard, opts.record = a.Guard, egressRecord{provider: providerLabel(a.ProviderName, a.Provider), host: e.url.Hostname(), model: a.Model, task: task, req: req, out: out}
	}
	return opts
}

// Choose asks the model to pick one of len(labels) read-only evidence
// queries (see validLabels), described by prompt in label order.
//
// The request uses the OpenAI-compatible /v1/chat/completions shape plus
// chat_template_kwargs (a vLLM extension, used for enable_thinking:false).
// llama.cpp's llama-server and Ollama accept the extra field; vLLM
// supports it natively; LM Studio is untested.
func (a Advisor) Choose(ctx context.Context, prompt string, labels []string) (string, error) {
	if !validLabels(labels) {
		return "", errors.New("choose requires 2 to 4 distinct candidate labels from A to D in ascending order")
	}
	if len(prompt) > maxChoosePromptBytes {
		return "", fmt.Errorf("choose prompt is %d bytes, above the %d-byte limit", len(prompt), maxChoosePromptBytes)
	}
	var schema *responseSchema
	tokens := 10
	if a.StructuredOutput {
		s := choiceSchema(labels, knowledge.Abstain)
		schema = &s
		// The answer is now a small JSON object, not a bare letter.
		tokens = 40
	}
	content, err := a.callSchema(ctx, "choose", knowledge.ChooseSystemPrompt(labels), prompt, tokens, schema)
	if err != nil {
		return "", err
	}
	answer := StripReasoning(content)
	if schema != nil {
		// Validated here, not trusted from the provider, and then put
		// through the same Parse the plain-text answer goes through.
		if answer, err = schema.extract(answer); err != nil {
			return "", err
		}
	}
	return Parse(answer, labels)
}

// errStructuredNeedsProvider refuses structured output on the original
// client, whose wire format has no field for it.
var errStructuredNeedsProvider = errors.New("structured output needs an explicit provider (openai-compatible or azure-openai)")

// maxChoosePromptBytes bounds the user prompt of one Choose call.
const maxChoosePromptBytes = 4096

// maxExplainPromptChars is smaller than Choose's 4096-char budget because
// an anomaly prompt is a short, fixed-shape numeric summary; it leaves room
// for the knowledge pack primer (knowledge.MaxExplainPrimerBytes).
const maxExplainPromptChars = knowledge.MaxExplainPromptBytes

// Explain asks the model for a short free-text note about an already
// detected statistical anomaly, sanitized by SanitizeExplanation and then
// checked by GroundExplanation, which drops a note that cites a URL absent
// from the prompts or suggests a mutating command. An empty result without
// error means nothing usable and must be treated as no explanation.
func (a Advisor) Explain(ctx context.Context, prompt string) (string, error) {
	if len(prompt) > maxExplainPromptChars {
		return "", fmt.Errorf("explain prompt is %d bytes, above the %d-byte limit", len(prompt), maxExplainPromptChars)
	}
	return a.Note(ctx, "explain", knowledge.ExplainSystemPrompt(), prompt, 220)
}

// Note sends one free-text request for task (a fixed name used in egress
// audit and metrics) and returns the model's answer: reasoning stripped,
// pseudonyms restored, sanitized and grounded (see GroundExplanation). A
// dropped note comes back empty with a nil error. The request goes
// through the same endpoint checks and egress guard as every other call.
func (a Advisor) Note(ctx context.Context, task, system, prompt string, maxTokens int) (string, error) {
	if len(prompt) > maxExplainPromptChars {
		return "", fmt.Errorf("%s prompt is %d bytes, above the %d-byte limit", task, len(prompt), maxExplainPromptChars)
	}
	var schema *responseSchema
	if a.StructuredOutput {
		// The note still has to fit the same token budget, so the schema
		// bounds it by characters instead of letting the model spend the
		// budget on JSON wrapped around a truncated note.
		s := noteSchema(maxTokens * 4)
		schema = &s
	}
	content, err := a.callSchema(ctx, task, system, prompt, maxTokens, schema)
	if err != nil {
		return "", err
	}
	content = StripReasoning(content)
	if schema != nil {
		// A note that does not match the schema is an unusable answer, the
		// same as one the grounding check drops: reported without a note
		// rather than repaired.
		note, extractErr := schema.extract(content)
		if extractErr != nil {
			logx.From(ctx).Named("advisor").WarnEvery(task+"-structured", "model note did not match the requested schema (%s); reported without a note", extractErr)
			return "", nil
		}
		content = note
	}
	if a.Guard != nil && a.Guard.Mapper != nil {
		content = a.Guard.Mapper.Restore(content)
	}
	// The grounding check compares against the prompts as built, before
	// pseudonymization: the answer was restored above.
	note, reason := GroundExplanation(SanitizeExplanation(content), system+"\n"+prompt)
	if reason != "" {
		logx.From(ctx).Named("advisor").WarnEvery(task+"-grounding:"+reason, "model note dropped by the grounding check (%s); reported without a note", reason)
	}
	return note, nil
}

// MaxAnswerPromptBytes bounds the user prompt of one Answer call: one
// item's data for a fixed question (internal/sre/ask), already bounded
// there.
const MaxAnswerPromptBytes = 6 << 10

// Answer sends one free-text request for task (a fixed name used in
// egress audit and metrics) and returns the model's answer with reasoning
// stripped and pseudonyms restored, but otherwise raw: unlike Note, it is
// not sanitized or grounded here, because the caller shows a whole answer
// page and must validate it itself (internal/sre/ask does: sanitizing,
// links, citations and suggested commands). The request goes through the
// same endpoint checks and egress guard as every other call.
func (a Advisor) Answer(ctx context.Context, task, system, prompt string, maxTokens int) (string, error) {
	if len(prompt) > MaxAnswerPromptBytes {
		return "", fmt.Errorf("%s prompt is %d bytes, above the %d-byte limit", task, len(prompt), MaxAnswerPromptBytes)
	}
	var schema *responseSchema
	if a.StructuredOutput {
		s := noteSchema(maxTokens * 4)
		schema = &s
	}
	content, err := a.callSchema(ctx, task, system, prompt, maxTokens, schema)
	if err != nil {
		return "", err
	}
	content = StripReasoning(content)
	if schema != nil {
		// Unlike Note, Answer reports the failure: its caller shows a whole
		// answer page and has to say that there is no answer.
		if content, err = schema.extract(content); err != nil {
			return "", err
		}
	}
	if a.Guard != nil && a.Guard.Mapper != nil {
		content = a.Guard.Mapper.Restore(content)
	}
	return content, nil
}

// call sends one chat request and returns the raw content of its single
// answer. It enforces endpoint validation, a timeout of at most MaxRequestTimeout, no
// proxy, no redirects and an 8 KiB response limit; a request to any
// non-loopback endpoint also goes through the egress guard.
// callSchema sends one request, with an optional structured-output schema.
// A schema reaches the wire only when the provider supports it and
// StructuredOutput is on; the answer comes back raw, for the caller to
// validate against that same schema.
func (a Advisor) callSchema(ctx context.Context, task, system, prompt string, maxTokens int, schema *responseSchema) (string, error) {
	e, err := a.policy().resolve()
	if err != nil {
		return "", err
	}
	if a.Provider == "" && !a.AllowExternal && a.APIKey.IsZero() {
		// The original client has no response_format field, so honouring
		// the setting here is impossible; refusing beats exporting nothing
		// and reporting success.
		if a.StructuredOutput {
			return "", errStructuredNeedsProvider
		}
		return a.callLegacy(ctx, e, task, system, prompt, maxTokens)
	}
	cfg := a.providerConfig(e.external)
	if err := cfg.validate(); err != nil {
		return "", err
	}
	prompt, out, err := a.guardPrompt(e, task, prompt)
	if err != nil {
		return "", err
	}
	timeout := clampTimeout(ctx, a.Timeout, a.TimeoutSetting)
	ctx, cancel := withRequestTimeout(ctx, timeout)
	defer cancel()
	raw, err := json.Marshal(cfg.chatPayload(system, prompt, maxTokens, schema))
	if err != nil {
		return "", errors.New("invalid model request")
	}
	req := wireRequest{url: cfg.chatURL(e.url), header: cfg.authHeader(), body: raw}
	opts := sendOptions{cred: a.APIKey, timeoutSetting: a.TimeoutSetting}
	if e.external {
		opts.retries = hostedRetries
	}
	body, err := send(ctx, e.tls, req, timeout, 8192, a.guardedSend(opts, e, task, req, out))
	if err != nil {
		return "", redactError(err, a.APIKey)
	}
	result, err := cfg.parseChat(body)
	if err != nil {
		return "", err
	}
	// Usage accumulates, like the legacy path's: a Router that falls
	// through to another profile reports every request's tokens in one
	// sink.
	if sink, ok := telemetry.GenAIUsageSink(ctx); ok {
		sink.RequestModel = a.Model
		sink.ResponseModel = result.responseModel
		sink.ProviderName = otelProviderName(cfg.Provider, e.url.Hostname())
		if result.hasUsage {
			sink.InputTokens += result.inputTokens
			sink.OutputTokens += result.outputTokens
		}
		sink.Reported = true
	}
	return result.content, nil
}

// callLegacy is the original OpenAI-compatible client, unchanged on the
// wire: an origin-only endpoint, /v1/chat/completions and
// chat_template_kwargs (a vLLM extension, used for enable_thinking:false).
// An on-premises (non-loopback) endpoint still goes through the guard.
func (a Advisor) callLegacy(ctx context.Context, e endpoint, task, system, prompt string, maxTokens int) (string, error) {
	if a.Model == "" || len(a.Model) > 128 {
		return "", errors.New("invalid model name: it must be 1 to 128 characters")
	}
	prompt, out, err := a.guardPrompt(e, task, prompt)
	if err != nil {
		return "", err
	}
	timeout := clampTimeout(ctx, a.Timeout, a.TimeoutSetting)
	ctx, cancel := withRequestTimeout(ctx, timeout)
	defer cancel()
	payload := map[string]any{"model": a.Model, "messages": []map[string]string{{"role": "system", "content": system}, {"role": "user", "content": prompt}}, "temperature": 0, "max_tokens": maxTokens, "stream": false, "chat_template_kwargs": map[string]any{"enable_thinking": false}}
	answer, err := a.sendLegacy(ctx, e, task, out, payload, timeout)
	if err != nil {
		return "", err
	}
	if answer.spentOnReasoning() {
		// A reasoning model whose server ignores enable_thinking:false (for
		// example qwen3 on Ollama) spent the whole answer budget thinking.
		// Ollama honors reasoning_effort "none"; ask once more with it.
		log := logx.From(ctx).Named("advisor")
		log.WarnEvery("reasoning-retry", "model %s spent its %d-token answer budget reasoning; retrying with reasoning_effort=none (prefer a model or server that honors enable_thinking=false)", a.Model, maxTokens)
		payload["reasoning_effort"] = "none"
		retried, err := a.sendLegacy(ctx, e, task, out, payload, timeout)
		var se *StatusError
		switch {
		case errors.As(err, &se) && se.Code >= 400 && se.Code < 500 && se.Code != http.StatusTooManyRequests:
			// Servers such as vLLM may reject the field; the first
			// answer stands.
			log.WarnEvery("reasoning-effort-rejected", "model server rejected reasoning_effort=none for %s (HTTP %d); keeping the first answer", a.Model, se.Code)
		case err != nil:
			return "", err
		default:
			answer = retried
		}
		if answer.spentOnReasoning() {
			// Still no answer: an invalid output, as an empty answer
			// always was (the evaluation harness counts it as invalid,
			// not as a request error), with the cause spelled out.
			return "", &InvalidOutputError{msg: fmt.Sprintf("model %s spent its %d-token answer budget reasoning even after asking for reasoning_effort=none; use a non-reasoning model or a server that honors enable_thinking=false", a.Model, maxTokens)}
		}
	}
	return answer.content, nil
}

// legacyAnswer is the part of an OpenAI-compatible chat response the
// original client uses.
type legacyAnswer struct {
	content, finishReason string
	reasoned              bool
}

// spentOnReasoning reports an answer cut at max_tokens with no content but
// reasoning text: the model thought instead of answering.
func (r legacyAnswer) spentOnReasoning() bool {
	return strings.TrimSpace(r.content) == "" && r.finishReason == "length" && r.reasoned
}

// sendLegacy posts payload with the original client and decodes the answer.
func (a Advisor) sendLegacy(ctx context.Context, e endpoint, task string, out outbound, payload map[string]any, timeout time.Duration) (legacyAnswer, error) {
	req, err := legacyRequest(a.Endpoint, "/v1/chat/completions", payload)
	if err != nil {
		return legacyAnswer{}, err
	}
	body, err := send(ctx, e.tls, req, timeout, 8192, a.guardedSend(sendOptions{legacy: true, timeoutSetting: a.TimeoutSetting}, e, task, req, out))
	if err != nil {
		return legacyAnswer{}, err
	}
	var result struct {
		Model   string `json:"model"`
		Choices []struct {
			Message struct {
				Content          string `json:"content"`
				Reasoning        string `json:"reasoning"`
				ReasoningContent string `json:"reasoning_content"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
		Usage *struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err = json.Unmarshal(body, &result); err != nil || len(result.Choices) != 1 {
		return legacyAnswer{}, errors.New("invalid model response envelope")
	}
	// Usage is recorded before the caller validates the content: the
	// tokens were spent whether or not the answer is usable.
	if sink, ok := telemetry.GenAIUsageSink(ctx); ok {
		sink.RequestModel = a.Model
		sink.ResponseModel = result.Model
		if result.Usage != nil {
			sink.InputTokens += result.Usage.PromptTokens
			sink.OutputTokens += result.Usage.CompletionTokens
		}
		sink.Reported = true
	}
	choice := result.Choices[0]
	return legacyAnswer{content: choice.Message.Content, finishReason: choice.FinishReason, reasoned: choice.Message.Reasoning != "" || choice.Message.ReasoningContent != ""}, nil
}
