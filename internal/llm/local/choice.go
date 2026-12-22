// Package local implements an optional text model advisor. By default it
// only talks plain HTTP to a literal loopback endpoint; an operator may
// instead configure an on-premises HTTPS endpoint from a fixed allowlist.
// It never receives credentials or provides operations to an executor.
package local

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/servetls"
	"github.com/luiscorreiaOps/K8G/internal/telemetry"
)

// Advisor is a client for an OpenAI-compatible chat completions endpoint.
// Endpoint and the fields below are operator configuration, never per-call
// input.
type Advisor struct {
	Endpoint, Model string
	Timeout         time.Duration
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
}

// validLabels reports whether labels is "A", "B", ... in order, with two to
// four entries. The planner compiles at most three candidates; four is
// headroom.
func validLabels(labels []string) bool {
	if len(labels) < 2 || len(labels) > 4 {
		return false
	}
	for i, l := range labels {
		if l != string(rune('A'+i)) {
			return false
		}
	}
	return true
}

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
	return "", fmt.Errorf("model response is not exactly one of %s or ABSTAIN", strings.Join(labels, ", "))
}

// validateEndpoint is the advisor's whole access-control decision, kept
// separate so it can be tested without dialing. It returns the parsed URL
// and a TLS client config, which is nil for loopback and for non-loopback
// without TLSTrustFile (system trust store).
func (a Advisor) validateEndpoint() (*url.URL, *tls.Config, error) {
	u, err := url.Parse(a.Endpoint)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, nil, errors.New("invalid model endpoint")
	}
	ip := net.ParseIP(u.Hostname())
	loopback := ip != nil && ip.IsLoopback()
	switch {
	case loopback:
		if u.Scheme != "http" {
			return nil, nil, errors.New("a loopback model endpoint must be a plain HTTP origin")
		}
		return u, nil, nil
	case a.AllowNonLoopback:
		if u.Scheme != "https" {
			return nil, nil, errors.New("a non-loopback model endpoint requires HTTPS")
		}
		if !allowedModelHost(a.AllowedHosts, u.Host) {
			return nil, nil, errors.New("model endpoint host is not in the configured allowlist")
		}
		if a.TLSTrustFile == "" {
			return u, nil, nil
		}
		tlsClientConfig, err := servetls.TrustConfig(a.TLSTrustFile)
		if err != nil {
			return nil, nil, err
		}
		return u, tlsClientConfig, nil
	default:
		return nil, nil, errors.New("only literal loopback model endpoints are permitted unless explicitly configured otherwise")
	}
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
		return "", errors.New("choose requires 2 to 4 candidate labels, exactly A, B, C, D in order")
	}
	if len(prompt) > 4096 {
		return "", errors.New("invalid model name or prompt budget")
	}
	joined := strings.Join(labels, ", ")
	system := fmt.Sprintf("You choose between %d read-only evidence queries, labeled %s. Reply with exactly one of %s, or ABSTAIN if you are genuinely uncertain which is more useful. Do not provide commands or explanations.", len(labels), joined, joined)
	content, err := a.call(ctx, system, prompt, 10)
	if err != nil {
		return "", err
	}
	return Parse(content, labels)
}

// maxExplainPromptChars is smaller than Choose's 4096-char budget because
// an anomaly prompt is a short, fixed-shape numeric summary.
const maxExplainPromptChars = 1024

// explainSystemPrompt asks for an advisory note only: severity,
// explanation and next steps of the finding are already decided by
// deterministic code.
const explainSystemPrompt = "You help a human operator triage a statistical anomaly already detected by deterministic code. Reply in one short, plain-text paragraph (no markdown, no code, no commands): 2-3 concrete, concise things to check next. Never claim certainty about the cause -- this is a correlation signal, not a confirmed diagnosis."

// Explain asks the model for a short free-text note about an already
// detected statistical anomaly, sanitized by SanitizeExplanation. An empty
// result without error means nothing usable and must be treated as no
// explanation.
func (a Advisor) Explain(ctx context.Context, prompt string) (string, error) {
	if len(prompt) > maxExplainPromptChars {
		return "", errors.New("invalid model name or prompt budget")
	}
	content, err := a.call(ctx, explainSystemPrompt, prompt, 220)
	if err != nil {
		return "", err
	}
	return SanitizeExplanation(content), nil
}

// call sends one chat completion request and returns the raw content of
// its single choice. It enforces endpoint validation, a timeout of at most
// 30s, no proxy, no redirects and an 8 KiB response limit.
func (a Advisor) call(ctx context.Context, system, prompt string, maxTokens int) (string, error) {
	_, tlsClientConfig, err := a.validateEndpoint()
	if err != nil {
		return "", err
	}
	if a.Model == "" || len(a.Model) > 128 {
		return "", errors.New("invalid model name or prompt budget")
	}
	timeout := a.Timeout
	if timeout <= 0 || timeout > 30*time.Second {
		timeout = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	payload := map[string]any{"model": a.Model, "messages": []map[string]string{{"role": "system", "content": system}, {"role": "user", "content": prompt}}, "temperature": 0, "max_tokens": maxTokens, "stream": false, "chat_template_kwargs": map[string]any{"enable_thinking": false}}
	raw, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(a.Endpoint, "/")+"/v1/chat/completions", bytes.NewReader(raw))
	if err != nil {
		return "", errors.New("invalid model request")
	}
	req.Header.Set("Content-Type", "application/json")
	tr := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: timeout}).DialContext, TLSClientConfig: tlsClientConfig}
	defer tr.CloseIdleConnections()
	client := http.Client{Transport: tr, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("model redirect denied") }}
	resp, err := client.Do(req)
	if err != nil {
		return "", errors.New("local model unavailable or timed out")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", errors.New("local model returned non-200 status")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8193))
	if err != nil || len(body) > 8192 {
		return "", errors.New("model response exceeded budget or failed")
	}
	var result struct {
		Model   string `json:"model"`
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Usage *struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err = json.Unmarshal(body, &result); err != nil || len(result.Choices) != 1 {
		return "", errors.New("invalid model response envelope")
	}
	// Usage is recorded before the caller validates the content: the
	// tokens were spent whether or not the answer is usable.
	if sink, ok := telemetry.GenAIUsageSink(ctx); ok {
		sink.RequestModel = a.Model
		sink.ResponseModel = result.Model
		if result.Usage != nil {
			sink.InputTokens = result.Usage.PromptTokens
			sink.OutputTokens = result.Usage.CompletionTokens
		}
		sink.Reported = true
	}
	return result.Choices[0].Message.Content, nil
}

// allowedModelHost reports whether host (url.URL.Host, "hostname:port")
// case-insensitively equals an entry of allowed. Wildcards and partial
// matches are intentionally unsupported.
func allowedModelHost(allowed []string, host string) bool {
	for _, h := range allowed {
		if strings.EqualFold(h, host) {
			return true
		}
	}
	return false
}
