// Package local implements an optional, text A/B model advisor --
// loopback-only and plain HTTP by default, or an explicitly configured
// on-premises HTTPS endpoint from a fixed allowlist (see Advisor's
// AllowNonLoopback/AllowedHosts/TLSTrustFile) -- never an arbitrary URL
// a caller supplies per request. It never receives credentials or
// provides operations to an executor.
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

type Advisor struct {
	Endpoint, Model string
	Timeout         time.Duration
	// AllowNonLoopback, AllowedHosts and TLSTrustFile are all false/empty
	// by default, which preserves this package's original behavior
	// exactly: only a literal loopback, plain-HTTP endpoint is ever
	// permitted. Set AllowNonLoopback to true to allow an on-premises
	// endpoint instead -- an operator-time configuration choice (a CLI
	// flag at process startup), never something a caller can request
	// per call, same as Endpoint itself already is. Doing so additionally
	// REQUIRES https (plain http is never permitted once off loopback)
	// and that the endpoint's host:port matches one entry of
	// AllowedHosts exactly -- there is no "any host over TLS" option,
	// since that would just be a differently-shaped version of
	// "accept arbitrary URLs," the exact risk this package's original
	// loopback-only design existed to avoid.
	AllowNonLoopback bool
	AllowedHosts     []string
	// TLSTrustFile, if set, is a CA/certificate (PEM) to trust for the
	// non-loopback HTTPS connection instead of the OS's default trust
	// store -- for an on-premises endpoint whose certificate is signed
	// by a private/internal CA. Ignored when AllowNonLoopback is false;
	// empty with AllowNonLoopback true means ordinary system trust-store
	// verification (never InsecureSkipVerify -- there is no setting in
	// this package that weakens certificate verification).
	TLSTrustFile string
}

// candidateLabels is every label shape Choose is ever willing to ask a
// model to decide between -- always "A", "B", ... in order, starting at
// two (a real choice) and never exceeding four (this package's own
// callers -- see internal/planner -- never compile more than three
// candidate probes today; four is headroom for a genuine fourth
// candidate, never a reason to invent one).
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

// Parse accepts exactly one of labels (e.g. "A", "B", "C") or "ABSTAIN"
// (the model explicitly declining to choose, rather than being forced to
// guess) -- anything else, including a correct answer with extra text,
// is rejected rather than guessed at.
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

// validateEndpoint is Choose's entire access-control decision, pulled
// out on its own so it can be tested without any real network dial:
// whether a.Endpoint is even reachable at all is irrelevant to whether
// it SHOULD be, by this package's own rules. Returns the parsed URL and
// (for the non-loopback case) a TLS client config to dial with -- nil
// for loopback (plain HTTP) or non-loopback with no TLSTrustFile
// configured (ordinary system trust-store verification).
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

// Choose asks the model to decide between len(labels) read-only evidence
// queries (2 to 4, always "A", "B", ... in order -- see validLabels),
// described by prompt in that same order. Multiple sequential A/B
// decisions, and A/B/C/D once a caller (see internal/planner) compiles
// more than two real candidates, are both just a different labels slice
// here -- the system prompt, and the set of answers Parse accepts,
// adapt to however many labels are actually in play rather than ever
// hardcoding "two".
//
// Backend compatibility: the request this sends targets the
// OpenAI-compatible /v1/chat/completions shape, including
// chat_template_kwargs (a vLLM-originated extension -- vLLM's own docs
// describe it as "additional keyword args to pass to the template
// renderer", used here for enable_thinking:false). Verified for real,
// against real locally-served models, on real hardware (no NVIDIA GPU
// present; Vulkan-accelerated llama.cpp on the host's Intel GPU):
//   - llama.cpp (llama-server, OpenAI-compat mode): tolerates
//     chat_template_kwargs without error and returns the expected
//     choices[0].message.content envelope. Verified with both a ~0.5B
//     and a ~3B GGUF model.
//   - Ollama (/v1/chat/completions compatibility layer): same -- tolerates
//     chat_template_kwargs without error, correct envelope. Verified with
//     a small GGUF-backed model.
//   - vLLM: not run here (this host has no CUDA-capable GPU, which vLLM
//     requires). Reviewed via vLLM's own API documentation only, which
//     confirms chat_template_kwargs as a vLLM-native field -- by
//     construction the best-supported backend for this exact payload.
//   - LM Studio: not run here (a desktop application; its documented
//     headless/service mode was not exercised). Reviewed via LM Studio's
//     own API documentation only, which does not specify handling of
//     unrecognized chat-completion fields; LM Studio's local inference
//     engine on Linux is llama.cpp-based, which is a basis for an
//     unverified expectation, not evidence of compatibility.
//
// No incompatibility was found in either real test; this package's
// request shape required no change.
func (a Advisor) Choose(ctx context.Context, prompt string, labels []string) (string, error) {
	if !validLabels(labels) {
		return "", errors.New("choose requires 2 to 4 candidate labels, exactly A, B, C, D in order")
	}
	_, tlsClientConfig, err := a.validateEndpoint()
	if err != nil {
		return "", err
	}
	if a.Model == "" || len(a.Model) > 128 || len(prompt) > 4096 {
		return "", errors.New("invalid model name or prompt budget")
	}
	timeout := a.Timeout
	if timeout <= 0 || timeout > 30*time.Second {
		timeout = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	joined := strings.Join(labels, ", ")
	system := fmt.Sprintf("You choose between %d read-only evidence queries, labeled %s. Reply with exactly one of %s, or ABSTAIN if you are genuinely uncertain which is more useful. Do not provide commands or explanations.", len(labels), joined, joined)
	payload := map[string]any{"model": a.Model, "messages": []map[string]string{{"role": "system", "content": system}, {"role": "user", "content": prompt}}, "temperature": 0, "max_tokens": 10, "stream": false, "chat_template_kwargs": map[string]any{"enable_thinking": false}}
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
	// Recorded as soon as the envelope itself parses, before Parse judges
	// the chosen label -- the backend already spent real tokens serving
	// this response regardless of whether its answer turns out usable.
	if sink, ok := telemetry.GenAIUsageSink(ctx); ok {
		sink.RequestModel = a.Model
		sink.ResponseModel = result.Model
		if result.Usage != nil {
			sink.InputTokens = result.Usage.PromptTokens
			sink.OutputTokens = result.Usage.CompletionTokens
		}
		sink.Reported = true
	}
	return Parse(result.Choices[0].Message.Content, labels)
}

// allowedModelHost reports whether host (url.URL.Host: "hostname:port")
// exactly matches one entry of allowed, case-insensitively. No wildcards,
// no prefix/suffix matching -- an allowlist entry names one specific
// on-premises endpoint an operator has already decided to trust, not a
// pattern a caller-influenced host could satisfy unexpectedly.
func allowedModelHost(allowed []string, host string) bool {
	for _, h := range allowed {
		if strings.EqualFold(h, host) {
			return true
		}
	}
	return false
}
