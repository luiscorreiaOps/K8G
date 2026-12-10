// Package local implements an optional loopback-only, text A/B model advisor.
// It never receives credentials or provides operations to an executor.
package local

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Advisor struct {
	Endpoint, Model string
	Timeout         time.Duration
}

// Parse accepts exactly "A", "B" or "ABSTAIN" (the model explicitly
// declining to choose, rather than being forced to guess) -- anything
// else, including a correct answer with extra text, is rejected rather
// than guessed at.
func Parse(text string) (string, error) {
	s := strings.TrimSpace(text)
	if s != "A" && s != "B" && s != "ABSTAIN" {
		return "", errors.New("model response is not exactly A, B or ABSTAIN")
	}
	return s, nil
}
func (a Advisor) Choose(ctx context.Context, prompt string) (string, error) {
	u, err := url.Parse(a.Endpoint)
	if err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("model endpoint must be a plain loopback HTTP origin")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || !ip.IsLoopback() {
		return "", errors.New("only literal loopback model endpoints are permitted")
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
	payload := map[string]any{"model": a.Model, "messages": []map[string]string{{"role": "system", "content": "You choose between two read-only evidence queries. Reply exactly A or B, or ABSTAIN if you are genuinely uncertain which is more useful. Do not provide commands or explanations."}, {"role": "user", "content": prompt}}, "temperature": 0, "max_tokens": 10, "stream": false, "chat_template_kwargs": map[string]any{"enable_thinking": false}}
	raw, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(a.Endpoint, "/")+"/v1/chat/completions", bytes.NewReader(raw))
	if err != nil {
		return "", errors.New("invalid model request")
	}
	req.Header.Set("Content-Type", "application/json")
	tr := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: timeout}).DialContext}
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
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err = json.Unmarshal(body, &result); err != nil || len(result.Choices) != 1 {
		return "", errors.New("invalid model response envelope")
	}
	return Parse(result.Choices[0].Message.Content)
}
