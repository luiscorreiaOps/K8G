package local

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// Provider selects a request/response wire format. The empty value is the
// original client: an OpenAI-compatible origin with /v1 appended.
type Provider string

// Supported wire formats. Named hosted services (OpenAI, Gemini, Groq,
// Mistral, OpenRouter, ...) are presets of ProviderOpenAICompatible in the
// CLI, not separate formats.
const (
	ProviderOpenAICompatible Provider = "openai-compatible"
	ProviderAzureOpenAI      Provider = "azure-openai"
	ProviderAnthropic        Provider = "anthropic"
	ProviderBedrock          Provider = "bedrock"
)

// AnthropicVersion is the anthropic-version header sent with every
// Messages API request.
const AnthropicVersion = "2023-06-01"

// ReasoningEfforts are the accepted reasoning_effort values for
// OpenAI-compatible and Azure OpenAI requests.
var ReasoningEfforts = []string{"none", "minimal", "low", "medium", "high"}

var (
	azureAPIVersionPattern = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}(-preview)?$`)
	// urlModelPattern bounds model IDs that become part of a URL path
	// (Bedrock model IDs, inference profiles and ARNs; Azure deployments).
	urlModelPattern = regexp.MustCompile(`^[A-Za-z0-9._:/@-]+$`)
)

// ParseProvider maps a configuration string to a Provider; "" is the
// original client.
func ParseProvider(s string) (Provider, error) {
	switch p := Provider(s); p {
	case "", ProviderOpenAICompatible, ProviderAzureOpenAI, ProviderAnthropic, ProviderBedrock:
		return p, nil
	}
	return "", fmt.Errorf("unknown model provider %q", s)
}

// providerConfig is what the wire format needs beyond the endpoint.
type providerConfig struct {
	Provider            Provider
	Model               string
	APIKey              Credential
	APIVersion          string
	ReasoningEffort     string
	MaxCompletionTokens bool
	// StructuredOutput asks the provider to answer as JSON matching the
	// task's schema. K8G validates the answer against the same schema
	// itself; see structured.go.
	StructuredOutput   bool
	sendTemplateKwargs bool
}

func (c providerConfig) validate() error {
	maxModel := 128
	if c.Provider == ProviderBedrock {
		maxModel = 256
	}
	if c.Model == "" || len(c.Model) > maxModel {
		return errors.New("invalid model name")
	}
	if (c.Provider == ProviderBedrock || (c.Provider == ProviderAzureOpenAI && c.APIVersion != "")) && !urlModelPattern.MatchString(c.Model) {
		return errors.New("invalid model name")
	}
	if c.APIVersion != "" && (c.Provider != ProviderAzureOpenAI || !azureAPIVersionPattern.MatchString(c.APIVersion)) {
		return errors.New("an API version is only valid for azure-openai, as YYYY-MM-DD or YYYY-MM-DD-preview")
	}
	if c.ReasoningEffort != "" {
		if c.Provider != ProviderOpenAICompatible && c.Provider != ProviderAzureOpenAI {
			return errors.New("reasoning effort is only valid for openai-compatible and azure-openai providers")
		}
		ok := false
		for _, e := range ReasoningEfforts {
			ok = ok || e == c.ReasoningEffort
		}
		if !ok {
			return fmt.Errorf("reasoning effort must be one of %s", strings.Join(ReasoningEfforts, ", "))
		}
	}
	if c.MaxCompletionTokens && c.Provider != ProviderOpenAICompatible && c.Provider != ProviderAzureOpenAI {
		return errors.New("max_completion_tokens is only valid for openai-compatible and azure-openai providers")
	}
	// Refused rather than ignored for a provider whose wire format has no
	// equivalent field: a setting that silently does nothing is worse than
	// one that is rejected.
	if c.StructuredOutput && c.Provider != ProviderOpenAICompatible && c.Provider != ProviderAzureOpenAI {
		return errors.New("structured output is only valid for openai-compatible and azure-openai providers")
	}
	if c.Provider == ProviderBedrock && c.APIKey.IsZero() {
		return errors.New("bedrock requires an API key")
	}
	return nil
}

func (c providerConfig) authHeader() http.Header {
	h := http.Header{}
	if c.Provider == ProviderAnthropic {
		h.Set("anthropic-version", AnthropicVersion)
	}
	if c.APIKey.IsZero() {
		return h
	}
	switch c.Provider {
	case ProviderAzureOpenAI:
		h.Set("api-key", c.APIKey.get())
	case ProviderAnthropic:
		h.Set("x-api-key", c.APIKey.get())
	default:
		h.Set("Authorization", "Bearer "+c.APIKey.get())
	}
	return h
}

// basePath is the endpoint's path without a trailing slash.
func basePath(u *url.URL) string { return strings.TrimRight(u.Path, "/") }

func origin(u *url.URL) string { return u.Scheme + "://" + u.Host }

// chatURL returns the chat request URL for the provider.
func (c providerConfig) chatURL(u *url.URL) string {
	base := basePath(u)
	switch c.Provider {
	case ProviderAzureOpenAI:
		if c.APIVersion != "" {
			return origin(u) + "/openai/deployments/" + url.PathEscape(c.Model) + "/chat/completions?api-version=" + url.QueryEscape(c.APIVersion)
		}
		if base == "" {
			base = "/openai/v1"
		}
		return origin(u) + base + "/chat/completions"
	case ProviderAnthropic:
		return origin(u) + "/v1/messages"
	case ProviderBedrock:
		return origin(u) + "/model/" + url.PathEscape(c.Model) + "/converse"
	default:
		if base == "" {
			base = "/v1"
		}
		return origin(u) + base + "/chat/completions"
	}
}

// embeddingsURL returns the embeddings request URL, or an error for a
// provider without a supported embeddings API.
func (c providerConfig) embeddingsURL(u *url.URL) (string, error) {
	base := basePath(u)
	switch c.Provider {
	case ProviderAzureOpenAI:
		if c.APIVersion != "" {
			return origin(u) + "/openai/deployments/" + url.PathEscape(c.Model) + "/embeddings?api-version=" + url.QueryEscape(c.APIVersion), nil
		}
		if base == "" {
			base = "/openai/v1"
		}
		return origin(u) + base + "/embeddings", nil
	case ProviderAnthropic, ProviderBedrock:
		return "", fmt.Errorf("provider %s has no embeddings API that K8G supports; configure a separate embedding endpoint (for example a local Ollama or an OpenAI-compatible provider)", c.Provider)
	default:
		if base == "" {
			base = "/v1"
		}
		return origin(u) + base + "/embeddings", nil
	}
}

// chatPayload builds the request body for one system+user exchange.
func (c providerConfig) chatPayload(system, prompt string, maxTokens int, schema *responseSchema) any {
	switch c.Provider {
	case ProviderAnthropic:
		// No temperature: API version 2026-10-21 removes it and some newer
		// models reject it; the answer is constrained by parsing anyway.
		return map[string]any{"model": c.Model, "max_tokens": maxTokens, "system": system, "messages": []map[string]string{{"role": "user", "content": prompt}}}
	case ProviderBedrock:
		// No temperature, for the same reason as Anthropic: Claude models
		// are the common Bedrock choice.
		return map[string]any{
			"system":          []map[string]string{{"text": system}},
			"messages":        []map[string]any{{"role": "user", "content": []map[string]string{{"text": prompt}}}},
			"inferenceConfig": map[string]any{"maxTokens": maxTokens},
		}
	}
	payload := map[string]any{"messages": []map[string]string{{"role": "system", "content": system}, {"role": "user", "content": prompt}}, "stream": false}
	if !(c.Provider == ProviderAzureOpenAI && c.APIVersion != "") {
		payload["model"] = c.Model
	}
	if c.MaxCompletionTokens {
		payload["max_completion_tokens"] = maxTokens
	} else {
		payload["max_tokens"] = maxTokens
	}
	if c.ReasoningEffort != "" {
		// Reasoning models reject a temperature other than the default.
		payload["reasoning_effort"] = c.ReasoningEffort
	} else {
		payload["temperature"] = 0
	}
	if c.StructuredOutput && schema != nil {
		payload["response_format"] = schema.responseFormat()
	}
	if c.sendTemplateKwargs {
		payload["chat_template_kwargs"] = map[string]any{"enable_thinking": false}
	}
	return payload
}

// chatResult is a parsed chat response.
type chatResult struct {
	content       string
	responseModel string
	inputTokens   int
	outputTokens  int
	hasUsage      bool
}

// parseChat parses a provider's chat response strictly enough to reject
// anything that is not one assistant answer.
func (c providerConfig) parseChat(body []byte) (chatResult, error) {
	invalid := errors.New("invalid model response envelope")
	switch c.Provider {
	case ProviderAnthropic:
		var r struct {
			Type    string `json:"type"`
			Model   string `json:"model"`
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			Usage *struct {
				InputTokens  int `json:"input_tokens"`
				OutputTokens int `json:"output_tokens"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(body, &r); err != nil || r.Type != "message" {
			return chatResult{}, invalid
		}
		out := chatResult{responseModel: r.Model}
		texts := 0
		for _, b := range r.Content {
			if b.Type == "text" {
				out.content += b.Text
				texts++
			}
		}
		if texts == 0 {
			return chatResult{}, invalid
		}
		if r.Usage != nil {
			out.inputTokens, out.outputTokens, out.hasUsage = r.Usage.InputTokens, r.Usage.OutputTokens, true
		}
		return out, nil
	case ProviderBedrock:
		var r struct {
			Output *struct {
				Message *struct {
					Role    string `json:"role"`
					Content []struct {
						Text *string `json:"text"`
					} `json:"content"`
				} `json:"message"`
			} `json:"output"`
			Usage *struct {
				InputTokens  int `json:"inputTokens"`
				OutputTokens int `json:"outputTokens"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(body, &r); err != nil || r.Output == nil || r.Output.Message == nil {
			return chatResult{}, invalid
		}
		out := chatResult{responseModel: c.Model}
		texts := 0
		for _, b := range r.Output.Message.Content {
			if b.Text != nil {
				out.content += *b.Text
				texts++
			}
		}
		if texts == 0 {
			return chatResult{}, invalid
		}
		if r.Usage != nil {
			out.inputTokens, out.outputTokens, out.hasUsage = r.Usage.InputTokens, r.Usage.OutputTokens, true
		}
		return out, nil
	}
	var r struct {
		Model   string `json:"model"`
		Choices []struct {
			Message struct {
				Content *string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Usage *struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(body, &r); err != nil || len(r.Choices) != 1 {
		return chatResult{}, invalid
	}
	out := chatResult{responseModel: r.Model}
	if r.Choices[0].Message.Content != nil {
		out.content = *r.Choices[0].Message.Content
	}
	if r.Usage != nil {
		out.inputTokens, out.outputTokens, out.hasUsage = r.Usage.PromptTokens, r.Usage.CompletionTokens, true
	}
	return out, nil
}

// otelProviderName is the OpenTelemetry gen_ai.provider.name for a
// provider request.
func otelProviderName(p Provider, host string) string {
	switch p {
	case ProviderAzureOpenAI:
		return "azure.ai.openai"
	case ProviderAnthropic:
		return "anthropic"
	case ProviderBedrock:
		return "aws.bedrock"
	}
	switch strings.ToLower(host) {
	case "api.openai.com":
		return "openai"
	case "generativelanguage.googleapis.com":
		return "gcp.gemini"
	case "api.groq.com":
		return "groq"
	case "api.mistral.ai":
		return "mistral_ai"
	}
	return "openai-compatible"
}
