package local

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/luiscorreiaOps/K8G/internal/rag"
	"github.com/luiscorreiaOps/K8G/internal/telemetry"
)

// Embedding request bounds.
const (
	// DefaultEmbeddingBatch and MaxEmbeddingBatch bound inputs per request.
	DefaultEmbeddingBatch = 16
	MaxEmbeddingBatch     = 64
	// MaxEmbeddingInputChars bounds one input; callers truncate longer
	// text before embedding it.
	MaxEmbeddingInputChars = 8192
	// MaxEmbeddingInputs bounds one Embed call (all batches together).
	MaxEmbeddingInputs = rag.MaxChunks
	// embeddingFloatBytes is a generous per-value size of a JSON float
	// ("-0.012345678901234567,") used to size the response cap.
	embeddingFloatBytes    = 26
	embeddingEnvelopeBytes = 64 << 10
)

// Embedder is a client for an OpenAI-compatible /v1/embeddings endpoint
// (Ollama, llama.cpp server, vLLM, LM Studio). It applies the same endpoint
// policy, transport restrictions and timeout bounds as Advisor.
type Embedder struct {
	Endpoint, Model string
	// Timeout bounds each request; it is clamped like Advisor's.
	Timeout time.Duration
	// TimeoutSetting names the flag behind Timeout in timeout errors (see
	// Advisor.TimeoutSetting).
	TimeoutSetting   string
	AllowNonLoopback bool
	AllowedHosts     []string
	TLSTrustFile     string
	// BatchSize is the number of inputs per request: DefaultEmbeddingBatch
	// when zero, at most MaxEmbeddingBatch.
	BatchSize int

	// Provider, ProviderName, APIKey, AllowExternal, Guard and APIVersion
	// have Advisor's meaning. Anthropic and Bedrock have no embeddings API
	// K8G supports and are refused.
	Provider      Provider
	ProviderName  string
	APIKey        Credential
	AllowExternal bool
	Guard         *EgressGuard
	APIVersion    string
}

func (e Embedder) policy() endpointPolicy {
	return endpointPolicy{Endpoint: e.Endpoint, AllowNonLoopback: e.AllowNonLoopback, AllowedHosts: e.AllowedHosts, TLSTrustFile: e.TLSTrustFile, Provider: e.Provider, AllowExternal: e.AllowExternal}
}

func (e Embedder) providerConfig() providerConfig {
	p := e.Provider
	if p == "" {
		p = ProviderOpenAICompatible
	}
	return providerConfig{Provider: p, Model: e.Model, APIKey: e.APIKey, APIVersion: e.APIVersion}
}

// Validate checks the configuration without dialing.
func (e Embedder) Validate() error {
	ep, err := e.policy().resolve()
	if err != nil {
		return err
	}
	if err := e.validateRequest(); err != nil {
		return err
	}
	if e.Provider != "" {
		cfg := e.providerConfig()
		if err := cfg.validate(); err != nil {
			return err
		}
		if _, err := cfg.embeddingsURL(ep.url); err != nil {
			return err
		}
	}
	if ep.guarded && e.Guard == nil {
		return errors.New("an embedding endpoint outside this machine requires the egress guard")
	}
	return nil
}

// guardInputs admits an embedding request to a guarded (non-loopback)
// endpoint and returns the inputs as they may be sent, after the guard's
// deny-list, pseudonymization and DLP. Loopback inputs are unchanged.
func (e Embedder) guardInputs(ep endpoint, inputs []string) ([]string, outbound, error) {
	if !ep.guarded {
		return inputs, outbound{}, nil
	}
	if e.Guard == nil {
		return nil, outbound{}, errors.New("an embedding endpoint outside this machine requires the egress guard")
	}
	if err := e.Guard.admit(providerLabel(e.ProviderName, e.Provider), ep.url.Host, "embed", ep.external); err != nil {
		return nil, outbound{}, e.Guard.logged(err)
	}
	out, err := e.Guard.prepare("embed", inputs)
	if err != nil {
		return nil, outbound{}, e.Guard.logged(err)
	}
	return out.texts, out, nil
}

// guardedSend returns opts with the guard set for a guarded endpoint, so
// every attempt of req is admitted and audited.
func (e Embedder) guardedSend(opts sendOptions, ep endpoint, req wireRequest, out outbound) sendOptions {
	if ep.guarded {
		opts.guard, opts.record = e.Guard, egressRecord{provider: providerLabel(e.ProviderName, e.Provider), host: ep.url.Hostname(), model: e.Model, task: "embed", req: req, out: out}
	}
	return opts
}

func (e Embedder) validateRequest() error {
	if e.Model == "" || len(e.Model) > 128 {
		return errors.New("invalid embedding model name")
	}
	if e.BatchSize < 0 || e.BatchSize > MaxEmbeddingBatch {
		return fmt.Errorf("embedding batch size must be between 1 and %d", MaxEmbeddingBatch)
	}
	return nil
}

// Embed returns one L2-normalized vector per input, in input order. All
// vectors share one dimension count, at most rag.MaxDimensions. Any
// malformed, oversized or inconsistent response fails the whole call: a
// partial result would silently mix models or misalign vectors with text.
func (e Embedder) Embed(ctx context.Context, inputs []string) ([][]float32, error) {
	ep, err := e.policy().resolve()
	if err != nil {
		return nil, err
	}
	if err := e.Validate(); err != nil {
		return nil, err
	}
	if len(inputs) == 0 || len(inputs) > MaxEmbeddingInputs {
		return nil, errors.New("embedding input count out of range")
	}
	for _, in := range inputs {
		if in == "" || utf8.RuneCountInString(in) > MaxEmbeddingInputChars || !utf8.ValidString(in) {
			return nil, errors.New("embedding input is empty, invalid or exceeds the character budget")
		}
	}
	batch := e.BatchSize
	if batch == 0 {
		batch = DefaultEmbeddingBatch
	}
	timeout := clampTimeout(ctx, e.Timeout, e.TimeoutSetting)
	out := make([][]float32, 0, len(inputs))
	dims := 0
	for start := 0; start < len(inputs); start += batch {
		end := min(start+batch, len(inputs))
		vectors, err := e.embedBatch(ctx, ep, inputs[start:end], timeout)
		if err != nil {
			return nil, err
		}
		for _, v := range vectors {
			if dims == 0 {
				dims = len(v)
			} else if len(v) != dims {
				return nil, errors.New("embedding response dimensions are inconsistent")
			}
		}
		out = append(out, vectors...)
	}
	return out, nil
}

// legacy reports whether the original client applies unchanged.
func (e Embedder) legacy() bool {
	return e.Provider == "" && !e.AllowExternal && e.APIKey.IsZero()
}

func (e Embedder) embedBatch(ctx context.Context, ep endpoint, inputs []string, timeout time.Duration) ([][]float32, error) {
	ctx, cancel := withRequestTimeout(ctx, timeout)
	defer cancel()
	maxBody := len(inputs)*rag.MaxDimensions*embeddingFloatBytes + embeddingEnvelopeBytes
	var body []byte
	var err error
	if e.legacy() {
		body, err = e.legacyBatch(ctx, ep, inputs, timeout, maxBody)
	} else {
		body, err = e.providerBatch(ctx, ep, inputs, timeout, maxBody)
	}
	if err != nil {
		return nil, err
	}
	var result struct {
		Model string `json:"model"`
		Data  []struct {
			Index     *int      `json:"index"`
			Embedding []float64 `json:"embedding"`
		} `json:"data"`
		Usage *struct {
			PromptTokens int `json:"prompt_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(body, &result); err != nil || len(result.Data) != len(inputs) {
		return nil, errors.New("invalid embedding response envelope")
	}
	if sink, ok := telemetry.GenAIUsageSink(ctx); ok {
		sink.RequestModel = e.Model
		sink.ResponseModel = result.Model
		if result.Usage != nil {
			sink.InputTokens += result.Usage.PromptTokens
		}
		sink.Reported = true
	}
	vectors := make([][]float32, len(inputs))
	for position, item := range result.Data {
		index := position
		if item.Index != nil {
			index = *item.Index
		}
		if index < 0 || index >= len(inputs) || vectors[index] != nil {
			return nil, errors.New("embedding response indexes are invalid")
		}
		if len(item.Embedding) == 0 || len(item.Embedding) > rag.MaxDimensions {
			return nil, errors.New("embedding response dimensions out of range")
		}
		raw := make([]float32, len(item.Embedding))
		for i, x := range item.Embedding {
			raw[i] = float32(x)
		}
		normalized, err := rag.Normalize(raw)
		if err != nil {
			return nil, errors.New("embedding response contains an unusable vector")
		}
		vectors[index] = normalized
	}
	return vectors, nil
}

// legacyBatch sends one batch with the original client's wire format,
// through the egress guard for an on-premises (non-loopback) endpoint.
func (e Embedder) legacyBatch(ctx context.Context, ep endpoint, inputs []string, timeout time.Duration, maxBody int) ([]byte, error) {
	inputs, out, err := e.guardInputs(ep, inputs)
	if err != nil {
		return nil, err
	}
	req, err := legacyRequest(e.Endpoint, "/v1/embeddings", map[string]any{"model": e.Model, "input": inputs, "encoding_format": "float"})
	if err != nil {
		return nil, err
	}
	return send(ctx, ep.tls, req, timeout, maxBody, e.guardedSend(sendOptions{legacy: true, timeoutSetting: e.TimeoutSetting}, ep, req, out))
}

// providerBatch sends one embeddings request through the provider path and
// the egress guard for a non-loopback endpoint.
func (e Embedder) providerBatch(ctx context.Context, ep endpoint, inputs []string, timeout time.Duration, maxBody int) ([]byte, error) {
	cfg := e.providerConfig()
	target, err := cfg.embeddingsURL(ep.url)
	if err != nil {
		return nil, err
	}
	inputs, out, err := e.guardInputs(ep, inputs)
	if err != nil {
		return nil, err
	}
	payload := map[string]any{"input": inputs, "encoding_format": "float"}
	if !(cfg.Provider == ProviderAzureOpenAI && cfg.APIVersion != "") {
		payload["model"] = e.Model
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, errors.New("invalid model request")
	}
	req := wireRequest{url: target, header: cfg.authHeader(), body: raw}
	opts := sendOptions{cred: e.APIKey, timeoutSetting: e.TimeoutSetting}
	if ep.external {
		opts.retries = hostedRetries
	}
	body, err := send(ctx, ep.tls, req, timeout, maxBody, e.guardedSend(opts, ep, req, out))
	if err != nil {
		return nil, redactError(err, e.APIKey)
	}
	return body, nil
}
