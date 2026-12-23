package telemetry

import (
	"context"

	"go.opentelemetry.io/otel/attribute"
)

// GenAIUsage holds the OpenTelemetry GenAI semantic-convention fields for
// one chat call: gen_ai.request.model, gen_ai.response.model and
// gen_ai.usage.input_tokens/output_tokens. Reported is false, rather than a
// guessed zero, when the call never reached the backend (e.g. a cached
// answer) or the response carried no usage object.
type GenAIUsage struct {
	RequestModel  string
	ResponseModel string
	InputTokens   int
	OutputTokens  int
	// ProviderName, when set by a hosted provider client, overrides the
	// span's gen_ai.provider.name.
	ProviderName string
	// Profile is the configured model profile that took the call (see
	// internal/llm/local.Guarded.WithProfile), for the advisor metrics; it
	// is set even when the call never reached the backend.
	Profile  string
	Reported bool
}

// Attributes returns the GenAI attributes, or nil when not Reported, so
// callers can append the result unconditionally.
func (u GenAIUsage) Attributes() []attribute.KeyValue {
	if !u.Reported {
		return nil
	}
	attrs := []attribute.KeyValue{}
	if u.ProviderName != "" {
		attrs = append(attrs, attribute.String("gen_ai.provider.name", u.ProviderName))
	}
	if u.RequestModel != "" {
		attrs = append(attrs, attribute.String("gen_ai.request.model", u.RequestModel))
	}
	if u.ResponseModel != "" {
		attrs = append(attrs, attribute.String("gen_ai.response.model", u.ResponseModel))
	}
	attrs = append(attrs,
		attribute.Int("gen_ai.usage.input_tokens", u.InputTokens),
		attribute.Int("gen_ai.usage.output_tokens", u.OutputTokens),
	)
	return attrs
}

type genAIUsageKey struct{}

// WithGenAIUsage returns a context carrying sink. A backend that reports
// usage (e.g. internal/llm/local.Advisor.Choose) fills it before returning
// and the caller reads it afterwards. A missing sink is not an error.
func WithGenAIUsage(ctx context.Context, sink *GenAIUsage) context.Context {
	return context.WithValue(ctx, genAIUsageKey{}, sink)
}

// GenAIUsageSink returns the GenAIUsage sink attached to ctx by
// WithGenAIUsage, if any.
func GenAIUsageSink(ctx context.Context) (*GenAIUsage, bool) {
	sink, ok := ctx.Value(genAIUsageKey{}).(*GenAIUsage)
	return sink, ok
}
