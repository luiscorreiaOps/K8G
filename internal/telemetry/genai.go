package telemetry

import (
	"context"

	"go.opentelemetry.io/otel/attribute"
)

// GenAIUsage is the OpenTelemetry GenAI semantic-conventions usage and
// model-identification data for one chat-completion-style call:
// gen_ai.request.model, gen_ai.response.model, gen_ai.usage.input_tokens
// and gen_ai.usage.output_tokens. Reported stays false -- never a guessed
// zero -- whenever a call never actually reached the backend (e.g. a
// cached answer, see internal/llm/local.Guarded) or the backend's own
// response omitted a usage object entirely: this package never infers
// token counts or model identity from anything but the backend's own
// disclosed response.
type GenAIUsage struct {
	RequestModel  string
	ResponseModel string
	InputTokens   int
	OutputTokens  int
	Reported      bool
}

// Attributes returns this usage's OTel GenAI semantic-conventions
// attributes, or nil when nothing was ever reported -- callers can
// unconditionally append the result to a span's attributes with no extra
// "if Reported" check at the call site.
func (u GenAIUsage) Attributes() []attribute.KeyValue {
	if !u.Reported {
		return nil
	}
	attrs := []attribute.KeyValue{}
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

// WithGenAIUsage returns a context carrying sink, which a backend that
// supports disclosing its own usage (see internal/llm/local.Advisor.Choose)
// writes its GenAIUsage into before returning -- the caller reads *sink
// back out once the call completes (see the pattern already used by this
// codebase's own context-attached values). A context with nothing
// attached (GenAIUsageSink returns ok=false) is the normal case for any
// backend that never adopts this, or any caller that never attaches a
// sink at all -- never an error.
func WithGenAIUsage(ctx context.Context, sink *GenAIUsage) context.Context {
	return context.WithValue(ctx, genAIUsageKey{}, sink)
}

// GenAIUsageSink returns the GenAIUsage sink attached to ctx by
// WithGenAIUsage, if any.
func GenAIUsageSink(ctx context.Context) (*GenAIUsage, bool) {
	sink, ok := ctx.Value(genAIUsageKey{}).(*GenAIUsage)
	return sink, ok
}
