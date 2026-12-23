package telemetry

import (
	"context"
	"errors"

	"go.opentelemetry.io/otel/metric"
)

// Advisor call outcomes, the only values of k8g.advisor.calls' outcome
// attribute.
const (
	// AdvisorSelected: the answer was used (a valid Choose label, or an
	// Explain note that passed sanitizing and the grounding check).
	AdvisorSelected = "selected"
	// AdvisorAbstain: the model declined to choose (ABSTAIN).
	AdvisorAbstain = "abstain"
	// AdvisorInvalid: the model answered, but not usably (a label outside
	// the offered ones, unparsable output, an empty or ungrounded note).
	AdvisorInvalid = "invalid"
	// AdvisorError: transport, envelope, budget or other failures.
	AdvisorError = "error"
	// AdvisorCircuitOpen: skipped because the circuit breaker was open.
	AdvisorCircuitOpen = "circuit_open"
	// AdvisorEgressRefused: the egress guard refused the request or held
	// it back (policy refusal, DLP block, dry run).
	AdvisorEgressRefused = "egress_refused"
)

var advisorOutcomes = map[string]bool{AdvisorSelected: true, AdvisorAbstain: true, AdvisorInvalid: true, AdvisorError: true, AdvisorCircuitOpen: true, AdvisorEgressRefused: true}

var advisorTasks = map[string]bool{"choose": true, "explain": true}

// AdvisorOutcomer is implemented by errors that map to one advisor
// outcome; AdvisorErrorOutcome finds it anywhere in an error's chain.
type AdvisorOutcomer interface {
	AdvisorOutcome() string
}

// AdvisorErrorOutcome maps a failed advisor call's error to its outcome:
// the outcome an error in its chain states, or AdvisorError.
func AdvisorErrorOutcome(err error) string {
	var o AdvisorOutcomer
	if errors.As(err, &o) && advisorOutcomes[o.AdvisorOutcome()] {
		return o.AdvisorOutcome()
	}
	return AdvisorError
}

// maxProfileLabel bounds the profile attribute.
const maxProfileLabel = 64

// profileLabel returns a model profile name fit for a metric attribute.
// Names come from operator configuration (a profile file, --model-profile
// or "primary"), never from per-call input; anything outside
// [A-Za-z0-9._-] or over 64 bytes becomes "other", and no profile is
// "none".
func profileLabel(name string) string {
	if name == "" {
		return "none"
	}
	if len(name) > maxProfileLabel {
		return "other"
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return "other"
		}
	}
	return name
}

// RecordAdvisorCall counts one logical advisor call in k8g.advisor.calls
// {task, profile, outcome} and, when the backend reported usage, its
// tokens in k8g.advisor.tokens{direction}. task is "choose" or "explain";
// any other task or outcome value is recorded as "other" or "error", so
// cardinality stays fixed. No model, namespace or resource name is ever
// an attribute.
func RecordAdvisorCall(ctx context.Context, task, outcome string, usage GenAIUsage) {
	if !advisorTasks[task] {
		task = "other"
	}
	if !advisorOutcomes[outcome] {
		outcome = AdvisorError
	}
	calls, _ := Meter().Int64Counter("k8g.advisor.calls", metric.WithDescription("Advisor model calls, by task, configured profile and outcome"))
	calls.Add(ctx, 1, metric.WithAttributes(String("task", task), String("profile", profileLabel(usage.Profile)), String("outcome", outcome)))
	if !usage.Reported {
		return
	}
	tokens, _ := Meter().Int64Counter("k8g.advisor.tokens", metric.WithDescription("Model tokens reported by the backend for advisor calls, by direction"), metric.WithUnit("{token}"))
	if usage.InputTokens > 0 {
		tokens.Add(ctx, int64(usage.InputTokens), metric.WithAttributes(String("direction", "input")))
	}
	if usage.OutputTokens > 0 {
		tokens.Add(ctx, int64(usage.OutputTokens), metric.WithAttributes(String("direction", "output")))
	}
}
