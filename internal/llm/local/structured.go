package local

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// Structured output asks a provider that supports it to answer as JSON
// matching a schema, instead of as free text K8G then has to recognize.
//
// It changes nothing about who decides. K8G validates the answer against
// the same schema itself, because a provider's claim to have honoured a
// schema is not evidence that it did, and the validated value then goes
// through exactly the checks the plain-text answer goes through: Parse for
// a choice, SanitizeExplanation and GroundExplanation for a note. An answer
// that does not validate is an invalid answer, the case K8G already has a
// deterministic path for; it is never repaired or guessed at.
//
// Only the providers whose wire format defines it are allowed to carry it
// (see providerConfig.validate), so the feature can never silently do
// nothing.

// maxStructuredBytes bounds the JSON an answer may be before it is
// decoded. A choice is a few bytes and a note is a few hundred; anything
// larger is not an answer to these schemas.
const maxStructuredBytes = 16 << 10

// responseSchema is one task's answer shape: a closed object with exactly
// one named field. Keeping every schema to a single field keeps what the
// model may say as small as the plain-text contract it replaces.
type responseSchema struct {
	// Name identifies the schema to the provider.
	Name string
	// Field is the only property the object may carry.
	Field string
	// Enum, when set, is the closed set of values Field may take.
	Enum []string
	// MaxLength bounds a free-text Field in characters; 0 means no bound
	// beyond maxStructuredBytes. It is enforced by extract only and never
	// sent: strict structured output does not accept every JSON Schema
	// keyword, and a request a provider refuses would lose the answer.
	MaxLength int
}

// choiceSchema is the answer shape of Choose: exactly one of the candidate
// labels, or ABSTAIN, which is the same closed set Parse accepts.
func choiceSchema(labels []string, abstain string) responseSchema {
	enum := make([]string, 0, len(labels)+1)
	enum = append(enum, labels...)
	enum = append(enum, abstain)
	return responseSchema{Name: "k8g_choice", Field: "choice", Enum: enum}
}

// noteSchema is the answer shape of Note and Explain: one short free-text
// note, still sanitized and grounded afterwards.
func noteSchema(maxLength int) responseSchema {
	return responseSchema{Name: "k8g_note", Field: "note", MaxLength: maxLength}
}

// jsonSchema renders the schema in the JSON Schema subset providers accept
// for strict structured output.
func (s responseSchema) jsonSchema() map[string]any {
	property := map[string]any{"type": "string"}
	if len(s.Enum) > 0 {
		property["enum"] = s.Enum
	}
	return map[string]any{
		"type":                 "object",
		"properties":           map[string]any{s.Field: property},
		"required":             []string{s.Field},
		"additionalProperties": false,
	}
}

// responseFormat is the OpenAI-compatible request field. "strict" asks the
// provider to constrain decoding; K8G checks the answer either way.
func (s responseSchema) responseFormat() map[string]any {
	return map[string]any{
		"type": "json_schema",
		"json_schema": map[string]any{
			"name":   s.Name,
			"strict": true,
			"schema": s.jsonSchema(),
		},
	}
}

// extract validates content against the schema and returns the field's
// value. Every failure is an InvalidOutputError, so a provider that
// ignores the schema, invents a field or answers outside the enum lands on
// the same deterministic path as any other unusable answer.
func (s responseSchema) extract(content string) (string, error) {
	trimmed := strings.TrimSpace(content)
	if trimmed == "" {
		return "", &InvalidOutputError{msg: "model returned an empty structured answer"}
	}
	if len(trimmed) > maxStructuredBytes {
		return "", &InvalidOutputError{msg: fmt.Sprintf("structured answer is %d bytes, above the %d-byte limit", len(trimmed), maxStructuredBytes)}
	}
	// A repeated key would let the answer say two things, with the last
	// one silently winning; it is refused like any other ambiguity.
	if err := evidence.RejectDuplicates([]byte(trimmed)); err != nil {
		return "", &InvalidOutputError{msg: "structured answer repeats a key"}
	}
	decoder := json.NewDecoder(bytes.NewReader([]byte(trimmed)))
	decoder.DisallowUnknownFields()
	var object map[string]json.RawMessage
	if err := decoder.Decode(&object); err != nil || object == nil {
		return "", &InvalidOutputError{msg: "model answer is not the requested JSON object"}
	}
	// Anything after the object -- another value, a stray bracket -- is
	// another answer smuggled in, or a broken one.
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return "", &InvalidOutputError{msg: "structured answer carries more than one JSON value"}
	}
	// Exactly one field: DisallowUnknownFields cannot police a map, so the
	// closed object is enforced here.
	if len(object) != 1 {
		return "", &InvalidOutputError{msg: fmt.Sprintf("structured answer must carry only %q", s.Field)}
	}
	raw, ok := object[s.Field]
	if !ok {
		return "", &InvalidOutputError{msg: fmt.Sprintf("structured answer is missing %q", s.Field)}
	}
	// null decodes into a string without an error; it is not a string.
	var value string
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || json.Unmarshal(raw, &value) != nil {
		return "", &InvalidOutputError{msg: fmt.Sprintf("%q must be a string", s.Field)}
	}
	if len(s.Enum) > 0 {
		allowed := false
		for _, e := range s.Enum {
			allowed = allowed || value == e
		}
		if !allowed {
			return "", &InvalidOutputError{msg: fmt.Sprintf("%q is not one of %s", s.Field, strings.Join(s.Enum, ", "))}
		}
	}
	if n := utf8.RuneCountInString(value); s.MaxLength > 0 && n > s.MaxLength {
		return "", &InvalidOutputError{msg: fmt.Sprintf("%q is %d characters, above the %d-character limit", s.Field, n, s.MaxLength)}
	}
	return value, nil
}
