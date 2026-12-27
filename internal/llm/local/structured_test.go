package local

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// structuredServer answers every request with content and records the
// request body, so a test can check what K8G asked for.
func structuredServer(t *testing.T, content string) (*httptest.Server, *map[string]any) {
	t.Helper()
	var seen map[string]any
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &seen)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"model":"m","choices":[{"message":{"content":%s}}]}`, mustJSON(content))
	}))
	t.Cleanup(s.Close)
	return s, &seen
}

func mustJSON(s string) string {
	raw, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	return string(raw)
}

func structuredAdvisor(endpoint string) Advisor {
	return Advisor{Endpoint: endpoint, Model: "m", Timeout: 5 * time.Second,
		Provider: ProviderOpenAICompatible, StructuredOutput: true}
}

func TestStructuredChooseSendsTheSchemaAndValidatesTheAnswer(t *testing.T) {
	server, seen := structuredServer(t, `{"choice":"B"}`)
	choice, err := structuredAdvisor(server.URL).Choose(context.Background(), "which?", []string{"A", "B"})
	if err != nil || choice != "B" {
		t.Fatalf("expected B, got %q (%v)", choice, err)
	}
	format, ok := (*seen)["response_format"].(map[string]any)
	if !ok {
		t.Fatalf("the request carried no response_format: %+v", *seen)
	}
	if format["type"] != "json_schema" {
		t.Errorf("expected a json_schema response format, got %+v", format)
	}
	schema, _ := format["json_schema"].(map[string]any)
	if schema["strict"] != true {
		t.Errorf("expected strict:true, got %+v", schema)
	}
	body, _ := schema["schema"].(map[string]any)
	if body["additionalProperties"] != false {
		t.Errorf("the schema must close the object, got %+v", body)
	}
	properties, _ := body["properties"].(map[string]any)
	choiceProperty, _ := properties["choice"].(map[string]any)
	enum, _ := choiceProperty["enum"].([]any)
	if len(enum) != 3 || enum[0] != "A" || enum[1] != "B" || enum[2] != "ABSTAIN" {
		t.Errorf("expected the candidate labels plus ABSTAIN in the enum, got %+v", enum)
	}
}

// TestStructuredChooseRefusesAProviderThatIgnoresTheSchema is the point of
// validating locally: the provider claims strict mode, so these answers
// should be impossible, and K8G must still refuse every one of them.
func TestStructuredChooseRefusesAProviderThatIgnoresTheSchema(t *testing.T) {
	for name, content := range map[string]string{
		"plain text instead of JSON": "B",
		"value outside the enum":     `{"choice":"Z"}`,
		"an extra field":             `{"choice":"A","note":"trust me"}`,
		"a different field":          `{"answer":"A"}`,
		"a non-string value":         `{"choice":1}`,
		"two JSON values":            `{"choice":"A"} {"choice":"B"}`,
		"an empty answer":            "",
		"JSON that is not an object": `["A"]`,
		"an object wrapped in prose": `Sure! {"choice":"A"}`,
	} {
		t.Run(name, func(t *testing.T) {
			server, _ := structuredServer(t, content)
			choice, err := structuredAdvisor(server.URL).Choose(context.Background(), "which?", []string{"A", "B"})
			if err == nil {
				t.Fatalf("expected %s to be refused, got %q", name, choice)
			}
			var invalid *InvalidOutputError
			if !errors.As(err, &invalid) {
				t.Fatalf("expected an InvalidOutputError so the caller falls back deterministically, got %T: %v", err, err)
			}
		})
	}
}

func TestStructuredChooseAcceptsAbstain(t *testing.T) {
	server, _ := structuredServer(t, `{"choice":"ABSTAIN"}`)
	choice, err := structuredAdvisor(server.URL).Choose(context.Background(), "which?", []string{"A", "B"})
	if err != nil || choice != "ABSTAIN" {
		t.Fatalf("expected ABSTAIN to survive validation, got %q (%v)", choice, err)
	}
}

func TestStructuredNoteIsDroppedWhenItDoesNotMatch(t *testing.T) {
	server, seen := structuredServer(t, `{"note":"memory climbed before the restart"}`)
	note, err := structuredAdvisor(server.URL).Note(context.Background(), "explain", "system", "prompt", 220)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(note, "memory climbed") {
		t.Fatalf("expected the validated note, got %q", note)
	}
	if _, ok := (*seen)["response_format"]; !ok {
		t.Error("a note request must also carry the schema")
	}

	// A note that ignores the schema is reported as no note, not as an
	// error and never as repaired text.
	bad, _ := structuredServer(t, `this is not the schema`)
	note, err = structuredAdvisor(bad.URL).Note(context.Background(), "explain", "system", "prompt", 220)
	if err != nil || note != "" {
		t.Fatalf("expected no note and no error, got %q (%v)", note, err)
	}
}

func TestStructuredOutputIsRefusedWhereTheWireFormatHasNoField(t *testing.T) {
	// The original client: no provider, no key, loopback endpoint.
	legacy := Advisor{Endpoint: "http://127.0.0.1:1", Model: "m", Timeout: time.Second, StructuredOutput: true}
	if err := legacy.Validate(); err == nil || !strings.Contains(err.Error(), "needs an explicit provider") {
		t.Fatalf("expected the original client to refuse structured output, got %v", err)
	}
	if _, err := legacy.Choose(context.Background(), "p", []string{"A", "B"}); err == nil {
		t.Fatal("expected the call itself to refuse too, not just Validate")
	}
	for _, provider := range []Provider{ProviderAnthropic, ProviderBedrock} {
		cfg := providerConfig{Provider: provider, Model: "m", StructuredOutput: true}
		if err := cfg.validate(); err == nil || !strings.Contains(err.Error(), "structured output is only valid") {
			t.Errorf("%s: expected structured output to be refused, got %v", provider, err)
		}
	}
}

func TestStructuredOutputIsOffByDefault(t *testing.T) {
	server, seen := structuredServer(t, "A")
	a := Advisor{Endpoint: server.URL, Model: "m", Timeout: 5 * time.Second, Provider: ProviderOpenAICompatible}
	if choice, err := a.Choose(context.Background(), "which?", []string{"A", "B"}); err != nil || choice != "A" {
		t.Fatalf("the plain-text contract must keep working, got %q (%v)", choice, err)
	}
	if _, ok := (*seen)["response_format"]; ok {
		t.Error("no response_format may be sent unless structured output is on")
	}
}

// TestStructuredNoteBoundIsCharactersAndStaysLocal: the note bound counts
// characters, so a note in an accented language is not cut at a third of
// its length, and it is checked by K8G rather than sent as a keyword a
// strict provider may refuse.
func TestStructuredNoteBoundIsCharactersAndStaysLocal(t *testing.T) {
	s := noteSchema(10)
	if _, err := s.extract(`{"note":"memória já"}`); err != nil {
		t.Fatalf("10 characters must fit a 10-character bound whatever their bytes: %v", err)
	}
	if _, err := s.extract(`{"note":"memória já!"}`); err == nil {
		t.Fatal("11 characters must not fit a 10-character bound")
	}
	property := s.jsonSchema()["properties"].(map[string]any)["note"].(map[string]any)
	if _, ok := property["maxLength"]; ok {
		t.Fatalf("the bound must be enforced locally, not sent: %+v", property)
	}
}

// TestStructuredAnswerRefusesAmbiguousJSON: a repeated key, a null for the
// string and anything after the object are each an unusable answer, not
// one K8G picks a reading of.
func TestStructuredAnswerRefusesAmbiguousJSON(t *testing.T) {
	note, choice := noteSchema(100), choiceSchema([]string{"A", "B"}, "ABSTAIN")
	for _, c := range []struct {
		s  responseSchema
		in string
	}{
		{choice, `{"choice":"A","choice":"B"}`},
		{note, `{"note":"a","note":"b"}`},
		{note, `{"note":null}`},
		{note, `{"note":"a"}]`},
		{note, `{"note":"a"},`},
		{note, `{"note":"a"}{"note":"b"}`},
		{note, `null`},
	} {
		if v, err := c.s.extract(c.in); err == nil {
			t.Errorf("%s was accepted as %q", c.in, v)
		}
	}
	if v, err := note.extract(` {"note":"fine"} `); err != nil || v != "fine" {
		t.Fatalf("a clean answer must pass: %q %v", v, err)
	}
}
