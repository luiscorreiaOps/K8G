package local

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/guardianwebhook"
	"github.com/luiscorreiaOps/K8G/internal/knowledge"
	"github.com/luiscorreiaOps/K8G/internal/telemetry"
)

func TestParse(t *testing.T) {
	ab := []string{"A", "B"}
	for _, x := range []string{"A", "B", " A\n", "ABSTAIN", " ABSTAIN\n"} {
		if _, err := Parse(x, ab); err != nil {
			t.Fatal(err)
		}
	}
	for _, x := range []string{"A B", "A: delete prod", "<think>A</think>", "", "C", "{\"choice\":\"A\"}", "abstain"} {
		if _, err := Parse(x, ab); err == nil {
			t.Fatalf("accepted %q", x)
		}
	}
}

func TestParseAcceptsAThirdOrFourthCandidateLabel(t *testing.T) {
	abc := []string{"A", "B", "C"}
	for _, x := range []string{"A", "B", "C", "ABSTAIN"} {
		if _, err := Parse(x, abc); err != nil {
			t.Fatalf("expected %q to be accepted among A/B/C, got %v", x, err)
		}
	}
	if _, err := Parse("D", abc); err == nil {
		t.Fatal("expected D to be rejected when only A/B/C were offered")
	}
	abcd := []string{"A", "B", "C", "D"}
	if _, err := Parse("D", abcd); err != nil {
		t.Fatalf("expected D to be accepted among A/B/C/D, got %v", err)
	}
}
func TestLoopbackAndResponses(t *testing.T) {
	for _, endpoint := range []string{"http://example.com", "http://localhost:1234", "https://127.0.0.1", "http://127.0.0.1/path", "http://user@127.0.0.1"} {
		if _, err := (Advisor{Endpoint: endpoint, Model: "test"}).Choose(context.Background(), "test", []string{"A", "B"}); err == nil {
			t.Fatal(endpoint)
		}
	}
	for _, body := range []string{`{"choices":[{"message":{"content":"A"}}]}`, `{"choices":[{"message":{"content":"ABSTAIN"}}]}`, `{"choices":[{"message":{"content":"delete namespace"}}]}`, `{`} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/chat/completions" || r.Method != "POST" {
				t.Error("unexpected request")
			}
			fmt.Fprint(w, body)
		}))
		choice, err := (Advisor{Endpoint: server.URL, Model: "test", Timeout: time.Second}).Choose(context.Background(), "test", []string{"A", "B"})
		switch body {
		case `{"choices":[{"message":{"content":"A"}}]}`:
			if choice != "A" || err != nil {
				t.Fatal(choice, err)
			}
		case `{"choices":[{"message":{"content":"ABSTAIN"}}]}`:
			if choice != "ABSTAIN" || err != nil {
				t.Fatal(choice, err)
			}
		default:
			if err == nil {
				t.Fatal("accepted bad response")
			}
		}
		server.Close()
	}
}

func TestChooseReportsGenAIUsageWhenBackendDisclosesIt(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"model":"qwen3-0.6b","choices":[{"message":{"content":"A"}}],"usage":{"prompt_tokens":42,"completion_tokens":1}}`)
	}))
	defer server.Close()
	usage := &telemetry.GenAIUsage{}
	ctx := telemetry.WithGenAIUsage(context.Background(), usage)
	choice, err := (Advisor{Endpoint: server.URL, Model: "requested-model", Timeout: time.Second}).Choose(ctx, "test", []string{"A", "B"})
	if choice != "A" || err != nil {
		t.Fatal(choice, err)
	}
	if !usage.Reported {
		t.Fatal("expected usage to be reported when the backend's own response included it")
	}
	if usage.RequestModel != "requested-model" || usage.ResponseModel != "qwen3-0.6b" {
		t.Fatalf("expected request/response model to be recorded, got %+v", usage)
	}
	if usage.InputTokens != 42 || usage.OutputTokens != 1 {
		t.Fatalf("expected token counts from the backend's usage object, got %+v", usage)
	}
}

func TestChooseLeavesGenAIUsageUnreportedWithoutAUsageObjectOrSink(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"model":"qwen3-0.6b","choices":[{"message":{"content":"A"}}]}`)
	}))
	defer server.Close()
	// No usage sink attached: Choose must behave normally.
	if choice, err := (Advisor{Endpoint: server.URL, Model: "m", Timeout: time.Second}).Choose(context.Background(), "test", []string{"A", "B"}); choice != "A" || err != nil {
		t.Fatal(choice, err)
	}
	usage := &telemetry.GenAIUsage{}
	ctx := telemetry.WithGenAIUsage(context.Background(), usage)
	if choice, err := (Advisor{Endpoint: server.URL, Model: "m", Timeout: time.Second}).Choose(ctx, "test", []string{"A", "B"}); choice != "A" || err != nil {
		t.Fatal(choice, err)
	}
	// No usage object in the response: the call is still reported, but
	// token counts stay zero rather than guessed.
	if !usage.Reported || usage.InputTokens != 0 || usage.OutputTokens != 0 {
		t.Fatalf("expected no guessed token counts absent a usage object, got %+v", usage)
	}
}

// TestValidateEndpointNonLoopback covers the non-loopback branches without
// dialing. "model.internal" is not a literal IP, so it always takes the
// non-loopback path like a real on-premises hostname.
func TestValidateEndpointNonLoopback(t *testing.T) {
	certDir := filepath.Join(t.TempDir(), "certs")
	if err := guardianwebhook.GenerateCert(certDir, "model", "internal"); err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(certDir, "ca.crt")

	cases := []struct {
		name string
		a    Advisor
		ok   bool
	}{
		{"rejected without AllowNonLoopback", Advisor{Endpoint: "https://model.internal:8443", AllowedHosts: []string{"model.internal:8443"}}, false},
		{"rejected without HTTPS", Advisor{Endpoint: "http://model.internal:8443", AllowNonLoopback: true, AllowedHosts: []string{"model.internal:8443"}}, false},
		{"rejected when host absent from allowlist", Advisor{Endpoint: "https://model.internal:8443", AllowNonLoopback: true, AllowedHosts: []string{"some-other-host:9999"}}, false},
		{"rejected when allowlist is empty", Advisor{Endpoint: "https://model.internal:8443", AllowNonLoopback: true}, false},
		{"accepted when allowlisted, no custom trust", Advisor{Endpoint: "https://model.internal:8443", AllowNonLoopback: true, AllowedHosts: []string{"model.internal:8443"}}, true},
		{"accepted when allowlisted with a trusted CA file", Advisor{Endpoint: "https://model.internal:8443", AllowNonLoopback: true, AllowedHosts: []string{"model.internal:8443"}, TLSTrustFile: caFile}, true},
		{"rejected when TLSTrustFile does not exist", Advisor{Endpoint: "https://model.internal:8443", AllowNonLoopback: true, AllowedHosts: []string{"model.internal:8443"}, TLSTrustFile: "/does/not/exist.crt"}, false},
		{"allowlist match is case-insensitive", Advisor{Endpoint: "https://model.internal:8443", AllowNonLoopback: true, AllowedHosts: []string{"MODEL.INTERNAL:8443"}}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, _, err := c.a.validateEndpoint()
			if c.ok && err != nil {
				t.Fatalf("expected success, got %v", err)
			}
			if !c.ok && err == nil {
				t.Fatal("expected rejection, got success")
			}
		})
	}
}

func TestNoRedirect(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.com", http.StatusFound)
	}))
	defer server.Close()
	if _, err := (Advisor{Endpoint: server.URL, Model: "test"}).Choose(context.Background(), "test", []string{"A", "B"}); err == nil {
		t.Fatal("followed redirect")
	}
}

// TestChooseAcceptsAscendingLabelSubsets covers procedures that offer the
// topology query without one of the others (labels A,C or B,C, and A,B,C
// in adaptive mode); anything not ascending, repeated or beyond D is
// rejected before any network call.
func TestChooseAcceptsAscendingLabelSubsets(t *testing.T) {
	for _, labels := range [][]string{{"A", "C"}, {"B", "C"}, {"A", "B", "C"}, {"A", "B", "C", "D"}, {"B", "D"}} {
		if !validLabels(labels) {
			t.Errorf("rejected %v", labels)
		}
	}
	for _, labels := range [][]string{{"A"}, {"C", "A"}, {"A", "A"}, {"A", "E"}, {"A", "B", "C", "D", "E"}, {"AB", "C"}, {"a", "b"}, {"", "B"}} {
		if validLabels(labels) {
			t.Errorf("accepted %v", labels)
		}
	}
}

func TestChooseSendsTheKnowledgePackSystemPrompt(t *testing.T) {
	var system string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []struct{ Role, Content string } `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Messages) != 2 {
			t.Error("unexpected request body")
		}
		system = req.Messages[0].Content
		fmt.Fprint(w, `{"choices":[{"message":{"content":"C"}}]}`)
	}))
	defer server.Close()
	choice, err := (Advisor{Endpoint: server.URL, Model: "test", Timeout: time.Second}).Choose(context.Background(), "p", []string{"A", "C"})
	if err != nil || choice != "C" {
		t.Fatal(choice, err)
	}
	if system != knowledge.ChooseSystemPrompt([]string{"A", "C"}) || !strings.Contains(system, "labeled A, C") {
		t.Fatalf("unexpected system prompt %q", system)
	}
	_, err = (Advisor{Endpoint: server.URL, Model: "test", Timeout: time.Second}).Choose(context.Background(), "p", []string{"A", "B"})
	var invalid *InvalidOutputError
	if !errors.As(err, &invalid) {
		t.Fatalf("expected an InvalidOutputError for C among A/B, got %v", err)
	}
}
