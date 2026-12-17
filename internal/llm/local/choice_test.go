package local

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/guardianwebhook"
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
	// No sink attached at all: Choose must never panic or behave
	// differently just because nothing is listening.
	if choice, err := (Advisor{Endpoint: server.URL, Model: "m", Timeout: time.Second}).Choose(context.Background(), "test", []string{"A", "B"}); choice != "A" || err != nil {
		t.Fatal(choice, err)
	}
	usage := &telemetry.GenAIUsage{}
	ctx := telemetry.WithGenAIUsage(context.Background(), usage)
	if choice, err := (Advisor{Endpoint: server.URL, Model: "m", Timeout: time.Second}).Choose(ctx, "test", []string{"A", "B"}); choice != "A" || err != nil {
		t.Fatal(choice, err)
	}
	// The backend never reported a usage object: Reported must still be
	// true (a real call did happen and we know the response model), but
	// token counts must never be guessed at anything but zero.
	if !usage.Reported || usage.InputTokens != 0 || usage.OutputTokens != 0 {
		t.Fatalf("expected no guessed token counts absent a usage object, got %+v", usage)
	}
}

// TestValidateEndpointNonLoopback exercises every branch of the
// non-loopback decision directly -- deliberately with no real network
// dial, since whether an endpoint is even reachable is irrelevant to
// whether Choose should be willing to try it at all. "model.internal"
// is not a literal IP, so net.ParseIP rejects it and this always takes
// the non-loopback branch, exactly like a real on-premises hostname
// would.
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
