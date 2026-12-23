package local

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/rag"
	"github.com/luiscorreiaOps/K8G/internal/telemetry"
)

type embedRequest struct {
	Model          string   `json:"model"`
	Input          []string `json:"input"`
	EncodingFormat string   `json:"encoding_format"`
}

// embedServer answers with respond(request) and counts requests.
func embedServer(t *testing.T, respond func(embedRequest) string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != "/v1/embeddings" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		raw, _ := io.ReadAll(r.Body)
		var req embedRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			t.Errorf("invalid request body: %v", err)
		}
		fmt.Fprint(w, respond(req))
	}))
	t.Cleanup(server.Close)
	return server, &calls
}

// lengthVectors answers with a vector derived from each input's length, in
// reverse order with explicit indexes, so tests can check reordering.
func lengthVectors(req embedRequest) string {
	type item struct {
		Index     int       `json:"index"`
		Embedding []float64 `json:"embedding"`
	}
	data := make([]item, 0, len(req.Input))
	for i := len(req.Input) - 1; i >= 0; i-- {
		data = append(data, item{Index: i, Embedding: []float64{float64(len(req.Input[i])), 1, 0}})
	}
	raw, _ := json.Marshal(map[string]any{"model": "served-" + req.Model, "data": data, "usage": map[string]int{"prompt_tokens": 3 * len(req.Input), "total_tokens": 3 * len(req.Input)}})
	return string(raw)
}

func TestEmbedBatchesOrdersAndNormalizes(t *testing.T) {
	server, calls := embedServer(t, lengthVectors)
	usage := &telemetry.GenAIUsage{}
	ctx := telemetry.WithGenAIUsage(context.Background(), usage)
	inputs := []string{"a", "bb", "ccc", "dddd", "eeeee"}
	vectors, err := (Embedder{Endpoint: server.URL, Model: "nomic-embed-text", Timeout: time.Second, BatchSize: 2}).Embed(ctx, inputs)
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 3 {
		t.Fatalf("expected 3 batched requests, got %d", calls.Load())
	}
	for i, v := range vectors {
		want, _ := rag.Normalize([]float32{float32(len(inputs[i])), 1, 0})
		if len(v) != 3 || math.Abs(float64(v[0]-want[0])) > 1e-6 || math.Abs(rag.Dot(v, v)-1) > 1e-6 {
			t.Fatalf("vector %d = %v, want %v", i, v, want)
		}
	}
	if !usage.Reported || usage.RequestModel != "nomic-embed-text" || usage.ResponseModel != "served-nomic-embed-text" || usage.InputTokens != 15 {
		t.Fatalf("unexpected usage %+v", usage)
	}
}

func TestEmbedRejectsMalformedResponses(t *testing.T) {
	cases := map[string]func(embedRequest) string{
		"malformed json":   func(embedRequest) string { return `{"data":` },
		"NaN literal":      func(embedRequest) string { return `{"data":[{"index":0,"embedding":[NaN,1]}]}` },
		"float32 overflow": func(embedRequest) string { return `{"data":[{"index":0,"embedding":[1e39,1]}]}` },
		"zero vector":      func(embedRequest) string { return `{"data":[{"index":0,"embedding":[0,0]}]}` },
		"empty vector":     func(embedRequest) string { return `{"data":[{"index":0,"embedding":[]}]}` },
		"too many dimensions": func(embedRequest) string {
			return `{"data":[{"index":0,"embedding":[` + strings.Repeat("1,", rag.MaxDimensions) + `1]}]}`
		},
		"count mismatch":     func(embedRequest) string { return `{"data":[]}` },
		"index out of range": func(embedRequest) string { return `{"data":[{"index":3,"embedding":[1,0]}]}` },
	}
	for name, respond := range cases {
		t.Run(name, func(t *testing.T) {
			server, _ := embedServer(t, respond)
			if _, err := (Embedder{Endpoint: server.URL, Model: "m", Timeout: time.Second}).Embed(context.Background(), []string{"text"}); err == nil {
				t.Fatal("accepted a malformed embedding response")
			}
		})
	}
}

func TestEmbedResponseCapIsSizedForTheBatch(t *testing.T) {
	// One input allows MaxDimensions values of generous JSON width plus an
	// envelope; this body is larger and must be cut off unread.
	big := `{"data":[{"index":0,"embedding":[` + strings.Repeat("0.1,", 100000) + `0.1]}]}`
	server, _ := embedServer(t, func(embedRequest) string { return big })
	_, err := (Embedder{Endpoint: server.URL, Model: "m", Timeout: time.Second}).Embed(context.Background(), []string{"text"})
	if err == nil || !strings.Contains(err.Error(), "larger than the") {
		t.Fatalf("expected the response size cap to apply, got %v", err)
	}
}

func TestEmbedRejectsDuplicateIndexesAndDimensionMismatch(t *testing.T) {
	server, _ := embedServer(t, func(embedRequest) string {
		return `{"data":[{"index":0,"embedding":[1,0]},{"index":0,"embedding":[0,1]}]}`
	})
	if _, err := (Embedder{Endpoint: server.URL, Model: "m", Timeout: time.Second}).Embed(context.Background(), []string{"a", "b"}); err == nil {
		t.Fatal("accepted duplicate indexes")
	}
	server, _ = embedServer(t, func(embedRequest) string {
		return `{"data":[{"index":0,"embedding":[1,0]},{"index":1,"embedding":[0,1,0]}]}`
	})
	if _, err := (Embedder{Endpoint: server.URL, Model: "m", Timeout: time.Second}).Embed(context.Background(), []string{"a", "b"}); err == nil || !strings.Contains(err.Error(), "inconsistent") {
		t.Fatalf("expected an inconsistent-dimension error within a batch, got %v", err)
	}
	var n atomic.Int32
	server, _ = embedServer(t, func(embedRequest) string {
		if n.Add(1) == 1 {
			return `{"data":[{"index":0,"embedding":[1,0]}]}`
		}
		return `{"data":[{"index":0,"embedding":[1,0,0]}]}`
	})
	if _, err := (Embedder{Endpoint: server.URL, Model: "m", Timeout: time.Second, BatchSize: 1}).Embed(context.Background(), []string{"a", "b"}); err == nil {
		t.Fatal("accepted inconsistent dimensions across batches")
	}
}

func TestEmbedRefusesEndpointsAndInputsBeforeDialing(t *testing.T) {
	server, calls := embedServer(t, lengthVectors)
	host := strings.TrimPrefix(server.URL, "http://")
	_, port, _ := strings.Cut(host, ":")
	endpoints := []string{
		"http://localhost:" + port,
		"https://" + host,
		server.URL + "/v1",
		"http://user@" + host,
		server.URL + "?x=1",
		"http://example.com",
		"ftp://" + host,
	}
	for _, endpoint := range endpoints {
		if _, err := (Embedder{Endpoint: endpoint, Model: "m"}).Embed(context.Background(), []string{"a"}); err == nil {
			t.Errorf("accepted endpoint %q", endpoint)
		}
	}
	if _, err := (Embedder{Endpoint: "https://embed.internal:8443", Model: "m", AllowNonLoopback: true}).Embed(context.Background(), []string{"a"}); err == nil {
		t.Error("accepted a non-loopback endpoint without an allowlist entry")
	}
	if _, err := (Embedder{Endpoint: "http://embed.internal:8443", Model: "m", AllowNonLoopback: true, AllowedHosts: []string{"embed.internal:8443"}}).Embed(context.Background(), []string{"a"}); err == nil {
		t.Error("accepted a non-loopback endpoint over plain HTTP")
	}
	onPrem := Embedder{Endpoint: "https://embed.internal:8443", Model: "m", AllowNonLoopback: true, AllowedHosts: []string{"embed.internal:8443"}}
	if err := onPrem.Validate(); err == nil || !strings.Contains(err.Error(), "egress guard") {
		t.Errorf("accepted an on-premises endpoint without the egress guard: %v", err)
	}
	onPrem.Guard = testGuard(t, DefaultEgressPolicy(), nil)
	if err := onPrem.Validate(); err != nil {
		t.Errorf("rejected an allowlisted HTTPS endpoint: %v", err)
	}
	inputs := [][]string{nil, {""}, {strings.Repeat("x", MaxEmbeddingInputChars+1)}, {"\xff"}}
	for _, in := range inputs {
		if _, err := (Embedder{Endpoint: server.URL, Model: "m"}).Embed(context.Background(), in); err == nil {
			t.Errorf("accepted inputs %q", in)
		}
	}
	for _, e := range []Embedder{{Endpoint: server.URL}, {Endpoint: server.URL, Model: strings.Repeat("m", 129)}, {Endpoint: server.URL, Model: "m", BatchSize: MaxEmbeddingBatch + 1}} {
		if _, err := e.Embed(context.Background(), []string{"a"}); err == nil {
			t.Errorf("accepted configuration %+v", e)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("refused configurations still sent %d requests", calls.Load())
	}
}

func TestEmbedDeniesRedirectsAndNon200(t *testing.T) {
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.com/v1/embeddings", http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	if _, err := (Embedder{Endpoint: redirect.URL, Model: "m"}).Embed(context.Background(), []string{"a"}); err == nil {
		t.Fatal("followed a redirect")
	}
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "secret upstream detail", http.StatusInternalServerError)
	}))
	defer failing.Close()
	_, err := (Embedder{Endpoint: failing.URL, Model: "m"}).Embed(context.Background(), []string{"a"})
	if err == nil || strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), failing.URL) {
		t.Fatalf("expected a generic non-200 error, got %v", err)
	}
}
