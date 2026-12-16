package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/analyzers"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/observability/loki"
)

func freshBundle(t *testing.T) domain.Bundle {
	t.Helper()
	b, err := evidence.Load("../../testdata/replay.json")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	b.CollectedAt = now
	for i := range b.Evidence {
		b.Evidence[i].ObservedAt = now
		b.Evidence[i].IngestedAt = now
		b.Evidence[i].ID = evidence.Digest(b.Evidence[i])
	}
	return b
}

func testOptions(t *testing.T) Options {
	t.Helper()
	return Options{Version: "test", Timeout: 5 * time.Second, Collect: func(context.Context) (domain.Bundle, error) { return freshBundle(t), nil }}
}

type rpcMsg struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func run(t *testing.T, o Options, requests []string) []rpcMsg {
	t.Helper()
	in := strings.NewReader(strings.Join(requests, "\n") + "\n")
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := Serve(ctx, in, &out, o); err != nil {
		t.Fatalf("Serve returned an error: %v", err)
	}
	var responses []rpcMsg
	scanner := bufio.NewScanner(&out)
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for scanner.Scan() {
		if len(bytes.TrimSpace(scanner.Bytes())) == 0 {
			continue
		}
		var m rpcMsg
		if err := json.Unmarshal(scanner.Bytes(), &m); err != nil {
			t.Fatalf("invalid JSON response line %q: %v", scanner.Text(), err)
		}
		responses = append(responses, m)
	}
	return responses
}

func TestInitializeAndToolsList(t *testing.T) {
	resp := run(t, testOptions(t), []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
	})
	if len(resp) != 2 {
		t.Fatalf("expected 2 responses, got %d", len(resp))
	}
	var initResult map[string]any
	if err := json.Unmarshal(resp[0].Result, &initResult); err != nil {
		t.Fatal(err)
	}
	if initResult["protocolVersion"] != protocolVersion {
		t.Fatalf("unexpected protocolVersion: %v", initResult["protocolVersion"])
	}
	var listResult struct {
		Tools []Tool `json:"tools"`
	}
	if err := json.Unmarshal(resp[1].Result, &listResult); err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, tl := range listResult.Tools {
		names[tl.Name] = true
	}
	for _, want := range []string{"scan", "incidents", "investigate", "plan"} {
		if !names[want] {
			t.Fatalf("expected tool %q to be listed, got %+v", want, listResult.Tools)
		}
	}
	for name := range names {
		if strings.Contains(strings.ToLower(name), "exec") || strings.Contains(strings.ToLower(name), "approve") {
			t.Fatalf("no execution/approval tool must ever be listed, found %q", name)
		}
	}
}

func TestToolsCallScanReturnsRealFindings(t *testing.T) {
	resp := run(t, testOptions(t), []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"scan","arguments":{}}}`,
	})
	if len(resp) != 1 {
		t.Fatalf("expected 1 response, got %d", len(resp))
	}
	var result CallResult
	if err := json.Unmarshal(resp[0].Result, &result); err != nil {
		t.Fatal(err)
	}
	if result.IsError {
		t.Fatalf("expected scan to succeed: %+v", result)
	}
	if len(result.Content) != 1 || !strings.Contains(result.Content[0].Text, "findings") {
		t.Fatalf("expected scan content to contain findings: %+v", result.Content)
	}
}

func TestToolsCallUnknownToolIsErrorResultNotMutation(t *testing.T) {
	for _, name := range []string{"execute", "approve", "apply", "remediate"} {
		resp := run(t, testOptions(t), []string{
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + name + `","arguments":{}}}`,
		})
		var result CallResult
		if err := json.Unmarshal(resp[0].Result, &result); err != nil {
			t.Fatal(err)
		}
		if !result.IsError {
			t.Fatalf("tool %q unexpectedly succeeded: %+v", name, result)
		}
	}
}

func TestToolsCallInvestigateHappyPathAndNegatives(t *testing.T) {
	ok := run(t, testOptions(t), []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"investigate","arguments":{"target":"deployment/checkout","maxSteps":1}}}`,
	})
	var okResult CallResult
	if err := json.Unmarshal(ok[0].Result, &okResult); err != nil {
		t.Fatal(err)
	}
	if okResult.IsError {
		t.Fatalf("expected investigate to succeed: %+v", okResult)
	}

	for _, args := range []string{
		`{"target":"deployment/checkout","maxSteps":3}`,
		`{"target":"checkout"}`,
		`{"maxSteps":1}`,
		`{"target":"deployment/does-not-exist","maxSteps":1}`,
	} {
		resp := run(t, testOptions(t), []string{
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"investigate","arguments":` + args + `}}`,
		})
		var result CallResult
		if err := json.Unmarshal(resp[0].Result, &result); err != nil {
			t.Fatal(err)
		}
		if !result.IsError {
			t.Fatalf("args %s: expected a tool error result, got %+v", args, result)
		}
	}
}

func TestToolsCallInvestigateAdaptiveModeAddsRankedHypothesesAndBlastRadius(t *testing.T) {
	resp := run(t, testOptions(t), []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"investigate","arguments":{"target":"deployment/checkout","maxSteps":2,"adaptive":true}}}`,
	})
	var result CallResult
	if err := json.Unmarshal(resp[0].Result, &result); err != nil {
		t.Fatal(err)
	}
	if result.IsError {
		t.Fatalf("expected adaptive investigate to succeed: %+v", result)
	}
	var report domain.Report
	if err := json.Unmarshal([]byte(result.Content[0].Text), &report); err != nil {
		t.Fatal(err)
	}
	if report.Investigation == nil || report.Investigation.BlastRadius == nil {
		t.Fatalf("expected adaptive-only BlastRadius set, got %+v", report.Investigation)
	}
}

func TestToolsCallInvestigateWithoutAdaptiveNeverSetsBlastRadius(t *testing.T) {
	resp := run(t, testOptions(t), []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"investigate","arguments":{"target":"deployment/checkout","maxSteps":2}}}`,
	})
	var result CallResult
	if err := json.Unmarshal(resp[0].Result, &result); err != nil {
		t.Fatal(err)
	}
	var report domain.Report
	if err := json.Unmarshal([]byte(result.Content[0].Text), &report); err != nil {
		t.Fatal(err)
	}
	if report.Investigation == nil || report.Investigation.BlastRadius != nil {
		t.Fatalf("expected no BlastRadius without adaptive:true, got %+v", report.Investigation)
	}
}

type fakeAdvisor struct {
	calls int
	value string
}

func (f *fakeAdvisor) Choose(context.Context, string, []string) (string, error) {
	f.calls++
	return f.value, nil
}

// TestInvestigateConsultsConfiguredAdvisor covers exposing the advisor
// over MCP too: an Options.Advisor configured by the server's own
// operator (never by the tool call) must actually be consulted, the
// same way internal/localapi's own equivalent Advisor wiring already is.
func TestInvestigateConsultsConfiguredAdvisor(t *testing.T) {
	advisor := &fakeAdvisor{value: "A"}
	o := testOptions(t)
	o.Advisor = advisor
	resp := run(t, o, []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"investigate","arguments":{"target":"pod/crash","maxSteps":2}}}`,
	})
	var result CallResult
	if err := json.Unmarshal(resp[0].Result, &result); err != nil {
		t.Fatal(err)
	}
	if result.IsError {
		t.Fatalf("expected investigate to succeed: %+v", result)
	}
	var report domain.Report
	if err := json.Unmarshal([]byte(result.Content[0].Text), &report); err != nil {
		t.Fatal(err)
	}
	if report.Investigation.Mode != "choice" || report.Investigation.DecisionSource != "local-model-advisory" || advisor.calls != 1 {
		t.Fatalf("expected the configured Advisor to actually be consulted, got %+v calls=%d", report.Investigation, advisor.calls)
	}
}

// TestInvestigateAdaptiveWithConfiguredExternalProbesFoldsThemIntoTheResponse
// covers exposing external probes over MCP too, mirroring
// internal/localapi's TestAdaptiveWithConfiguredExternalProbesFoldsThemIntoTheResponse.
func TestInvestigateAdaptiveWithConfiguredExternalProbesFoldsThemIntoTheResponse(t *testing.T) {
	lokiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"streams","result":[{"stream":{"namespace":"demo"},"values":[["1700000000000000000","boom"]]}]}}`))
	}))
	defer lokiSrv.Close()
	lokiClient, err := loki.New(lokiSrv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	o := testOptions(t)
	o.LokiClient = lokiClient
	resp := run(t, o, []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"investigate","arguments":{"target":"deployment/checkout","maxSteps":2,"adaptive":true}}}`,
	})
	var result CallResult
	if err := json.Unmarshal(resp[0].Result, &result); err != nil {
		t.Fatal(err)
	}
	if result.IsError {
		t.Fatalf("expected investigate to succeed: %+v", result)
	}
	var report domain.Report
	if err := json.Unmarshal([]byte(result.Content[0].Text), &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Investigation.ExternalProbes) != 1 || report.Investigation.ExternalProbes[0].Probe != "logs" {
		t.Fatalf("expected the configured Loki probe folded into the response, got %+v", report.Investigation)
	}
}

// TestInvestigateAdaptiveWithConfiguredIncidentStoreDisclosesPriorKnowledgeField
// covers exposing operational incident memory over MCP too, mirroring
// internal/localapi's TestAdaptiveWithConfiguredIncidentStoreDisclosesPriorKnowledgeField.
func TestInvestigateAdaptiveWithConfiguredIncidentStoreDisclosesPriorKnowledgeField(t *testing.T) {
	store, err := incidentstore.Open(filepath.Join(t.TempDir(), "incidents.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	o := testOptions(t)
	o.IncidentStore = store
	o.MaxPriorIncidentAge = time.Hour
	o.ConcurrentIncidentWindow = time.Hour
	resp := run(t, o, []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"investigate","arguments":{"target":"deployment/checkout","maxSteps":2,"adaptive":true}}}`,
	})
	var result CallResult
	if err := json.Unmarshal(resp[0].Result, &result); err != nil {
		t.Fatal(err)
	}
	if result.IsError {
		t.Fatalf("expected investigate to succeed: %+v", result)
	}
	var report domain.Report
	if err := json.Unmarshal([]byte(result.Content[0].Text), &report); err != nil {
		t.Fatal(err)
	}
	if report.Investigation.PriorKnowledge != nil {
		t.Fatalf("expected no prior knowledge for a never-before-seen fingerprint in a fresh store, got %+v", report.Investigation.PriorKnowledge)
	}
}

// TestInvestigateWithoutOperatorConfigurationNeverConsultsAdvisorOrProbes
// confirms leaving every new Options field unset (testOptions' own default)
// preserves the exact prior always-deterministic, never-probing behavior.
func TestInvestigateWithoutOperatorConfigurationNeverConsultsAdvisorOrProbes(t *testing.T) {
	resp := run(t, testOptions(t), []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"investigate","arguments":{"target":"deployment/checkout","maxSteps":2,"adaptive":true}}}`,
	})
	var result CallResult
	if err := json.Unmarshal(resp[0].Result, &result); err != nil {
		t.Fatal(err)
	}
	var report domain.Report
	if err := json.Unmarshal([]byte(result.Content[0].Text), &report); err != nil {
		t.Fatal(err)
	}
	if report.Investigation.Mode != "off" || report.Investigation.DecisionSource != "deterministic" {
		t.Fatalf("expected a deterministic-only investigation with no Advisor configured, got %+v", report.Investigation)
	}
	if report.Investigation.ExternalProbes != nil || report.Investigation.PriorKnowledge != nil {
		t.Fatalf("expected no external probes or prior knowledge with nothing configured at startup, got %+v", report.Investigation)
	}
}

func TestToolsCallPlanHappyPathAndNegatives(t *testing.T) {
	ok := run(t, testOptions(t), []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"plan","arguments":{"target":"deployment/checkout","replicas":3}}}`,
	})
	var okResult CallResult
	if err := json.Unmarshal(ok[0].Result, &okResult); err != nil {
		t.Fatal(err)
	}
	if okResult.IsError {
		t.Fatalf("expected plan to succeed: %+v", okResult)
	}
	if !strings.Contains(okResult.Content[0].Text, `"execution":"not-authorized"`) {
		t.Fatalf("plan output must declare execution not-authorized: %s", okResult.Content[0].Text)
	}

	for _, args := range []string{
		`{"target":"deployment/checkout","replicas":1}`,
		`{"target":"deployment/checkout","replicas":11}`,
		`{"target":"pod/checkout","replicas":3}`,
	} {
		resp := run(t, testOptions(t), []string{
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"plan","arguments":` + args + `}}`,
		})
		var result CallResult
		if err := json.Unmarshal(resp[0].Result, &result); err != nil {
			t.Fatal(err)
		}
		if !result.IsError {
			t.Fatalf("args %s: expected a tool error result, got %+v", args, result)
		}
	}
}

// checkoutRef resolves the same fixture Deployment used by the investigate
// and plan tests above to its persisted-graph node identity, so graph tests
// below save/query under the exact ID production code would compute.
func checkoutRef(t *testing.T) domain.ResourceRef {
	t.Helper()
	r := analyzers.Analyze(freshBundle(t))
	_, ref, err := scope(r, "deployment/checkout")
	if err != nil {
		t.Fatal(err)
	}
	return ref
}

func TestToolsCallQueryIncidentGraphRequiresIncidentStore(t *testing.T) {
	resp := run(t, testOptions(t), []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query_incident_graph","arguments":{"target":"deployment/checkout"}}}`,
	})
	var result CallResult
	if err := json.Unmarshal(resp[0].Result, &result); err != nil {
		t.Fatal(err)
	}
	if !result.IsError || !strings.Contains(result.Content[0].Text, "--incidents-db") {
		t.Fatalf("expected an --incidents-db configuration error, got %+v", result)
	}
}

func TestToolsCallQueryIncidentGraphHappyPath(t *testing.T) {
	store, err := incidentstore.Open(filepath.Join(t.TempDir(), "incidents.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	now := time.Now().UTC()
	checkout := checkoutRef(t)
	checkoutNode := domain.Node{ID: checkout.Key(), Resource: checkout, Observed: true}
	neighborRef := domain.ResourceRef{Cluster: checkout.Cluster, APIVersion: "v1", Kind: "Service", Namespace: checkout.Namespace, Name: "checkout-svc"}
	neighborNode := domain.Node{ID: neighborRef.Key(), Resource: neighborRef, Observed: true}
	g := domain.Graph{
		Nodes: []domain.Node{checkoutNode, neighborNode},
		Edges: []domain.Edge{{From: checkoutNode.ID, To: neighborNode.ID, Relation: "routes-to", Confidence: "observed", ObservedAt: now}},
	}
	if err := store.SaveKnowledgeGraph(ctx, checkout.Cluster, checkout.Namespace, g, now); err != nil {
		t.Fatal(err)
	}

	o := testOptions(t)
	o.IncidentStore = store
	resp := run(t, o, []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query_incident_graph","arguments":{"target":"deployment/checkout"}}}`,
	})
	var result CallResult
	if err := json.Unmarshal(resp[0].Result, &result); err != nil {
		t.Fatal(err)
	}
	if result.IsError {
		t.Fatalf("expected query_incident_graph to succeed: %+v", result)
	}
	var got domain.Graph
	if err := json.Unmarshal([]byte(result.Content[0].Text), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Nodes) != 2 || len(got.Edges) != 1 {
		t.Fatalf("expected the saved checkout/service neighborhood, got %+v", got)
	}
	foundNeighbor := false
	for _, n := range got.Nodes {
		if n.Resource.Name == "checkout-svc" {
			foundNeighbor = true
		}
	}
	if !foundNeighbor {
		t.Fatalf("expected the checkout-svc neighbor in the returned subgraph, got %+v", got.Nodes)
	}
}

func TestToolsCallQueryIncidentGraphNegatives(t *testing.T) {
	store, err := incidentstore.Open(filepath.Join(t.TempDir(), "incidents.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	o := testOptions(t)
	o.IncidentStore = store
	for _, args := range []string{
		`{"target":"pod/checkout"}`,
		`{"target":"deployment/does-not-exist"}`,
		`{"target":"deployment/checkout","maxDepth":0}`,
		`{"target":"deployment/checkout","maxDepth":4}`,
		`{"target":"deployment/checkout","limit":0}`,
		`{"target":"deployment/checkout","limit":401}`,
	} {
		resp := run(t, o, []string{
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query_incident_graph","arguments":` + args + `}}`,
		})
		var result CallResult
		if err := json.Unmarshal(resp[0].Result, &result); err != nil {
			t.Fatal(err)
		}
		if !result.IsError {
			t.Fatalf("args %s: expected a tool error result, got %+v", args, result)
		}
	}
}

func TestUnknownMethodReturnsProtocolError(t *testing.T) {
	resp := run(t, testOptions(t), []string{`{"jsonrpc":"2.0","id":1,"method":"not/a/method"}`})
	if resp[0].Error == nil || resp[0].Error.Code != -32601 {
		t.Fatalf("expected a method-not-found error, got %+v", resp[0])
	}
}

func TestMalformedJSONReturnsParseError(t *testing.T) {
	resp := run(t, testOptions(t), []string{`not even json`})
	if resp[0].Error == nil || resp[0].Error.Code != -32700 {
		t.Fatalf("expected a parse error, got %+v", resp[0])
	}
}

func TestNotificationProducesNoResponse(t *testing.T) {
	resp := run(t, testOptions(t), []string{
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
	})
	if len(resp) != 1 {
		t.Fatalf("expected exactly 1 response (the notification must produce none), got %d: %+v", len(resp), resp)
	}
}

func TestWrongJSONRPCVersionIsRejected(t *testing.T) {
	resp := run(t, testOptions(t), []string{`{"jsonrpc":"1.0","id":1,"method":"tools/list"}`})
	if resp[0].Error == nil || resp[0].Error.Code != -32600 {
		t.Fatalf("expected an invalid-request error, got %+v", resp[0])
	}
}

func TestServeRejectsInvalidConfiguration(t *testing.T) {
	bad := Options{Version: "test", Timeout: 0, Collect: func(context.Context) (domain.Bundle, error) { return domain.Bundle{}, nil }}
	if err := Serve(context.Background(), strings.NewReader(""), &bytes.Buffer{}, bad); err == nil {
		t.Fatal("expected invalid timeout to be rejected")
	}
}
