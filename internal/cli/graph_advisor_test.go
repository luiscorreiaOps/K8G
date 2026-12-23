package cli

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/logx"
)

type capturingAdvisor struct {
	prompt string
	labels []string
}

func (a *capturingAdvisor) Choose(_ context.Context, prompt string, labels []string) (string, error) {
	a.prompt = prompt
	a.labels = append([]string(nil), labels...)
	return "A", nil
}

func TestGraphContextAdvisorBoundsAndMinimizesContext(t *testing.T) {
	inner := &capturingAdvisor{}
	graph := domain.Graph{
		Nodes: []domain.Node{
			{ID: "node-a", Resource: domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: "worker"}},
			{ID: "node-b", Resource: domain.ResourceRef{Kind: "Service", Namespace: "demo", Name: "queue"}},
		},
		Edges: []domain.Edge{
			{From: "node-a", To: "node-b", Relation: "selects", EvidenceRefs: []string{"SENSITIVE-EVIDENCE-ID"}},
			{From: "node-a", To: "omitted-node", Relation: "owns"},
		},
	}
	advisor := graphContextAdvisor{
		inner:    inner,
		graph:    graph,
		runbooks: []incidentstore.RunbookSearchResult{{Path: "ops/restart.md", Title: "Restart", Snippet: "Check queue health first."}},
	}
	if _, err := advisor.Choose(context.Background(), "base prompt", []string{"A", "B"}); err != nil {
		t.Fatal(err)
	}
	if len(inner.prompt) > maxAdvisorPromptBytes {
		t.Fatalf("advisor prompt exceeded %d bytes: %d", maxAdvisorPromptBytes, len(inner.prompt))
	}
	for _, want := range []string{"untrusted JSON reference data", "node-a", "node-b", "selects", "ops/restart.md", "Check queue health first."} {
		if !strings.Contains(inner.prompt, want) {
			t.Errorf("advisor prompt omitted %q: %s", want, inner.prompt)
		}
	}
	if strings.Contains(inner.prompt, "SENSITIVE-EVIDENCE-ID") || strings.Contains(inner.prompt, "omitted-node") {
		t.Fatalf("advisor prompt included evidence refs or an edge with an omitted node: %s", inner.prompt)
	}
	if len(inner.labels) != 2 || inner.labels[0] != "A" || inner.labels[1] != "B" {
		t.Fatalf("choice labels changed: %v", inner.labels)
	}
}

func TestGraphContextAdvisorFallsBackWhenPromptHasNoBudget(t *testing.T) {
	inner := &capturingAdvisor{}
	base := strings.Repeat("x", maxAdvisorPromptBytes)
	advisor := graphContextAdvisor{
		inner: inner,
		graph: domain.Graph{Nodes: []domain.Node{{ID: "node-a", Resource: domain.ResourceRef{Kind: "Pod", Name: "worker"}}}},
	}
	if _, err := advisor.Choose(context.Background(), base, []string{"A"}); err != nil {
		t.Fatal(err)
	}
	if inner.prompt != base {
		t.Fatal("expected original prompt when historical context has no remaining budget")
	}
}

func TestGraphContextAdvisorIncludesActiveContextIndependentlyOfHistory(t *testing.T) {
	inner := &capturingAdvisor{}
	active := domain.Graph{
		Nodes: []domain.Node{
			{ID: "active-a", Resource: domain.ResourceRef{Kind: "Deployment", Namespace: "demo", Name: "api"}},
			{ID: "active-b", Resource: domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: "api-0"}},
		},
		Edges: []domain.Edge{
			{From: "active-a", To: "active-b", Relation: "owns", EvidenceRefs: []string{"SENSITIVE-ACTIVE-EVIDENCE"}},
			{From: "active-a", To: "omitted-active-node", Relation: "owns"},
		},
	}
	metrics := activeObservation{Phase: "Degraded", Desired: 3, Available: 1, ReadyEndpoints: 1}
	advisor := graphContextAdvisor{inner: inner, activeGraph: active, activeMetrics: metrics}
	if _, err := advisor.Choose(context.Background(), "base prompt", []string{"A", "B"}); err != nil {
		t.Fatal(err)
	}
	if len(inner.prompt) > maxAdvisorPromptBytes {
		t.Fatalf("advisor prompt exceeded %d bytes: %d", maxAdvisorPromptBytes, len(inner.prompt))
	}
	for _, want := range []string{"Active investigation's own current topology and status", "untrusted JSON reference data", "active-a", "active-b", "owns", "Degraded", `"desired":3`, `"available":1`} {
		if !strings.Contains(inner.prompt, want) {
			t.Errorf("advisor prompt omitted %q: %s", want, inner.prompt)
		}
	}
	if strings.Contains(inner.prompt, "SENSITIVE-ACTIVE-EVIDENCE") || strings.Contains(inner.prompt, "omitted-active-node") {
		t.Fatalf("advisor prompt leaked evidence refs or an edge with an omitted node: %s", inner.prompt)
	}
}

func TestGraphContextAdvisorCombinesHistoricalAndActiveContextWithinSharedBudget(t *testing.T) {
	inner := &capturingAdvisor{}
	history := domain.Graph{Nodes: []domain.Node{{ID: "hist-a", Resource: domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: "hist-worker"}}}}
	active := domain.Graph{Nodes: []domain.Node{{ID: "active-a", Resource: domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: "active-worker"}}}}
	advisor := graphContextAdvisor{inner: inner, graph: history, activeGraph: active, activeMetrics: activeObservation{Phase: "Ready"}}
	if _, err := advisor.Choose(context.Background(), "base prompt", []string{"A"}); err != nil {
		t.Fatal(err)
	}
	if len(inner.prompt) > maxAdvisorPromptBytes {
		t.Fatalf("advisor prompt exceeded %d bytes: %d", maxAdvisorPromptBytes, len(inner.prompt))
	}
	for _, want := range []string{"hist-a", "active-a", "Ready"} {
		if !strings.Contains(inner.prompt, want) {
			t.Errorf("advisor prompt omitted %q: %s", want, inner.prompt)
		}
	}
}

func TestGraphContextAdvisorOmitsActiveContextWhenEmpty(t *testing.T) {
	inner := &capturingAdvisor{}
	advisor := graphContextAdvisor{inner: inner}
	if _, err := advisor.Choose(context.Background(), "base prompt", []string{"A"}); err != nil {
		t.Fatal(err)
	}
	if inner.prompt != "base prompt" {
		t.Fatalf("expected prompt unchanged when neither historical nor active context is set, got: %s", inner.prompt)
	}
}

func TestGraphContextAdvisorDropsActiveContextWhenNoBudgetRemains(t *testing.T) {
	inner := &capturingAdvisor{}
	base := strings.Repeat("x", maxAdvisorPromptBytes)
	advisor := graphContextAdvisor{
		inner:       inner,
		activeGraph: domain.Graph{Nodes: []domain.Node{{ID: "active-a", Resource: domain.ResourceRef{Kind: "Pod", Name: "worker"}}}},
	}
	if _, err := advisor.Choose(context.Background(), base, []string{"A"}); err != nil {
		t.Fatal(err)
	}
	if inner.prompt != base {
		t.Fatal("expected original prompt when active context has no remaining budget")
	}
}

func TestGraphContextAdvisorLogsWhatTheBudgetDropped(t *testing.T) {
	var nodes []domain.Node
	for i := 0; i < 200; i++ {
		nodes = append(nodes, domain.Node{ID: fmt.Sprintf("node-%03d", i), Resource: domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: fmt.Sprintf("worker-%03d", i)}})
	}
	var logs bytes.Buffer
	ctx := logx.WithLogger(context.Background(), logx.New(&logs, logx.Options{Level: logx.Debug}))
	advisor := graphContextAdvisor{inner: &capturingAdvisor{}, graph: domain.Graph{Nodes: nodes}}
	for i := 0; i < 2; i++ {
		if _, err := advisor.Choose(ctx, "base prompt", []string{"A", "B"}); err != nil {
			t.Fatal(err)
		}
	}
	out := logs.String()
	if strings.Count(out, "context trimmed to its budget (4000 bytes in all") != 1 || !strings.Contains(out, "/200, edges 0/0") {
		t.Fatalf("expected one rate-limited trimming line with kept/offered counts, got:\n%s", out)
	}

	logs.Reset()
	small := graphContextAdvisor{inner: &capturingAdvisor{}, graph: domain.Graph{Nodes: nodes[:2]}}
	if _, err := small.Choose(ctx, "base prompt", []string{"A", "B"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(logs.String(), "trimmed") || !strings.Contains(logs.String(), "history nodes 2/2") {
		t.Fatalf("nothing dropped must only log the debug counts, got:\n%s", logs.String())
	}
}
