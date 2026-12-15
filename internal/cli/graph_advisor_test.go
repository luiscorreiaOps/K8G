package cli

import (
	"context"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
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
