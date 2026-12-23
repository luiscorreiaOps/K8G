package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/knowledge"
	"github.com/luiscorreiaOps/K8G/internal/llm/local"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/planner"
)

const maxAdvisorHistoryNodes = 64
const maxAdvisorHistoryEdges = 128
const maxAdvisorContextBytes = 2048
const maxAdvisorActiveContextBytes = 1024
const maxAdvisorPromptBytes = 4000

// activeObservation is a bounded numeric/status-only snapshot of the
// current target's Observation; it never carries evidence refs, labels,
// annotations or container command lines.
type activeObservation struct {
	Phase              string `json:"phase,omitempty"`
	Node               string `json:"node,omitempty"`
	Desired            int64  `json:"desired,omitempty"`
	Available          int64  `json:"available,omitempty"`
	CreatedReplicas    int64  `json:"createdReplicas,omitempty"`
	ReadyEndpoints     int    `json:"readyEndpoints,omitempty"`
	Generation         int64  `json:"generation,omitempty"`
	ObservedGeneration int64  `json:"observedGeneration,omitempty"`
}

func (a activeObservation) empty() bool {
	return a == activeObservation{}
}

// graphContextAdvisor adds labeled JSON reference blocks to the choice
// prompt:
//
//   - a historical topology/runbook excerpt from the incidents database
//     (graph/runbooks), opt-in via --db/--runbooks-path, plus similar past
//     incidents (identities, rule IDs, severity, lifecycle, remediation
//     outcomes and, see promptIncidents, the operator's unverified note)
//     when --embedding-model retrieval is active;
//   - the current target's topology neighborhood and activeObservation
//     snapshot (activeGraph/activeMetrics), opt-in via --active-context.
//
// Both omit evidence refs, labels, annotations and other free text: only
// resource identities, relations and the fixed activeObservation fields,
// with one exception, an operator's own sanitized note on a similar
// incident, which stays inside the untrusted-data block and goes through
// the egress guard like the rest. An empty section adds nothing to the
// prompt.
type graphContextAdvisor struct {
	inner         planner.Advisor
	graph         domain.Graph
	runbooks      []incidentstore.RunbookSearchResult
	incidents     []similarIncident
	activeGraph   domain.Graph
	activeMetrics activeObservation
	// guard is set for a hosted provider: context about denied namespaces
	// is dropped and every name is registered for pseudonymization.
	guard *local.EgressGuard
}

// withoutDenied drops nodes (and their edges) in namespaces the egress
// policy denies and registers the remaining names.
func withoutDenied(g *local.EgressGuard, graph domain.Graph) domain.Graph {
	out := domain.Graph{}
	kept := map[string]bool{}
	for _, n := range graph.Nodes {
		if deniedRef(g, n.Resource) {
			continue
		}
		registerRef(g, n.Resource)
		kept[n.ID] = true
		out.Nodes = append(out.Nodes, n)
	}
	for _, e := range graph.Edges {
		if kept[e.From] && kept[e.To] {
			out.Edges = append(out.Edges, e)
		}
	}
	return out
}

func (a graphContextAdvisor) Choose(ctx context.Context, prompt string, labels []string) (string, error) {
	if a.guard != nil {
		a.graph = withoutDenied(a.guard, a.graph)
		a.activeGraph = withoutDenied(a.guard, a.activeGraph)
		var incidents []similarIncident
		for _, inc := range a.incidents {
			parts := strings.SplitN(inc.Resource, "/", 3)
			if len(parts) == 3 {
				if a.guard.NamespaceDenied(parts[1]) {
					continue
				}
				a.guard.RegisterNamespaces(parts[1])
				a.guard.RegisterNames(parts[2])
			}
			incidents = append(incidents, inc)
		}
		a.incidents = incidents
		a.guard.RegisterNames(a.activeMetrics.Node)
	}
	base := len(prompt)
	var kept contextKept
	prompt = appendHistoricalContext(prompt, a.graph, a.runbooks, promptIncidents(a.incidents), &kept)
	historical := len(prompt) - base
	prompt = appendActiveContext(prompt, a.activeGraph, a.activeMetrics, &kept)
	log := logx.From(ctx).Named("advisor")
	log.Debugf("model prompt %d bytes: base %d, historical context %d, active context %d; kept %s", len(prompt), base, historical, len(prompt)-base-historical, kept)
	if kept.dropped() {
		log.InfoEvery("context-trimmed", "model prompt context trimmed to its budget (%d bytes in all, %d historical, %d active): kept %s", maxAdvisorPromptBytes, maxAdvisorContextBytes, maxAdvisorActiveContextBytes, kept)
	}
	return a.inner.Choose(ctx, prompt, labels)
}

// promptIncidents returns incidents as the prompt carries them: an
// operator note keeps its text, the day it was recorded and its
// unverified mark, but not the actor, an identity the model does not need.
func promptIncidents(incidents []similarIncident) []similarIncident {
	out := make([]similarIncident, len(incidents))
	for i, inc := range incidents {
		if n := inc.OperatorNote; n != nil {
			inc.OperatorNote = &domain.OperatorNote{Text: n.Text, RecordedAt: n.RecordedAt.UTC().Truncate(24 * time.Hour), Unverified: true}
		}
		out[i] = inc
	}
	return out
}

// contextKept counts, per category, what the prompt context kept out of
// what was offered, so trimming to the prompt budget is visible in logs.
type contextKept struct {
	nodes, edges, runbooks, incidents, activeNodes, activeEdges [2]int
}

// internalEdges counts g's edges between two of its nodes: the edges the
// context could carry if every node fit.
func internalEdges(g domain.Graph) int {
	ids := make(map[string]bool, len(g.Nodes))
	for _, n := range g.Nodes {
		ids[n.ID] = true
	}
	n := 0
	for _, e := range g.Edges {
		if ids[e.From] && ids[e.To] {
			n++
		}
	}
	return n
}

func (k contextKept) dropped() bool {
	for _, c := range [][2]int{k.nodes, k.edges, k.runbooks, k.incidents, k.activeNodes, k.activeEdges} {
		if c[0] < c[1] {
			return true
		}
	}
	return false
}

func (k contextKept) String() string {
	return fmt.Sprintf("history nodes %d/%d, edges %d/%d, runbook passages %d/%d, similar incidents %d/%d; active nodes %d/%d, edges %d/%d",
		k.nodes[0], k.nodes[1], k.edges[0], k.edges[1], k.runbooks[0], k.runbooks[1], k.incidents[0], k.incidents[1], k.activeNodes[0], k.activeNodes[1], k.activeEdges[0], k.activeEdges[1])
}

// appendHistoricalContext appends the historical topology/runbook excerpt
// described on graphContextAdvisor, truncating node-by-node/edge-by-edge/
// runbook-by-runbook to stay within the shared maxAdvisorPromptBytes budget.
// kept, when set, receives the kept/offered counts.
func appendHistoricalContext(prompt string, g domain.Graph, runbooks []incidentstore.RunbookSearchResult, incidents []similarIncident, kept *contextKept) string {
	type node struct {
		ID        string `json:"id"`
		Kind      string `json:"kind"`
		Namespace string `json:"namespace,omitempty"`
		Name      string `json:"name"`
	}
	type edge struct {
		From     string `json:"from"`
		To       string `json:"to"`
		Relation string `json:"relation"`
	}
	type runbook struct {
		Path    string `json:"path"`
		Title   string `json:"title"`
		Snippet string `json:"snippet"`
	}
	contextGraph := struct {
		Nodes            []node            `json:"nodes,omitempty"`
		Edges            []edge            `json:"edges,omitempty"`
		Runbooks         []runbook         `json:"runbooks,omitempty"`
		SimilarIncidents []similarIncident `json:"similarIncidents,omitempty"`
	}{Nodes: make([]node, 0, min(len(g.Nodes), maxAdvisorHistoryNodes)), Edges: make([]edge, 0, min(len(g.Edges), maxAdvisorHistoryEdges))}
	prefix := knowledge.HistoricalContextHeader
	budget := min(maxAdvisorContextBytes, maxAdvisorPromptBytes-len(prompt)-len(prefix)-32)
	if kept != nil {
		kept.nodes[1], kept.edges[1], kept.runbooks[1], kept.incidents[1] = len(g.Nodes), internalEdges(g), len(runbooks), len(incidents)
		defer func() {
			kept.nodes[0], kept.edges[0], kept.runbooks[0], kept.incidents[0] = len(contextGraph.Nodes), len(contextGraph.Edges), len(contextGraph.Runbooks), len(contextGraph.SimilarIncidents)
		}()
	}
	if budget <= 0 {
		return prompt
	}
	encoded, err := json.Marshal(contextGraph)
	if err != nil {
		return prompt
	}
	for _, n := range g.Nodes {
		if len(contextGraph.Nodes) == maxAdvisorHistoryNodes {
			break
		}
		contextGraph.Nodes = append(contextGraph.Nodes, node{ID: n.ID, Kind: n.Resource.Kind, Namespace: n.Resource.Namespace, Name: n.Resource.Name})
		candidate, _ := json.Marshal(contextGraph)
		if len(candidate) > budget {
			contextGraph.Nodes = contextGraph.Nodes[:len(contextGraph.Nodes)-1]
			break
		}
		encoded = candidate
	}
	nodeIDs := make(map[string]bool, len(contextGraph.Nodes))
	for _, n := range contextGraph.Nodes {
		nodeIDs[n.ID] = true
	}
	for _, e := range g.Edges {
		if len(contextGraph.Edges) == maxAdvisorHistoryEdges {
			break
		}
		if !nodeIDs[e.From] || !nodeIDs[e.To] {
			continue
		}
		contextGraph.Edges = append(contextGraph.Edges, edge{From: e.From, To: e.To, Relation: e.Relation})
		candidate, _ := json.Marshal(contextGraph)
		if len(candidate) > budget {
			contextGraph.Edges = contextGraph.Edges[:len(contextGraph.Edges)-1]
			break
		}
		encoded = candidate
	}
	for _, d := range runbooks {
		if len(contextGraph.Runbooks) == 5 {
			break
		}
		contextGraph.Runbooks = append(contextGraph.Runbooks, runbook{Path: d.Path, Title: d.Title, Snippet: d.Snippet})
		candidate, _ := json.Marshal(contextGraph)
		if len(candidate) > budget {
			contextGraph.Runbooks = contextGraph.Runbooks[:len(contextGraph.Runbooks)-1]
			break
		}
		encoded = candidate
	}
	for _, inc := range incidents {
		if len(contextGraph.SimilarIncidents) == maxSimilarIncidents {
			break
		}
		contextGraph.SimilarIncidents = append(contextGraph.SimilarIncidents, inc)
		candidate, _ := json.Marshal(contextGraph)
		if len(candidate) > budget {
			contextGraph.SimilarIncidents = contextGraph.SimilarIncidents[:len(contextGraph.SimilarIncidents)-1]
			break
		}
		encoded = candidate
	}
	if len(contextGraph.Nodes) == 0 && len(contextGraph.Edges) == 0 && len(contextGraph.Runbooks) == 0 && len(contextGraph.SimilarIncidents) == 0 {
		return prompt
	}
	return prompt + prefix + string(encoded)
}

// appendActiveContext appends the current topology neighborhood and the
// activeObservation snapshot, sharing the maxAdvisorPromptBytes budget
// with appendHistoricalContext and truncating the same way. The snapshot
// is fixed-size and included whole or not at all.
func appendActiveContext(prompt string, g domain.Graph, metrics activeObservation, kept *contextKept) string {
	type node struct {
		ID        string `json:"id"`
		Kind      string `json:"kind"`
		Namespace string `json:"namespace,omitempty"`
		Name      string `json:"name"`
	}
	type edge struct {
		From     string `json:"from"`
		To       string `json:"to"`
		Relation string `json:"relation"`
	}
	contextActive := struct {
		Topology struct {
			Nodes []node `json:"nodes,omitempty"`
			Edges []edge `json:"edges,omitempty"`
		} `json:"topology,omitempty"`
		Metrics *activeObservation `json:"metrics,omitempty"`
	}{}
	contextActive.Topology.Nodes = make([]node, 0, min(len(g.Nodes), maxAdvisorHistoryNodes))
	contextActive.Topology.Edges = make([]edge, 0, min(len(g.Edges), maxAdvisorHistoryEdges))
	prefix := knowledge.ActiveContextHeader
	budget := min(maxAdvisorActiveContextBytes, maxAdvisorPromptBytes-len(prompt)-len(prefix)-32)
	if kept != nil {
		kept.activeNodes[1], kept.activeEdges[1] = len(g.Nodes), internalEdges(g)
		defer func() {
			kept.activeNodes[0], kept.activeEdges[0] = len(contextActive.Topology.Nodes), len(contextActive.Topology.Edges)
		}()
	}
	if budget <= 0 {
		return prompt
	}
	if !metrics.empty() {
		contextActive.Metrics = &metrics
		if candidate, err := json.Marshal(contextActive); err != nil || len(candidate) > budget {
			contextActive.Metrics = nil
		}
	}
	encoded, err := json.Marshal(contextActive)
	if err != nil {
		return prompt
	}
	for _, n := range g.Nodes {
		if len(contextActive.Topology.Nodes) == maxAdvisorHistoryNodes {
			break
		}
		contextActive.Topology.Nodes = append(contextActive.Topology.Nodes, node{ID: n.ID, Kind: n.Resource.Kind, Namespace: n.Resource.Namespace, Name: n.Resource.Name})
		candidate, _ := json.Marshal(contextActive)
		if len(candidate) > budget {
			contextActive.Topology.Nodes = contextActive.Topology.Nodes[:len(contextActive.Topology.Nodes)-1]
			break
		}
		encoded = candidate
	}
	nodeIDs := make(map[string]bool, len(contextActive.Topology.Nodes))
	for _, n := range contextActive.Topology.Nodes {
		nodeIDs[n.ID] = true
	}
	for _, e := range g.Edges {
		if len(contextActive.Topology.Edges) == maxAdvisorHistoryEdges {
			break
		}
		if !nodeIDs[e.From] || !nodeIDs[e.To] {
			continue
		}
		contextActive.Topology.Edges = append(contextActive.Topology.Edges, edge{From: e.From, To: e.To, Relation: e.Relation})
		candidate, _ := json.Marshal(contextActive)
		if len(candidate) > budget {
			contextActive.Topology.Edges = contextActive.Topology.Edges[:len(contextActive.Topology.Edges)-1]
			break
		}
		encoded = candidate
	}
	if len(contextActive.Topology.Nodes) == 0 && len(contextActive.Topology.Edges) == 0 && contextActive.Metrics == nil {
		return prompt
	}
	return prompt + prefix + string(encoded)
}
