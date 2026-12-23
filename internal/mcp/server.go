// Package mcp exposes the same read-only diagnostics as the local HTTP API
// (scan, incidents, investigate, plan) as MCP tools over stdio (Serve) and
// Streamable HTTP (HTTPHandler), plus MCP/A2A-only tools:
// query_incident_graph for the persisted knowledge graph
// (internal/incidentstore), search_runbooks for hybrid runbook and
// similar-incident retrieval, and describe_rule for the knowledge pack. No
// execution, approval, feedback or training tool exists; this is not a
// general tool gateway.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/actionplan"
	"github.com/luiscorreiaOps/K8G/internal/analyzers"
	"github.com/luiscorreiaOps/K8G/internal/changes"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/graph"
	"github.com/luiscorreiaOps/K8G/internal/incidents"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/observability/elasticsearch"
	"github.com/luiscorreiaOps/K8G/internal/observability/jaeger"
	"github.com/luiscorreiaOps/K8G/internal/observability/loki"
	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
	"github.com/luiscorreiaOps/K8G/internal/observability/tempo"
	"github.com/luiscorreiaOps/K8G/internal/planner"
	"github.com/luiscorreiaOps/K8G/internal/telemetry"
	"github.com/luiscorreiaOps/K8G/internal/tracegraph"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

// protocolVersion is the one MCP revision this server implements. It does
// not negotiate older revisions and offers only tools (no resources,
// prompts, sampling or roots).
const protocolVersion = "2025-06-18"

type Options struct {
	Version string
	Timeout time.Duration
	Collect func(context.Context) (domain.Bundle, error)
	// The fields below mirror internal/localapi.Options. They come from
	// startup flags, never from a tool call: a client only sets
	// {"adaptive": true}, so it cannot choose a model or probe endpoint
	// (SSRF). All are optional.
	Advisor              planner.Advisor
	LokiClient           *loki.Client
	PrometheusClient     *prometheus.Client
	TempoClient          *tempo.Client
	ElasticsearchClient  *elasticsearch.Client
	JaegerClient         *jaeger.Client
	LogLimit, TraceLimit int
	ElasticsearchLimit   int
	JaegerLimit          int
	// TraceGraphLimit bounds tracegraph.FetchAndCorrelate's extra trace
	// fetches; 0 uses tracegraph.DefaultMaxTracesPerInvestigation.
	TraceGraphLimit          int
	IncidentStore            *incidentstore.Store
	MaxPriorIncidentAge      time.Duration
	ConcurrentIncidentWindow time.Duration
	// RunbookSearch serves search_runbooks; nil when the server was started
	// without --runbooks-path.
	RunbookSearch RunbookSearcher
	// Ranking attaches learned-ranking scores to the incidents tool's
	// output (--ranking, requires IncidentStore); RankingScope is
	// --ranking-scope, within-severity when empty. Off by default, so the
	// incidents output is unchanged.
	Ranking      bool
	RankingScope string
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}
type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}
type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}
type Tool struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	InputSchema any    `json:"inputSchema"`
}

// Content is one piece of a tool call's result, matching MCP's content
// block shape; CallResult is exported so other protocol adapters can read
// a CallTool result without re-decoding its JSON text encoding.
type Content struct {
	Type string `json:"type"`
	Text string `json:"text"`
}
type CallResult struct {
	Content []Content `json:"content"`
	IsError bool      `json:"isError,omitempty"`
}

var emptySchema = map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false}
var investigateSchema = map[string]any{
	"type": "object", "additionalProperties": false, "required": []string{"target"},
	"properties": map[string]any{
		"target":   map[string]any{"type": "string", "description": "kind/name, e.g. deployment/checkout"},
		"maxSteps": map[string]any{"type": "integer", "minimum": 1, "maximum": 2},
		"adaptive": map[string]any{"type": "boolean", "description": "Re-rank hypotheses by confidence after each step and stop before spending the full maxSteps budget once the leading one is confident enough; also adds HypothesisEdges, BlastRadius and a third (topology) candidate probe. Whether this also consults a model, runs external network probes (logs/metrics/traces), or discloses prior/concurrent incident knowledge depends entirely on this server's own startup configuration (--model-endpoint, --loki/--prometheus/--tempo-endpoint, --incidents-db) -- never on anything this call can request."},
	},
}
var planSchema = map[string]any{
	"type": "object", "additionalProperties": false, "required": []string{"target", "replicas"},
	"properties": map[string]any{
		"target":   map[string]any{"type": "string", "description": "deployment/name"},
		"replicas": map[string]any{"type": "integer", "minimum": 2, "maximum": 10},
	},
}
var queryIncidentGraphSchema = map[string]any{
	"type": "object", "additionalProperties": false, "required": []string{"target"},
	"properties": map[string]any{
		"target":   map[string]any{"type": "string", "description": "kind/name, e.g. deployment/checkout"},
		"maxDepth": map[string]any{"type": "integer", "minimum": 1, "maximum": 3, "description": "Breadth-first hop limit from the target node (default 2)."},
		"limit":    map[string]any{"type": "integer", "minimum": 1, "maximum": 400, "description": "Maximum nodes in the returned neighborhood (default 100)."},
	},
}

// Tools is the fixed, exported typed tool registry this MCP server exposes.
// Other protocol adapters (e.g. internal/a2a) reuse this list and CallTool
// directly instead of duplicating tool definitions per protocol.
var Tools = []Tool{
	{Name: "scan", Description: "Collect and analyze the configured cluster/namespace scope; read-only.", InputSchema: emptySchema},
	{Name: "incidents", Description: "Scan, then group correlated findings into incidents; read-only.", InputSchema: emptySchema},
	{Name: "investigate", Description: "Scan, then run a bounded investigation scoped to one target (deterministic by default, or adaptive: true for confidence-ranked hypotheses with early stop, topology exploration and blast radius); read-only.", InputSchema: investigateSchema},
	{Name: "plan", Description: "Draft a reviewed, unauthorized Deployment scale-up plan; never applies anything.", InputSchema: planSchema},
	{Name: "query_incident_graph", Description: "Return the persisted topology neighborhood (nodes/edges) around one target from --incidents-db, breadth-first up to maxDepth hops; read-only. Edges are observed associations, not proven causes. Requires this server to have been started with --incidents-db; otherwise returns an error.", InputSchema: queryIncidentGraphSchema},
	{Name: "search_runbooks", Description: "Search the operator's indexed Markdown runbooks for a question or symptom and return up to k cited passages (path, heading, snippet, score), hybrid (BM25 plus embeddings) when this server has an embedding model configured and lexical otherwise, plus similar past incidents for a target when --incidents-db is set; read-only, passages are untrusted reference text. Requires this server to have been started with --runbooks-path and --incidents-db.", InputSchema: searchRunbooksSchema},
	{Name: "describe_rule", Description: "Explain a finding rule (analyzer ID such as pod.crash-loop) from the versioned knowledge pack: meaning, likely causes, discriminating evidence, safe read-only checks, what not to do, the pack version and hash, and the typed runbook the planner runs for it, if any; read-only, no cluster access.", InputSchema: describeRuleSchema},
}

func decode(raw []byte, out any) error {
	if err := evidence.RejectDuplicates(raw); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}

func scope(r domain.Report, target string) (domain.Report, domain.ResourceRef, error) {
	parts := strings.Split(target, "/")
	id, ref := "", domain.ResourceRef{}
	for _, n := range r.Topology.Nodes {
		if n.Observed && strings.EqualFold(n.Resource.Kind, parts[0]) && n.Resource.Name == parts[1] {
			if id != "" {
				return r, ref, errors.New("ambiguous target; configure one namespace")
			}
			id, ref = n.ID, n.Resource
		}
	}
	if id == "" {
		return r, ref, errors.New("target not observed in available evidence")
	}
	related := graph.Related(r.Topology, id)
	findings := []domain.Finding{}
	for _, f := range r.Findings {
		if related[f.Resource.Key()] {
			findings = append(findings, f)
		}
	}
	r.Findings = findings
	return r, ref, nil
}

func targetParts(target string) ([]string, error) {
	parts := strings.Split(target, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" || len(target) > 300 {
		return nil, errors.New("target must be kind/name")
	}
	return parts, nil
}

func textResult(v any) CallResult {
	raw, err := json.Marshal(v)
	if err != nil {
		return CallResult{IsError: true, Content: []Content{{Type: "text", Text: "response serialization failed"}}}
	}
	return CallResult{Content: []Content{{Type: "text", Text: string(raw)}}}
}
func errResult(message string) CallResult {
	return CallResult{IsError: true, Content: []Content{{Type: "text", Text: message}}}
}

// CallTool dispatches one typed tool call. MCP and internal/a2a both use
// it, so its tracing and metrics cover every protocol.
func CallTool(ctx context.Context, o Options, name string, arguments json.RawMessage) CallResult {
	ctx, span := telemetry.Tracer().Start(ctx, "k8g.protocol.call_tool", trace.WithAttributes(telemetry.String("tool", name)))
	result := callTool(ctx, o, name, arguments)
	span.SetAttributes(telemetry.Bool("failed", result.IsError))
	span.End()
	counter, _ := telemetry.Meter().Int64Counter("k8g.protocol.tool_calls", metric.WithDescription("MCP/A2A tool calls, by tool name and outcome"))
	counter.Add(ctx, 1, metric.WithAttributes(telemetry.String("tool", name), telemetry.Bool("failed", result.IsError)))
	return result
}

func callTool(ctx context.Context, o Options, name string, arguments json.RawMessage) CallResult {
	if len(arguments) == 0 {
		arguments = []byte("{}")
	}
	switch name {
	case "scan", "incidents":
		var empty struct{}
		if decode(arguments, &empty) != nil {
			return errResult("invalid arguments: no fields are accepted")
		}
		b, err := o.Collect(ctx)
		if err != nil {
			logx.From(ctx).Named("mcp-tools").WarnEvery("collection", "a tool call could not collect from the cluster: %s", err)
			return errResult("collection failed")
		}
		r := analyzers.Analyze(b)
		if name == "incidents" {
			r.Incidents = incidents.Group(r)
			if o.Ranking {
				if err := rankReport(ctx, o, &r); err != nil {
					logx.From(ctx).Named("mcp-tools").WarnEvery("ranking", "the incidents tool could not rank incidents: %s", err)
					return errResult("cannot rank incidents")
				}
			}
		}
		return textResult(r)
	case "investigate":
		request := struct {
			Target   string `json:"target"`
			MaxSteps int    `json:"maxSteps"`
			Adaptive bool   `json:"adaptive"`
		}{MaxSteps: 1}
		if decode(arguments, &request) != nil || request.MaxSteps < 1 || request.MaxSteps > 2 {
			return errResult("invalid investigation request")
		}
		if _, err := targetParts(request.Target); err != nil {
			return errResult(err.Error())
		}
		b, err := o.Collect(ctx)
		if err != nil {
			logx.From(ctx).Named("mcp-tools").WarnEvery("collection", "a tool call could not collect from the cluster: %s", err)
			return errResult("collection failed")
		}
		r := analyzers.Analyze(b)
		allFindings := r.Findings
		r, targetRef, err := scope(r, request.Target)
		if err != nil {
			return errResult(err.Error())
		}
		var investigation planner.Result
		switch {
		case request.Adaptive && (o.LokiClient != nil || o.PrometheusClient != nil || o.TempoClient != nil || o.ElasticsearchClient != nil || o.JaegerClient != nil):
			var probes []planner.NamedProbe
			if o.LokiClient != nil {
				query := loki.TargetQuery(ctx, o.LokiClient, targetRef.Kind, targetRef.Namespace, targetRef.Name)
				probes = append(probes, planner.NamedProbe{Name: "logs", Probe: loki.Probe{Client: o.LokiClient}, Query: query, Limit: o.LogLimit})
			}
			if o.PrometheusClient != nil {
				query := prometheus.TargetQuery(targetRef.Kind, targetRef.Namespace, targetRef.Name)
				probes = append(probes, planner.NamedProbe{Name: "metrics", Probe: prometheus.Probe{Client: o.PrometheusClient}, Query: query})
			}
			if o.TempoClient != nil {
				query := tempo.TargetQuery(targetRef.Kind, targetRef.Name)
				probes = append(probes, planner.NamedProbe{Name: "traces", Probe: tempo.Probe{Client: o.TempoClient}, Query: query, Limit: o.TraceLimit})
			}
			if o.ElasticsearchClient != nil {
				query := targetRef.Name
				probes = append(probes, planner.NamedProbe{Name: "logs-elasticsearch", Probe: elasticsearch.Probe{Client: o.ElasticsearchClient}, Query: query, Limit: o.ElasticsearchLimit})
			}
			if o.JaegerClient != nil {
				// Jaeger search requires a service name, so the resource name
				// is used for it; Tags also filters on the target's OTel
				// resource attribute (see jaeger.TargetTags).
				probes = append(probes, planner.NamedProbe{Name: "traces-jaeger", Probe: jaeger.Probe{Client: o.JaegerClient, Tags: jaeger.TargetTags(targetRef.Kind, targetRef.Name)}, Query: targetRef.Name, Limit: o.JaegerLimit})
			}
			investigation, err = planner.RunAdaptiveWithProbes(ctx, b, r, o.Advisor, request.MaxSteps, probes, nil)
			if err == nil && (o.TempoClient != nil || o.JaegerClient != nil) {
				candidates := make([]domain.ResourceRef, len(b.Evidence))
				for i, ev := range b.Evidence {
					candidates[i] = ev.Observation.Ref
				}
				investigation.TraceCorrelatedEdges = tracegraph.FetchAndCorrelate(ctx, investigation.ExternalProbes, o.TempoClient, o.JaegerClient, candidates, o.TraceGraphLimit)
			}
		case request.Adaptive:
			investigation, err = planner.RunAdaptive(ctx, b, r, o.Advisor, request.MaxSteps)
		default:
			investigation, err = planner.RunBounded(ctx, b, r, o.Advisor, request.MaxSteps)
		}
		if err != nil {
			return errResult("investigation rejected")
		}
		r.Investigation = &investigation
		r.Investigation.RecentChanges = changes.ForTarget(b, r.Topology, allFindings, targetRef.Key(), changes.DefaultWindow)
		if request.Adaptive && o.IncidentStore != nil {
			// r.Findings is already scoped to the target, so Group yields
			// at most one Incident.
			if groups := incidents.Group(r); len(groups) > 0 {
				now := time.Now().UTC()
				pk, err := o.IncidentStore.PriorKnowledge(ctx, groups[0].ID, now, o.MaxPriorIncidentAge)
				if err != nil {
					return errResult("cannot look up prior incident knowledge")
				}
				r.Investigation.PriorKnowledge = pk
				windowStart := now.Add(-o.ConcurrentIncidentWindow)
				if pk != nil && pk.FirstSeen.Before(windowStart) {
					windowStart = pk.FirstSeen
				}
				related, err := o.IncidentStore.CorrelateIncidents(ctx, b.Cluster, b.Namespace, groups[0].Resource, groups[0].ID, [2]time.Time{windowStart, now}, 20)
				if err != nil {
					return errResult("cannot look up concurrent incidents")
				}
				r.Investigation.ConcurrentIncidents = append(r.Investigation.ConcurrentIncidents, related...)
			}
		}
		return textResult(r)
	case "plan":
		request := struct {
			Target   string `json:"target"`
			Replicas int64  `json:"replicas"`
		}{}
		if decode(arguments, &request) != nil || request.Replicas < 2 || request.Replicas > 10 {
			return errResult("invalid plan request")
		}
		parts, err := targetParts(request.Target)
		if err != nil {
			return errResult(err.Error())
		}
		if parts[0] != "deployment" {
			return errResult("only Deployment plans are supported")
		}
		b, err := o.Collect(ctx)
		if err != nil {
			logx.From(ctx).Named("mcp-tools").WarnEvery("collection", "a tool call could not collect from the cluster: %s", err)
			return errResult("collection failed")
		}
		plan, err := actionplan.Build(b, "Deployment", parts[1], request.Replicas, time.Now().UTC())
		if err != nil {
			return errResult("plan rejected by freshness, scope or draft policy")
		}
		return textResult(plan)
	case "query_incident_graph":
		request := struct {
			Target   string `json:"target"`
			MaxDepth int    `json:"maxDepth"`
			Limit    int    `json:"limit"`
		}{MaxDepth: 2, Limit: 100}
		if decode(arguments, &request) != nil || request.MaxDepth < 1 || request.MaxDepth > 3 || request.Limit < 1 || request.Limit > 400 {
			return errResult("invalid incident graph request")
		}
		if _, err := targetParts(request.Target); err != nil {
			return errResult(err.Error())
		}
		if o.IncidentStore == nil {
			return errResult("incident graph requires this server to be started with --incidents-db")
		}
		b, err := o.Collect(ctx)
		if err != nil {
			logx.From(ctx).Named("mcp-tools").WarnEvery("collection", "a tool call could not collect from the cluster: %s", err)
			return errResult("collection failed")
		}
		r := analyzers.Analyze(b)
		_, ref, err := scope(r, request.Target)
		if err != nil {
			return errResult(err.Error())
		}
		g, err := o.IncidentStore.KnowledgeSubgraph(ctx, b.Cluster, b.Namespace, []string{ref.Key()}, request.MaxDepth, time.Time{}, request.Limit)
		if err != nil {
			return errResult("cannot query incident graph: " + err.Error())
		}
		return textResult(g)
	case "search_runbooks":
		return searchRunbooks(ctx, o, arguments)
	case "describe_rule":
		return describeRule(arguments)
	default:
		return errResult(fmt.Sprintf("unknown tool %q; no execution or approval tool exists", name))
	}
}

func handle(ctx context.Context, o Options, method string, params json.RawMessage) (any, *rpcError) {
	ctx, span := telemetry.Tracer().Start(ctx, "k8g.mcp.request", trace.WithAttributes(telemetry.String("method", method)))
	defer span.End()
	switch method {
	case "initialize":
		return map[string]any{
			"protocolVersion": protocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "k8g", "version": o.Version},
		}, nil
	case "ping":
		return map[string]any{}, nil
	case "notifications/initialized":
		// Clients send this notification after initialize; handling it
		// avoids a spurious "method not found". No response is written.
		return nil, nil
	case "tools/list":
		return map[string]any{"tools": Tools}, nil
	case "tools/call":
		var request struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if json.Unmarshal(params, &request) != nil || request.Name == "" {
			return nil, &rpcError{Code: -32602, Message: "invalid params"}
		}
		callCtx, cancel := context.WithTimeout(ctx, o.Timeout)
		defer cancel()
		return CallTool(callCtx, o, request.Name, request.Arguments), nil
	default:
		return nil, &rpcError{Code: -32601, Message: "method not found"}
	}
}

// Serve reads newline-delimited JSON-RPC 2.0 requests from in and writes
// responses to out, one call at a time (no pipelined concurrency). It never
// registers an execution or approval tool.
func Serve(ctx context.Context, in io.Reader, out io.Writer, o Options) error {
	if o.Collect == nil || o.Timeout < time.Second || o.Timeout > 10*time.Minute {
		return errors.New("invalid MCP server configuration")
	}
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)
	enc := json.NewEncoder(out)
	write := func(id json.RawMessage, result any, rpcErr *rpcError) error {
		return enc.Encode(rpcResponse{JSONRPC: "2.0", ID: id, Result: result, Error: rpcErr})
	}
	for scanner.Scan() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(line, &req); err != nil {
			if werr := write(nil, nil, &rpcError{Code: -32700, Message: "parse error"}); werr != nil {
				return werr
			}
			continue
		}
		isNotification := len(req.ID) == 0 || string(req.ID) == "null"
		if req.JSONRPC != "2.0" {
			if !isNotification {
				if werr := write(req.ID, nil, &rpcError{Code: -32600, Message: "invalid request"}); werr != nil {
					return werr
				}
			}
			continue
		}
		result, rpcErr := handle(ctx, o, req.Method, req.Params)
		if isNotification {
			continue
		}
		if err := write(req.ID, result, rpcErr); err != nil {
			return err
		}
	}
	return scanner.Err()
}
