// Package mcp exposes the same read-only diagnostics as the local HTTP API
// (scan, incidents, investigate, plan) as MCP tools over the stdio transport.
// No execution or approval tool exists; this is not a general tool gateway.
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
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/graph"
	"github.com/luiscorreiaOps/K8G/internal/incidents"
	"github.com/luiscorreiaOps/K8G/internal/planner"
)

// protocolVersion is the one MCP revision this server implements. It does not
// negotiate older revisions and implements only tools/list and tools/call --
// no resources, prompts, sampling or roots.
const protocolVersion = "2025-06-18"

type Options struct {
	Version string
	Timeout time.Duration
	Collect func(context.Context) (domain.Bundle, error)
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
		"adaptive": map[string]any{"type": "boolean", "description": "Re-rank hypotheses by confidence after each step and stop before spending the full maxSteps budget once the leading one is confident enough; also adds HypothesisEdges, BlastRadius and a third (topology) candidate probe. Never runs external network probes or consults a model -- those remain CLI/authenticated-API-only."},
	},
}
var planSchema = map[string]any{
	"type": "object", "additionalProperties": false, "required": []string{"target", "replicas"},
	"properties": map[string]any{
		"target":   map[string]any{"type": "string", "description": "deployment/name"},
		"replicas": map[string]any{"type": "integer", "minimum": 2, "maximum": 10},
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

func scope(r domain.Report, target string) (domain.Report, error) {
	parts := strings.Split(target, "/")
	id := ""
	for _, n := range r.Topology.Nodes {
		if n.Observed && strings.EqualFold(n.Resource.Kind, parts[0]) && n.Resource.Name == parts[1] {
			if id != "" {
				return r, errors.New("ambiguous target; configure one namespace")
			}
			id = n.ID
		}
	}
	if id == "" {
		return r, errors.New("target not observed in available evidence")
	}
	related := graph.Related(r.Topology, id)
	findings := []domain.Finding{}
	for _, f := range r.Findings {
		if related[f.Resource.Key()] {
			findings = append(findings, f)
		}
	}
	r.Findings = findings
	return r, nil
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

// CallTool dispatches one typed tool call (scan/incidents/investigate/plan)
// against the given collector, shared by every protocol adapter that
// exposes these same read-only operations.
func CallTool(ctx context.Context, o Options, name string, arguments json.RawMessage) CallResult {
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
			return errResult("collection failed")
		}
		r := analyzers.Analyze(b)
		if name == "incidents" {
			r.Incidents = incidents.Group(r)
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
			return errResult("collection failed")
		}
		r := analyzers.Analyze(b)
		r, err = scope(r, request.Target)
		if err != nil {
			return errResult(err.Error())
		}
		var investigation planner.Result
		if request.Adaptive {
			investigation, err = planner.RunAdaptive(ctx, b, r, nil, request.MaxSteps)
		} else {
			investigation, err = planner.RunBounded(ctx, b, r, nil, request.MaxSteps)
		}
		if err != nil {
			return errResult("investigation rejected")
		}
		r.Investigation = &investigation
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
			return errResult("collection failed")
		}
		plan, err := actionplan.Build(b, "Deployment", parts[1], request.Replicas, time.Now().UTC())
		if err != nil {
			return errResult("plan rejected by freshness, scope or draft policy")
		}
		return textResult(plan)
	default:
		return errResult(fmt.Sprintf("unknown tool %q; no execution or approval tool exists", name))
	}
}

func handle(ctx context.Context, o Options, method string, params json.RawMessage) (any, *rpcError) {
	switch method {
	case "initialize":
		return map[string]any{
			"protocolVersion": protocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "k8g", "version": o.Version},
		}, nil
	case "ping":
		return map[string]any{}, nil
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
