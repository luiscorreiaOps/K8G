// Package tempo is a read-only TraceQL client for an operator-configured
// Grafana Tempo server. It uses trace search and trace by ID and decodes
// results into typed values; span names and attributes are untrusted data.
package tempo

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/observability/upstream"
)

// maxResponseBytes caps a response body regardless of what the server
// claims; traces can be large, so it is above Prometheus's ceiling.
const maxResponseBytes = 32 << 20

type Client struct {
	BaseURL    string
	HTTPClient *http.Client
	// Headers are sent on every request, e.g. "X-Scope-OrgID" for
	// multi-tenant Tempo. Values are never logged.
	Headers map[string]string
}

// New validates baseURL (http/https, a host, no embedded credentials). A
// timeout outside (0, 60s] defaults to 15s.
func New(baseURL string, timeout time.Duration) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return nil, errors.New("tempo base URL must be a plain http/https origin")
	}
	if timeout <= 0 || timeout > 60*time.Second {
		timeout = 15 * time.Second
	}
	return &Client{BaseURL: baseURL, HTTPClient: &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect denied") }}}, nil
}

func (c *Client) get(ctx context.Context, path string, query url.Values) ([]byte, error) {
	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return nil, err
	}
	u.Path = u.Path + path
	if query != nil {
		u.RawQuery = query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	for k, v := range c.Headers {
		req.Header.Set(k, v)
	}
	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect denied") }}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxResponseBytes {
		return nil, errors.New("tempo response exceeded size budget")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, upstream.Error("tempo", resp.StatusCode, body, upstream.Secrets(c.Headers)...)
	}
	return body, nil
}

// TraceSummary is one /api/search result; TraceByID returns the full trace.
type TraceSummary struct {
	TraceID         string    `json:"traceID"`
	RootServiceName string    `json:"rootServiceName,omitempty"`
	RootTraceName   string    `json:"rootTraceName,omitempty"`
	Start           time.Time `json:"start"`
	DurationMs      int64     `json:"durationMs"`
}

type searchResponse struct {
	Traces []struct {
		TraceID           string `json:"traceID"`
		RootServiceName   string `json:"rootServiceName"`
		RootTraceName     string `json:"rootTraceName"`
		StartTimeUnixNano string `json:"startTimeUnixNano"`
		DurationMs        int64  `json:"durationMs"`
	} `json:"traces"`
}

// probeSearchWindow is the recent window, ending now, that Probe searches.
const probeSearchWindow = 15 * time.Minute

// Probe adapts *Client to the (query, limit) -> (lines, error) shape of
// internal/planner.ExternalProbe, running a TraceQL search.
type Probe struct{ Client *Client }

func (p Probe) Query(ctx context.Context, query string, limit int) ([]string, error) {
	now := time.Now()
	summaries, err := p.Client.Search(ctx, query, now.Add(-probeSearchWindow), now, limit)
	if err != nil {
		return nil, err
	}
	lines := make([]string, 0, len(summaries))
	for _, s := range summaries {
		lines = append(lines, fmt.Sprintf("%s %s/%s %dms %s", s.TraceID, s.RootServiceName, s.RootTraceName, s.DurationMs, s.Start.Format(time.RFC3339)))
	}
	return lines, nil
}

// Search runs a TraceQL query (e.g. `{resource.service.name="k8g"}`, or
// `{}`) and returns matching traces in Tempo's order. limit defaults to 20
// and is capped at 200. A zero start or end omits that bound, leaving
// Tempo's default lookback.
func (c *Client) Search(ctx context.Context, traceQL string, start, end time.Time, limit int) ([]TraceSummary, error) {
	if traceQL == "" {
		return nil, errors.New("tempo search requires a TraceQL query, e.g. {}")
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 200 {
		limit = 200
	}
	v := url.Values{"q": {traceQL}, "limit": {strconv.Itoa(limit)}}
	if !start.IsZero() {
		v.Set("start", strconv.FormatInt(start.Unix(), 10))
	}
	if !end.IsZero() {
		v.Set("end", strconv.FormatInt(end.Unix(), 10))
	}
	body, err := c.get(ctx, "/api/search", v)
	if err != nil {
		return nil, err
	}
	var parsed searchResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("invalid tempo search response: %w", err)
	}
	out := make([]TraceSummary, 0, len(parsed.Traces))
	for _, t := range parsed.Traces {
		var start time.Time
		if nanos, err := strconv.ParseInt(t.StartTimeUnixNano, 10, 64); err == nil {
			start = time.Unix(0, nanos).UTC()
		}
		out = append(out, TraceSummary{TraceID: t.TraceID, RootServiceName: t.RootServiceName, RootTraceName: t.RootTraceName, Start: start, DurationMs: t.DurationMs})
	}
	return out, nil
}

// Span is one flattened span. IDs are converted to hex from the base64
// that Tempo's OTLP-JSON response uses for protobuf bytes fields.
// Attribute values are flattened to strings for display only.
type Span struct {
	SpanID       string            `json:"spanId"`
	ParentSpanID string            `json:"parentSpanId,omitempty"`
	TraceID      string            `json:"traceId"`
	Name         string            `json:"name"`
	Kind         string            `json:"kind,omitempty"`
	ServiceName  string            `json:"serviceName,omitempty"`
	Start        time.Time         `json:"start"`
	End          time.Time         `json:"end"`
	Attributes   map[string]string `json:"attributes,omitempty"`
}

// Trace is a full trace with spans flattened across resource batches.
type Trace struct {
	TraceID string `json:"traceId"`
	Spans   []Span `json:"spans"`
}

type otlpValue struct {
	StringValue string     `json:"stringValue,omitempty"`
	IntValue    string     `json:"intValue,omitempty"`
	BoolValue   *bool      `json:"boolValue,omitempty"`
	DoubleValue *float64   `json:"doubleValue,omitempty"`
	ArrayValue  *otlpArray `json:"arrayValue,omitempty"`
}
type otlpArray struct {
	Values []otlpValue `json:"values,omitempty"`
}

func (v otlpValue) String() string {
	switch {
	case v.StringValue != "":
		return v.StringValue
	case v.IntValue != "":
		return v.IntValue
	case v.BoolValue != nil:
		return strconv.FormatBool(*v.BoolValue)
	case v.DoubleValue != nil:
		return strconv.FormatFloat(*v.DoubleValue, 'g', -1, 64)
	case v.ArrayValue != nil:
		parts := make([]string, len(v.ArrayValue.Values))
		for i, e := range v.ArrayValue.Values {
			parts[i] = e.String()
		}
		return fmt.Sprintf("%v", parts)
	default:
		return ""
	}
}

type otlpAttribute struct {
	Key   string    `json:"key"`
	Value otlpValue `json:"value"`
}
type traceByIDResponse struct {
	Batches []struct {
		Resource struct {
			Attributes []otlpAttribute `json:"attributes"`
		} `json:"resource"`
		ScopeSpans []struct {
			Spans []struct {
				TraceID           string          `json:"traceId"`
				SpanID            string          `json:"spanId"`
				ParentSpanID      string          `json:"parentSpanId"`
				Name              string          `json:"name"`
				Kind              string          `json:"kind"`
				StartTimeUnixNano string          `json:"startTimeUnixNano"`
				EndTimeUnixNano   string          `json:"endTimeUnixNano"`
				Attributes        []otlpAttribute `json:"attributes"`
			} `json:"spans"`
		} `json:"scopeSpans"`
	} `json:"batches"`
}

func idBytesToHex(b64 string) string {
	if b64 == "" {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return b64
	}
	return hex.EncodeToString(raw)
}
func unixNano(s string) time.Time {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return time.Time{}
	}
	return time.Unix(0, n).UTC()
}

// TraceByID fetches one full trace by its hex trace ID and flattens its
// spans across resource batches.
func (c *Client) TraceByID(ctx context.Context, traceID string) (Trace, error) {
	if traceID == "" {
		return Trace{}, errors.New("tempo trace lookup requires a trace ID")
	}
	body, err := c.get(ctx, "/api/traces/"+url.PathEscape(traceID), nil)
	if err != nil {
		return Trace{}, err
	}
	var parsed traceByIDResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return Trace{}, fmt.Errorf("invalid tempo trace response: %w", err)
	}
	t := Trace{TraceID: traceID}
	for _, batch := range parsed.Batches {
		serviceName := ""
		for _, a := range batch.Resource.Attributes {
			if a.Key == "service.name" {
				serviceName = a.Value.String()
			}
		}
		for _, ss := range batch.ScopeSpans {
			for _, s := range ss.Spans {
				attrs := make(map[string]string, len(s.Attributes))
				for _, a := range s.Attributes {
					attrs[a.Key] = a.Value.String()
				}
				t.Spans = append(t.Spans, Span{
					SpanID: idBytesToHex(s.SpanID), ParentSpanID: idBytesToHex(s.ParentSpanID), TraceID: idBytesToHex(s.TraceID),
					Name: s.Name, Kind: s.Kind, ServiceName: serviceName,
					Start: unixNano(s.StartTimeUnixNano), End: unixNano(s.EndTimeUnixNano), Attributes: attrs,
				})
			}
		}
	}
	if len(t.Spans) == 0 {
		return Trace{}, errors.New("trace not found or has no spans")
	}
	return t, nil
}
