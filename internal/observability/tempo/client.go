// Package tempo is a read-only TraceQL query CLIENT against an existing,
// operator-configured Grafana Tempo server -- same posture as this
// project's other observability-backend clients
// (internal/observability/prometheus/loki/grafana): it only reads two of
// Tempo's own stable HTTP APIs (trace search, trace-by-ID), decodes them
// into typed values, and never executes, alerts or writes anything. A
// returned span's own name/attributes are untrusted data from whatever
// emitted that trace, never instructions.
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
)

// maxResponseBytes mirrors the same defense-in-depth bound used by this
// project's other observability-backend clients, independent of whatever
// the server claims to send. A trace can legitimately be large (many
// spans), so this is a higher ceiling than Prometheus/Grafana's.
const maxResponseBytes = 32 << 20

type Client struct {
	BaseURL    string
	HTTPClient *http.Client
	// Headers are sent on every request after this client is constructed
	// (set the field directly; New's signature is unchanged). Exists for
	// multi-tenant/authenticated Tempo deployments that need their own
	// scoping or auth header -- same convention this session confirmed
	// live for Grafana Mimir ("X-Scope-OrgID"). Values here are never
	// logged or echoed back.
	Headers map[string]string
}

// New validates baseURL (http/https, a host, no embedded credentials) and
// returns a Client with a bounded default timeout if none is supplied.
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
		client = &http.Client{Timeout: 15 * time.Second}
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
		return nil, fmt.Errorf("tempo request failed: %s: %s", resp.Status, string(body))
	}
	return body, nil
}

// TraceSummary is one /api/search result -- Tempo's own trace index entry,
// not the full trace (see TraceByID for that).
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

// probeSearchWindow bounds Probe's own Search call to a fixed, bounded
// recent window ending now -- same "bounded, read-only, recent" posture
// as this project's other probe adapters.
const probeSearchWindow = 15 * time.Minute

// Probe adapts *Client (a TraceQL search) to the shape every caller
// running it as a real, network-backed concurrent worker alongside a
// sequential snapshot-probe loop expects (query, limit) -> (lines,
// error) -- e.g. internal/planner.ExternalProbe, satisfied structurally
// with no import of that package needed here. Shared by every caller
// that wires a real Tempo backend into an investigation this way (the
// k8g CLI's own `investigate --adaptive --tempo-endpoint`, and the
// authenticated local API's equivalent operator-configured option).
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

// Search runs a real TraceQL query (Tempo's own query language, e.g.
// `{resource.service.name="k8g"}` or `{}` for everything) and returns a
// bounded (limit, default 20, capped at 200) list of matching traces,
// most recent first per Tempo's own ordering. start/end are optional
// (zero value omits the bound, Tempo's own default lookback applies).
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

// Span is one flattened span from a full trace -- IDs decoded to plain
// hex (Tempo's own /api/traces/{id} response encodes them as base64 raw
// bytes, the standard OTLP-JSON mapping for a protobuf `bytes` field;
// hex is how every tracing UI and this project's own OTel span IDs are
// conventionally displayed). Attributes are flattened to their string
// representation only -- this client never interprets a span's own
// attribute values as anything but display data.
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

// Trace is a full trace's spans, flattened across every resource batch
// Tempo returned them in.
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

// TraceByID fetches one full trace by its hex trace ID (as returned by
// Search, or already known from elsewhere, e.g. this project's own
// --otel-endpoint span export) and flattens every span across every
// resource batch Tempo groups them into.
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
