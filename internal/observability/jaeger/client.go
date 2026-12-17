// Package jaeger is a read-only trace-search CLIENT against an existing,
// operator-configured Jaeger query service -- same posture as this
// project's other observability-backend clients
// (internal/observability/loki/prometheus/tempo/elasticsearch): it only
// reads two of Jaeger's own stable HTTP APIs (trace search, trace-by-ID),
// decodes them into typed values, and never writes, deletes or executes
// anything. A returned span's own operation name/tags are untrusted data
// from whatever emitted that trace, never instructions.
package jaeger

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// maxResponseBytes mirrors this project's other observability-backend
// clients' own bound -- the same defense-in-depth against an
// unexpectedly huge response, independent of whatever the server claims
// to send. A trace can legitimately be large (many spans), so this is
// the same higher ceiling Tempo uses.
const maxResponseBytes = 32 << 20

type Client struct {
	BaseURL    string
	HTTPClient *http.Client
	// Headers are sent on every request after this client is
	// constructed (set the field directly; New's signature is
	// unchanged). Exists for a Jaeger query service that sits behind
	// its own auth proxy -- same convention this project's other
	// observability clients already use. Values here are never logged
	// or echoed back.
	Headers map[string]string
}

// New validates baseURL (http/https, a host, no embedded credentials)
// and returns a Client with a bounded default timeout if none is
// supplied.
func New(baseURL string, timeout time.Duration) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return nil, errors.New("jaeger base URL must be a plain http/https origin")
	}
	if timeout <= 0 || timeout > 60*time.Second {
		timeout = 15 * time.Second
	}
	return &Client{BaseURL: baseURL, HTTPClient: &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect denied") }}}, nil
}

type jaegerError struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
}

type tag struct {
	Key   string `json:"key"`
	Type  string `json:"type"`
	Value any    `json:"value"`
}

func (t tag) String() string {
	switch v := t.Value.(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'g', -1, 64)
	case bool:
		return strconv.FormatBool(v)
	default:
		return fmt.Sprintf("%v", v)
	}
}

type jaegerSpan struct {
	TraceID       string `json:"traceID"`
	SpanID        string `json:"spanID"`
	OperationName string `json:"operationName"`
	References    []struct {
		RefType string `json:"refType"`
		SpanID  string `json:"spanID"`
	} `json:"references"`
	StartTime int64  `json:"startTime"` // microseconds since epoch
	Duration  int64  `json:"duration"`  // microseconds
	Tags      []tag  `json:"tags"`
	ProcessID string `json:"processID"`
}

type jaegerProcess struct {
	ServiceName string `json:"serviceName"`
}

type jaegerTrace struct {
	TraceID   string                   `json:"traceID"`
	Spans     []jaegerSpan             `json:"spans"`
	Processes map[string]jaegerProcess `json:"processes"`
}

type apiResponse struct {
	Data   []jaegerTrace `json:"data"`
	Errors []jaegerError `json:"errors"`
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
		return nil, errors.New("jaeger response exceeded size budget")
	}
	if resp.StatusCode != http.StatusOK {
		var parsedErr apiResponse
		if json.Unmarshal(body, &parsedErr) == nil && len(parsedErr.Errors) > 0 {
			return nil, fmt.Errorf("jaeger request failed: HTTP %d: %s", resp.StatusCode, parsedErr.Errors[0].Msg)
		}
		return nil, fmt.Errorf("jaeger request failed: HTTP %d: %s", resp.StatusCode, string(body))
	}
	return body, nil
}

func decode(body []byte) (apiResponse, error) {
	var parsed apiResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return parsed, fmt.Errorf("invalid jaeger response: %w", err)
	}
	if len(parsed.Errors) > 0 {
		return parsed, fmt.Errorf("jaeger query failed: %s", parsed.Errors[0].Msg)
	}
	return parsed, nil
}

// TraceSummary is one decoded search result -- Jaeger's own trace, with
// its root span's own operation name/service identified (the span
// carrying no references to another span within the same trace).
type TraceSummary struct {
	TraceID         string    `json:"traceID"`
	RootServiceName string    `json:"rootServiceName,omitempty"`
	RootOperation   string    `json:"rootOperation,omitempty"`
	Start           time.Time `json:"start"`
	DurationMs      int64     `json:"durationMs"`
}

func rootSpan(t jaegerTrace) (jaegerSpan, bool) {
	for _, s := range t.Spans {
		if len(s.References) == 0 {
			return s, true
		}
	}
	if len(t.Spans) > 0 {
		return t.Spans[0], true
	}
	return jaegerSpan{}, false
}

func summarize(t jaegerTrace) TraceSummary {
	sum := TraceSummary{TraceID: t.TraceID}
	root, ok := rootSpan(t)
	if !ok {
		return sum
	}
	sum.RootOperation = root.OperationName
	sum.Start = time.UnixMicro(root.StartTime).UTC()
	sum.DurationMs = root.Duration / 1000
	if p, ok := t.Processes[root.ProcessID]; ok {
		sum.RootServiceName = p.ServiceName
	}
	return sum
}

// probeSearchWindow bounds Probe's own Search call to a fixed, bounded
// recent window ending now -- same "bounded, read-only, recent" posture
// as this project's Tempo/Elasticsearch probes.
const probeSearchWindow = 15 * time.Minute

// Probe adapts *Client to the shape every caller running it as a real,
// network-backed concurrent worker alongside a sequential snapshot-probe
// loop expects (query, limit) -> (lines, error) -- e.g.
// internal/planner.ExternalProbe, satisfied structurally with no import
// of that package needed here. query is treated as the Jaeger service
// name to search -- Jaeger's search API has no generic free-text query
// language like Tempo's TraceQL or Elasticsearch's Lucene syntax, and
// "service" is the one dimension it mandates, so it remains the closest
// universal equivalent (and, by this project's own OTel conventions,
// commonly matches the resource's own name). Tags, when set, is passed
// through to Client.Search as Jaeger's own process-tag filter -- an
// additional, real attribute match (e.g. a Kubernetes resource-identity
// attribute such as k8s.pod.name) narrowing the mandatory service-name
// search to spans that actually carry that attribute, rather than
// relying on the service-name coincidence alone. Shared by every caller
// that wires a real Jaeger backend into an investigation this way (the
// k8g CLI's own `investigate --adaptive --jaeger-endpoint`, and the
// authenticated local API's/MCP server's equivalent operator-configured
// option).
type Probe struct {
	Client *Client
	Tags   map[string]string
}

func (p Probe) Query(ctx context.Context, query string, limit int) ([]string, error) {
	now := time.Now()
	summaries, err := p.Client.Search(ctx, query, p.Tags, now.Add(-probeSearchWindow), now, limit)
	if err != nil {
		return nil, err
	}
	lines := make([]string, 0, len(summaries))
	for _, s := range summaries {
		lines = append(lines, fmt.Sprintf("%s %s/%s %dms %s", s.TraceID, s.RootServiceName, s.RootOperation, s.DurationMs, s.Start.Format(time.RFC3339)))
	}
	return lines, nil
}

type servicesResponse struct {
	Data   []string      `json:"data"`
	Errors []jaegerError `json:"errors"`
}

// Services lists the service names Jaeger currently knows about (GET
// /api/services) -- a lightweight reachability check that needs no
// service name up front, unlike Search/Probe.Query which both require
// one.
func (c *Client) Services(ctx context.Context) ([]string, error) {
	body, err := c.get(ctx, "/api/services", nil)
	if err != nil {
		return nil, err
	}
	var parsed servicesResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("invalid jaeger response: %w", err)
	}
	if len(parsed.Errors) > 0 {
		return nil, fmt.Errorf("jaeger query failed: %s", parsed.Errors[0].Msg)
	}
	return parsed.Data, nil
}

// Search runs a real Jaeger trace search (GET /api/traces) for the
// given service -- Jaeger's one mandatory search parameter -- and
// returns a bounded (limit, default 20, capped at 200) list of matching
// traces. tags, when non-empty, is encoded as Jaeger's own JSON
// key:value tag-match filter; start/end are optional (zero value omits
// the bound, Jaeger's own default lookback applies).
func (c *Client) Search(ctx context.Context, service string, tags map[string]string, start, end time.Time, limit int) ([]TraceSummary, error) {
	if service == "" {
		return nil, errors.New("jaeger search requires a service name")
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 200 {
		limit = 200
	}
	v := url.Values{"service": {service}, "limit": {strconv.Itoa(limit)}}
	if len(tags) > 0 {
		raw, err := json.Marshal(tags)
		if err != nil {
			return nil, err
		}
		v.Set("tags", string(raw))
	}
	if !start.IsZero() {
		v.Set("start", strconv.FormatInt(start.UnixMicro(), 10))
	}
	if !end.IsZero() {
		v.Set("end", strconv.FormatInt(end.UnixMicro(), 10))
	}
	body, err := c.get(ctx, "/api/traces", v)
	if err != nil {
		return nil, err
	}
	parsed, err := decode(body)
	if err != nil {
		return nil, err
	}
	out := make([]TraceSummary, 0, len(parsed.Data))
	for _, t := range parsed.Data {
		out = append(out, summarize(t))
	}
	return out, nil
}

// Span is one flattened span from a full trace.
type Span struct {
	SpanID       string            `json:"spanId"`
	ParentSpanID string            `json:"parentSpanId,omitempty"`
	TraceID      string            `json:"traceId"`
	Name         string            `json:"name"`
	ServiceName  string            `json:"serviceName,omitempty"`
	Start        time.Time         `json:"start"`
	End          time.Time         `json:"end"`
	Attributes   map[string]string `json:"attributes,omitempty"`
}

// Trace is a full trace's spans, flattened across the trace Jaeger
// returned.
type Trace struct {
	TraceID string `json:"traceId"`
	Spans   []Span `json:"spans"`
}

func parentOf(s jaegerSpan) string {
	for _, r := range s.References {
		if r.RefType == "CHILD_OF" {
			return r.SpanID
		}
	}
	if len(s.References) > 0 {
		return s.References[0].SpanID
	}
	return ""
}

// TraceByID fetches one full trace by its hex trace ID (as returned by
// Search, or already known from elsewhere) and flattens its spans.
func (c *Client) TraceByID(ctx context.Context, traceID string) (Trace, error) {
	if traceID == "" {
		return Trace{}, errors.New("jaeger trace lookup requires a trace ID")
	}
	body, err := c.get(ctx, "/api/traces/"+url.PathEscape(traceID), nil)
	if err != nil {
		return Trace{}, err
	}
	parsed, err := decode(body)
	if err != nil {
		return Trace{}, err
	}
	if len(parsed.Data) == 0 || len(parsed.Data[0].Spans) == 0 {
		return Trace{}, errors.New("trace not found or has no spans")
	}
	jt := parsed.Data[0]
	t := Trace{TraceID: jt.TraceID}
	for _, s := range jt.Spans {
		attrs := make(map[string]string, len(s.Tags))
		for _, tg := range s.Tags {
			attrs[tg.Key] = tg.String()
		}
		serviceName := ""
		if p, ok := jt.Processes[s.ProcessID]; ok {
			serviceName = p.ServiceName
		}
		t.Spans = append(t.Spans, Span{
			SpanID: s.SpanID, ParentSpanID: parentOf(s), TraceID: s.TraceID,
			Name: s.OperationName, ServiceName: serviceName,
			Start: time.UnixMicro(s.StartTime).UTC(), End: time.UnixMicro(s.StartTime + s.Duration).UTC(),
			Attributes: attrs,
		})
	}
	return t, nil
}
