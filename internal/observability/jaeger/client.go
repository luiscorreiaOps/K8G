// Package jaeger is a read-only client for an operator-configured Jaeger
// query service. It uses the HTTP query API (services, trace search, trace by
// ID) and decodes results into typed values. Span names and tags are
// untrusted data.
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

	"github.com/luiscorreiaOps/K8G/internal/observability/podnames"
)

// maxResponseBytes caps a response body regardless of what the server
// claims; traces can be large, so it matches Tempo's ceiling.
const maxResponseBytes = 32 << 20

type Client struct {
	BaseURL    string
	HTTPClient *http.Client
	// Headers are sent on every request, e.g. for a query service behind
	// an auth proxy. Values are never logged.
	Headers map[string]string
}

// New validates baseURL (http/https, a host, no embedded credentials).
// A timeout outside (0, 60s] defaults to 15s.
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

// TraceSummary is one search result, described by its root span (the
// span without references, or the first span if none qualifies).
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

// probeSearchWindow is the recent window, ending now, that Probe searches.
const probeSearchWindow = 15 * time.Minute

// Probe adapts *Client to the (query, limit) -> (lines, error) shape of
// internal/planner.ExternalProbe. Jaeger search has no free-text query
// language and requires a service, so query is used as the service name.
// Tags, when set, adds a tag filter (see TargetTags) so results must carry
// the target's identity, not just a matching service name.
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

// Services lists the service names Jaeger knows (GET /api/services). It
// serves as a reachability check that, unlike Search, needs no service.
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

// Search runs a trace search (GET /api/traces) for service, which Jaeger
// requires. limit defaults to 20 and is capped at 200. tags is sent as
// Jaeger's JSON tag filter. A zero start or end omits that bound, leaving
// Jaeger's default lookback.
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

// Trace is a full trace with its spans flattened.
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

// TraceByID fetches one full trace by its hex trace ID and flattens its
// spans.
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

// TargetTags returns the tag filter a probe adds for one target: the
// OpenTelemetry resource attribute for its kind (k8s.pod.name,
// k8s.deployment.name, ...), or nil for kinds without one (e.g. Service),
// where the service name alone identifies it.
func TargetTags(kind, name string) map[string]string {
	attr := podnames.OTelAttribute(kind)
	if attr == "" {
		return nil
	}
	return map[string]string{attr: name}
}
