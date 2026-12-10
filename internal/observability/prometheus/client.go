// Package prometheus is a read-only PromQL query CLIENT -- querying real
// time series, not just rendering this project's own /metrics.
// internal/metrics already RENDERS this project's own scan results as
// Prometheus exposition text (an output format); this
// package instead QUERIES an existing, operator-configured Prometheus
// server for its own time series, the same read-only evidence-gathering
// posture as every other collector in this project. It never writes,
// never alerts, never executes anything returned by the server -- a
// query's own result is treated as untrusted structured data, decoded into
// typed Go values, nothing more.
package prometheus

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// maxResponseBytes bounds how much of a query response this client will
// ever read, independent of what the server claims to send -- the same
// defense-in-depth already used for webhook deliveries and model endpoint
// responses elsewhere in this project.
const maxResponseBytes = 16 << 20

type Client struct {
	BaseURL    string
	HTTPClient *http.Client
	// Headers are sent on every request after this client is constructed
	// (set the field directly; New's signature is unchanged). Exists for
	// multi-tenant backends that are otherwise wire-compatible with plain
	// Prometheus but require their own scoping header -- confirmed live
	// this session against Grafana Mimir, which rejects/misscopes a
	// request with no "X-Scope-OrgID" the same way a real deployment
	// would. Values here are never logged or echoed back.
	Headers map[string]string
}

// New validates baseURL (http/https, a host, no embedded credentials) and
// returns a Client with a bounded default timeout if none is supplied.
func New(baseURL string, timeout time.Duration) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return nil, errors.New("prometheus base URL must be a plain http/https origin")
	}
	if timeout <= 0 || timeout > 60*time.Second {
		timeout = 15 * time.Second
	}
	return &Client{BaseURL: baseURL, HTTPClient: &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect denied") }}}, nil
}

// Sample is one (timestamp, value) point. Value is kept as the exact
// string Prometheus sent (it uses strings for full float64 precision,
// including "NaN"/"+Inf"/"-Inf") alongside a best-effort parsed float64.
type Sample struct {
	Timestamp time.Time `json:"timestamp"`
	Value     string    `json:"value"`
	Float     float64   `json:"float"`
}

// Series is one labeled time series: a single Sample for an instant
// "vector" query result, or multiple Samples for a "matrix" (range) query
// result.
type Series struct {
	Metric  map[string]string `json:"metric"`
	Samples []Sample          `json:"samples"`
}

// Result is the decoded data.result payload, shaped by ResultType
// ("vector", "matrix", "scalar" or "string" -- the four PromQL result
// types). Series is populated for vector/matrix; Scalar for scalar;
// StringValue for string.
type Result struct {
	ResultType  string   `json:"resultType"`
	Series      []Series `json:"series,omitempty"`
	Scalar      *Sample  `json:"scalar,omitempty"`
	StringValue *Sample  `json:"string,omitempty"`
}

type apiResponse struct {
	Status    string `json:"status"`
	ErrorType string `json:"errorType,omitempty"`
	Error     string `json:"error,omitempty"`
	Data      struct {
		ResultType string          `json:"resultType"`
		Result     json.RawMessage `json:"result"`
	} `json:"data"`
}

func parseSamplePair(raw []any) (Sample, error) {
	if len(raw) != 2 {
		return Sample{}, errors.New("malformed sample pair")
	}
	ts, ok := raw[0].(float64)
	if !ok {
		return Sample{}, errors.New("malformed sample timestamp")
	}
	v, ok := raw[1].(string)
	if !ok {
		return Sample{}, errors.New("malformed sample value")
	}
	f, _ := strconv.ParseFloat(v, 64)
	sec := int64(ts)
	nsec := int64((ts - float64(sec)) * 1e9)
	return Sample{Timestamp: time.Unix(sec, nsec).UTC(), Value: v, Float: f}, nil
}

func decodeResult(resultType string, raw json.RawMessage) (Result, error) {
	r := Result{ResultType: resultType}
	switch resultType {
	case "vector", "matrix":
		var entries []struct {
			Metric map[string]string `json:"metric"`
			Value  []any             `json:"value,omitempty"`
			Values [][]any           `json:"values,omitempty"`
		}
		if err := json.Unmarshal(raw, &entries); err != nil {
			return r, fmt.Errorf("invalid %s result: %w", resultType, err)
		}
		for _, e := range entries {
			s := Series{Metric: e.Metric}
			if e.Value != nil {
				sample, err := parseSamplePair(e.Value)
				if err != nil {
					return r, err
				}
				s.Samples = append(s.Samples, sample)
			}
			for _, v := range e.Values {
				sample, err := parseSamplePair(v)
				if err != nil {
					return r, err
				}
				s.Samples = append(s.Samples, sample)
			}
			r.Series = append(r.Series, s)
		}
	case "scalar", "string":
		var pair []any
		if err := json.Unmarshal(raw, &pair); err != nil {
			return r, fmt.Errorf("invalid %s result: %w", resultType, err)
		}
		sample, err := parseSamplePair(pair)
		if err != nil {
			return r, err
		}
		if resultType == "scalar" {
			r.Scalar = &sample
		} else {
			r.StringValue = &sample
		}
	default:
		return r, fmt.Errorf("unsupported result type %q", resultType)
	}
	return r, nil
}

func (c *Client) do(ctx context.Context, path string, query url.Values) (Result, error) {
	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return Result{}, err
	}
	u.Path = u.Path + path
	u.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return Result{}, err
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
		return Result{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return Result{}, err
	}
	if len(body) > maxResponseBytes {
		return Result{}, errors.New("prometheus response exceeded size budget")
	}
	var parsed apiResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return Result{}, fmt.Errorf("invalid prometheus response: %w", err)
	}
	if parsed.Status != "success" {
		return Result{}, fmt.Errorf("prometheus query failed: %s: %s", parsed.ErrorType, parsed.Error)
	}
	return decodeResult(parsed.Data.ResultType, parsed.Data.Result)
}

// Query runs an instant PromQL query at the given time (zero value means
// "now," left to the server to resolve).
func (c *Client) Query(ctx context.Context, query string, at time.Time) (Result, error) {
	v := url.Values{"query": {query}}
	if !at.IsZero() {
		v.Set("time", strconv.FormatInt(at.Unix(), 10))
	}
	return c.do(ctx, "/api/v1/query", v)
}

// Probe adapts *Client (an instant PromQL query) to the shape every
// caller running it as a real, network-backed concurrent worker
// alongside a sequential snapshot-probe loop expects (query, limit) ->
// (lines, error) -- e.g. internal/planner.ExternalProbe, satisfied
// structurally with no import of that package needed here. Renders each
// returned series/sample as one plain-text line: a query result is
// untrusted structured data from whatever Prometheus server answered
// it, never interpreted as instructions. Shared by every caller that
// wires a real Prometheus backend into an investigation this way (the
// k8g CLI's own `investigate --adaptive --prometheus-endpoint`, and the
// authenticated local API's equivalent operator-configured option).
type Probe struct{ Client *Client }

func (p Probe) Query(ctx context.Context, query string, limit int) ([]string, error) {
	result, err := p.Client.Query(ctx, query, time.Time{})
	if err != nil {
		return nil, err
	}
	var lines []string
	switch {
	case result.Scalar != nil:
		lines = append(lines, fmt.Sprintf("%s %s", result.Scalar.Timestamp.Format(time.RFC3339), result.Scalar.Value))
	case result.StringValue != nil:
		lines = append(lines, fmt.Sprintf("%s %s", result.StringValue.Timestamp.Format(time.RFC3339), result.StringValue.Value))
	default:
	seriesLoop:
		for _, series := range result.Series {
			for _, sample := range series.Samples {
				if limit > 0 && len(lines) >= limit {
					break seriesLoop
				}
				lines = append(lines, fmt.Sprintf("%s %s %s", formatLabels(series.Metric), sample.Timestamp.Format(time.RFC3339), sample.Value))
			}
		}
	}
	return lines, nil
}

func formatLabels(labels map[string]string) string {
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%q", k, labels[k]))
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// QueryRange runs a ranged PromQL query, returning real time series
// ("séries temporais") rather than one instant value per series.
func (c *Client) QueryRange(ctx context.Context, query string, start, end time.Time, step time.Duration) (Result, error) {
	if !end.After(start) || step <= 0 {
		return Result{}, errors.New("query range requires end after start and a positive step")
	}
	v := url.Values{
		"query": {query},
		"start": {strconv.FormatInt(start.Unix(), 10)},
		"end":   {strconv.FormatInt(end.Unix(), 10)},
		"step":  {strconv.FormatFloat(step.Seconds(), 'f', -1, 64)},
	}
	return c.do(ctx, "/api/v1/query_range", v)
}
