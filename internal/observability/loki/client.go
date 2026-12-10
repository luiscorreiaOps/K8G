// Package loki is a read-only LogQL query CLIENT against an existing,
// operator-configured Grafana Loki server. Same posture as
// internal/observability/prometheus: it
// only reads, a query result is decoded into typed values and never
// executed, and log lines returned by the server are untrusted data, never
// instructions -- this project's own logging/rendering never interprets
// them.
package loki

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

// maxResponseBytes mirrors prometheus.Client's own bound -- the same
// defense-in-depth against an unexpectedly huge response, independent of
// whatever the server claims to send. Loki responses can legitimately be
// larger than a typical Prometheus metrics response (log lines, not just
// numeric samples), so this is a higher ceiling.
const maxResponseBytes = 64 << 20

type Client struct {
	BaseURL    string
	HTTPClient *http.Client
	// Headers are sent on every request after this client is constructed
	// (set the field directly; New's signature is unchanged). Exists for
	// multi-tenant backends that are otherwise wire-compatible with plain
	// Loki but require their own scoping header (e.g. Grafana Loki's own
	// multi-tenant mode also expects "X-Scope-OrgID", the same convention
	// confirmed live against Mimir this session). Values here are never
	// logged or echoed back.
	Headers map[string]string
}

func New(baseURL string, timeout time.Duration) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return nil, errors.New("loki base URL must be a plain http/https origin")
	}
	if timeout <= 0 || timeout > 60*time.Second {
		timeout = 15 * time.Second
	}
	return &Client{BaseURL: baseURL, HTTPClient: &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect denied") }}}, nil
}

// LogEntry is one log line at one nanosecond-precision timestamp, exactly
// as Loki itself timestamps log queries (unlike Prometheus's second-level
// float timestamps).
type LogEntry struct {
	Timestamp time.Time `json:"timestamp"`
	Line      string    `json:"line"`
}

// Stream is one labeled log stream (a "streams" result, i.e. an ordinary
// LogQL log query, as opposed to a LogQL metric query like `rate(...)`).
type Stream struct {
	Labels  map[string]string `json:"labels"`
	Entries []LogEntry        `json:"entries"`
}

// Sample/Series mirror prometheus.Sample/Series for LogQL metric queries
// (e.g. `rate({job="x"}[5m])`), which Loki returns in the same vector/
// matrix shape Prometheus uses for its own metric results. Kept local
// rather than importing internal/observability/prometheus: two independent
// external wire formats that currently happen to look alike are not
// reason enough to couple these packages together if one format changes.
type Sample struct {
	Timestamp time.Time `json:"timestamp"`
	Value     string    `json:"value"`
	Float     float64   `json:"float"`
}
type Series struct {
	Metric  map[string]string `json:"metric"`
	Samples []Sample          `json:"samples"`
}

// Result is the decoded data.result payload. ResultType "streams" means an
// ordinary log query (Streams populated); "vector"/"matrix" means a LogQL
// metric query (Series populated).
type Result struct {
	ResultType string   `json:"resultType"`
	Streams    []Stream `json:"streams,omitempty"`
	Series     []Series `json:"series,omitempty"`
}

type apiResponse struct {
	Status string `json:"status"`
	Data   struct {
		ResultType string          `json:"resultType"`
		Result     json.RawMessage `json:"result"`
	} `json:"data"`
}

func parsePair(raw []any) (time.Time, string, error) {
	if len(raw) != 2 {
		return time.Time{}, "", errors.New("malformed sample/entry pair")
	}
	v, ok := raw[1].(string)
	if !ok {
		return time.Time{}, "", errors.New("malformed sample/entry value")
	}
	switch ts := raw[0].(type) {
	case string:
		// Log entries: a nanosecond-precision UNIX timestamp as a string.
		ns, err := strconv.ParseInt(ts, 10, 64)
		if err != nil {
			return time.Time{}, "", errors.New("malformed entry timestamp")
		}
		return time.Unix(0, ns).UTC(), v, nil
	case float64:
		// Metric query samples: a float seconds timestamp, Prometheus-style.
		sec := int64(ts)
		nsec := int64((ts - float64(sec)) * 1e9)
		return time.Unix(sec, nsec).UTC(), v, nil
	default:
		return time.Time{}, "", errors.New("unrecognized timestamp shape")
	}
}

func decodeResult(resultType string, raw json.RawMessage) (Result, error) {
	r := Result{ResultType: resultType}
	switch resultType {
	case "streams":
		var entries []struct {
			Stream map[string]string `json:"stream"`
			Values [][]any           `json:"values"`
		}
		if err := json.Unmarshal(raw, &entries); err != nil {
			return r, fmt.Errorf("invalid streams result: %w", err)
		}
		for _, e := range entries {
			s := Stream{Labels: e.Stream}
			for _, v := range e.Values {
				ts, line, err := parsePair(v)
				if err != nil {
					return r, err
				}
				s.Entries = append(s.Entries, LogEntry{Timestamp: ts, Line: line})
			}
			r.Streams = append(r.Streams, s)
		}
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
			pairs := e.Values
			if e.Value != nil {
				pairs = append(pairs, e.Value)
			}
			for _, v := range pairs {
				ts, val, err := parsePair(v)
				if err != nil {
					return r, err
				}
				f, _ := strconv.ParseFloat(val, 64)
				s.Samples = append(s.Samples, Sample{Timestamp: ts, Value: val, Float: f})
			}
			r.Series = append(r.Series, s)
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
		return Result{}, errors.New("loki response exceeded size budget")
	}
	if resp.StatusCode != http.StatusOK {
		return Result{}, fmt.Errorf("loki query failed: HTTP %d: %s", resp.StatusCode, string(body))
	}
	var parsed apiResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return Result{}, fmt.Errorf("invalid loki response: %w", err)
	}
	if parsed.Status != "success" {
		return Result{}, fmt.Errorf("loki query failed: status=%s", parsed.Status)
	}
	return decodeResult(parsed.Data.ResultType, parsed.Data.Result)
}

// Query runs an instant LogQL query (an instant query against Loki still
// returns the most recent matching entries up to limit, not one point like
// Prometheus's instant query -- this is Loki's own semantics, not a
// simplification here).
func (c *Client) Query(ctx context.Context, logql string, limit int, at time.Time) (Result, error) {
	v := url.Values{"query": {logql}}
	if limit > 0 {
		v.Set("limit", strconv.Itoa(limit))
	}
	if !at.IsZero() {
		v.Set("time", strconv.FormatInt(at.UnixNano(), 10))
	}
	return c.do(ctx, "/loki/api/v1/query", v)
}

// Probe adapts *Client to the shape every caller running it as a real,
// network-backed concurrent worker alongside a sequential snapshot-probe
// loop expects (query, limit) -> (lines, error) -- e.g.
// internal/planner.ExternalProbe, satisfied structurally with no import
// of that package needed here. Shared by every caller that wires a real
// Loki backend into an investigation this way (the k8g CLI's own
// `investigate --adaptive --loki-endpoint`, and the authenticated local
// API's equivalent operator-configured option), so the one real,
// previously CLI-only adapter is not duplicated per caller.
type Probe struct{ Client *Client }

func (p Probe) Query(ctx context.Context, query string, limit int) ([]string, error) {
	result, err := p.Client.Query(ctx, query, limit, time.Now())
	if err != nil {
		return nil, err
	}
	var lines []string
	for _, stream := range result.Streams {
		for _, entry := range stream.Entries {
			lines = append(lines, entry.Line)
		}
	}
	return lines, nil
}

// QueryRange runs a ranged LogQL query across real log/time-series data.
func (c *Client) QueryRange(ctx context.Context, logql string, start, end time.Time, limit int, step time.Duration) (Result, error) {
	if !end.After(start) {
		return Result{}, errors.New("query range requires end after start")
	}
	v := url.Values{
		"query": {logql},
		"start": {strconv.FormatInt(start.UnixNano(), 10)},
		"end":   {strconv.FormatInt(end.UnixNano(), 10)},
	}
	if limit > 0 {
		v.Set("limit", strconv.Itoa(limit))
	}
	if step > 0 {
		v.Set("step", strconv.FormatFloat(step.Seconds(), 'f', -1, 64))
	}
	return c.do(ctx, "/loki/api/v1/query_range", v)
}
