// Package prometheus is a read-only PromQL client for an
// operator-configured Prometheus-compatible server. (internal/metrics, by
// contrast, renders K8G's own results as exposition text.) Results are
// untrusted data decoded into typed values.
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

	"github.com/luiscorreiaOps/K8G/internal/observability/upstream"
)

// ErrResponseTooLarge is returned when a response exceeds the size
// budget; a caller that reads in pieces can retry with a smaller one.
var ErrResponseTooLarge = errors.New("prometheus response exceeded size budget")

// maxResponseBytes caps a response body regardless of what the server
// claims.
const maxResponseBytes = 16 << 20

type Client struct {
	BaseURL    string
	HTTPClient *http.Client
	// Headers are sent on every request, e.g. "X-Scope-OrgID" for Grafana
	// Mimir. Values are never logged.
	Headers map[string]string
}

// New validates baseURL (http/https, a host, no embedded credentials). A
// timeout outside (0, 60s] defaults to 15s.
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

// Sample is one (timestamp, value) point. Value is the string Prometheus
// sent (strings preserve full precision and "NaN"/"+Inf"/"-Inf"); Float is
// a best-effort parse.
type Sample struct {
	Timestamp time.Time `json:"timestamp"`
	Value     string    `json:"value"`
	Float     float64   `json:"float"`
}

// Series is one labeled time series: one Sample for a "vector" result,
// several for a "matrix" result.
type Series struct {
	Metric  map[string]string `json:"metric"`
	Samples []Sample          `json:"samples"`
}

// Result is the decoded data.result payload. ResultType is one of the four
// PromQL result types: Series holds "vector" and "matrix", Scalar holds
// "scalar" and StringValue holds "string".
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
		client = &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect denied") }}
	}
	resp, err := doWithRetry(ctx, client, req)
	if err != nil {
		return Result{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return Result{}, err
	}
	if len(body) > maxResponseBytes {
		return Result{}, ErrResponseTooLarge
	}
	var parsed apiResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		// Prometheus answers errors with a JSON body; a proxy or a
		// gateway in front of it may not, and its status is then the
		// only cause there is.
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return Result{}, fmt.Errorf("prometheus answered HTTP %d with a body that is not a Prometheus API response", resp.StatusCode)
		}
		return Result{}, fmt.Errorf("invalid prometheus response: %w", err)
	}
	if parsed.Status != "success" {
		return Result{}, fmt.Errorf("prometheus query failed: %s: %s", upstream.Clean(parsed.ErrorType), upstream.Clean(parsed.Error, upstream.Secrets(c.Headers)...))
	}
	return decodeResult(parsed.Data.ResultType, parsed.Data.Result)
}

// Query runs an instant PromQL query at time at; zero lets the server use
// its current time.
func (c *Client) Query(ctx context.Context, query string, at time.Time) (Result, error) {
	v := url.Values{"query": {query}}
	if !at.IsZero() {
		v.Set("time", strconv.FormatInt(at.Unix(), 10))
	}
	return c.do(ctx, "/api/v1/query", v)
}

// Probe adapts *Client to the (query, limit) -> (lines, error) shape of
// internal/planner.ExternalProbe, running an instant query and rendering
// each sample as one plain-text line.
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

// QueryRange runs a PromQL range query, returning each series' samples
// between start and end.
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

// doWithRetry sends a GET, retrying once after a short pause when no HTTP
// response arrived (connection reset, refused, dial timeout): a load
// balancer or tunnel in front of the backend often drops one connection.
// Any HTTP response is final, and a done ctx stops immediately. The error
// omits the request URL, whose encoded query would crowd out the cause in
// length-capped reports.
func doWithRetry(ctx context.Context, client *http.Client, req *http.Request) (*http.Response, error) {
	resp, err := client.Do(req)
	if err == nil {
		return resp, nil
	}
	select {
	case <-ctx.Done():
		return nil, withoutURL(err)
	case <-time.After(250 * time.Millisecond):
	}
	resp, err = client.Do(req.Clone(ctx))
	if err != nil {
		return nil, withoutURL(err)
	}
	return resp, nil
}

func withoutURL(err error) error {
	var uerr *url.Error
	if errors.As(err, &uerr) {
		return fmt.Errorf("prometheus request failed: %w", uerr.Err)
	}
	return err
}
