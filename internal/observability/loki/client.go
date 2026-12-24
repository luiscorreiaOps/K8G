// Package loki is a read-only LogQL client for an operator-configured
// Grafana Loki server. Results are decoded into typed values; log lines are
// untrusted data and are never interpreted.
package loki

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

	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/observability/podnames"
	"github.com/luiscorreiaOps/K8G/internal/observability/upstream"
)

// maxResponseBytes caps a response body regardless of what the server
// claims. It is higher than Prometheus's because log lines are larger than
// samples.
const maxResponseBytes = 64 << 20

type Client struct {
	BaseURL    string
	HTTPClient *http.Client
	// Headers are sent on every request, e.g. "X-Scope-OrgID" for
	// multi-tenant Loki. Values are never logged.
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

// LogEntry is one log line with Loki's nanosecond-precision timestamp.
type LogEntry struct {
	Timestamp time.Time `json:"timestamp"`
	Line      string    `json:"line"`
}

// Stream is one labeled log stream from a LogQL log query.
type Stream struct {
	Labels  map[string]string `json:"labels"`
	Entries []LogEntry        `json:"entries"`
}

// Sample and Series hold LogQL metric query results (e.g.
// `rate({job="x"}[5m])`), which Loki returns in Prometheus's vector/matrix
// shape. They are kept local so the two wire formats can evolve separately.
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
		// Log entries: nanosecond UNIX timestamp as a string.
		ns, err := strconv.ParseInt(ts, 10, 64)
		if err != nil {
			return time.Time{}, "", errors.New("malformed entry timestamp")
		}
		return time.Unix(0, ns).UTC(), v, nil
	case float64:
		// Metric samples: float seconds, as in Prometheus.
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
		client = &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect denied") }}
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
		return Result{}, fmt.Errorf("loki query failed: HTTP %d: %s", resp.StatusCode, upstream.Reason(body, upstream.Secrets(c.Headers)...))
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

// Query runs an instant LogQL query. Loki 3.x rejects instant queries for
// log selectors, so use QueryRange for log lines.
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

// Probe adapts *Client to the (query, limit) -> (lines, error) shape of
// internal/planner.ExternalProbe, used by investigations with a Loki backend.
//
// Lookback bounds the log window searched, ending now; zero uses
// DefaultProbeLookback. Probe runs a range query because Loki 3.x rejects
// instant queries for log selectors ("log queries are not supported as an
// instant query type").
type Probe struct {
	Client   *Client
	Lookback time.Duration
}

// DefaultProbeLookback is the log window a Probe searches when Lookback is
// unset: recent enough for the current failure, short enough to stay cheap.
const DefaultProbeLookback = 15 * time.Minute

// Labels returns the label names the Loki server indexes
// (/loki/api/v1/labels).
func (c *Client) Labels(ctx context.Context) ([]string, error) {
	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return nil, err
	}
	u.Path += "/loki/api/v1/labels"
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
		return nil, errors.New("loki response exceeded size budget")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("loki labels request failed: HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		Status string   `json:"status"`
		Data   []string `json:"data"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("invalid loki labels response: %w", err)
	}
	if parsed.Status != "success" {
		return nil, fmt.Errorf("loki labels request failed: status=%s", parsed.Status)
	}
	return parsed.Data, nil
}

// labelConventions lists, in preference order, the (namespace, Pod name)
// stream label pair each known Kubernetes log-shipping convention sets:
//   - Promtail, Grafana Agent/Alloy Kubernetes discovery relabeling, the
//     Loki Helm chart's defaults: namespace, pod;
//   - OpenTelemetry Collector / Grafana Alloy k8sattributes through Loki
//     3.x native OTLP ingestion: k8s_namespace_name, k8s_pod_name;
//   - Fluent Bit's and Fluentd's Loki outputs with Kubernetes metadata:
//     kubernetes_namespace_name, kubernetes_pod_name;
//   - other common relabeling/Vector conventions.
//
// Labels are always chosen as a pair from one convention: a Loki fed by
// several pipelines can index "pod" from one and "k8s_namespace_name" from
// another, and mixing them builds a selector no stream matches.
var labelConventions = [][2]string{
	{"namespace", "pod"},
	{"k8s_namespace_name", "k8s_pod_name"},
	{"kubernetes_namespace_name", "kubernetes_pod_name"},
	{"kubernetes_namespace", "kubernetes_pod"},
	{"namespace_name", "pod_name"},
	{"k8s_namespace", "k8s_pod"},
}

// isNamespaceLabel is the fallback for a namespace convention
// labelConventions does not list: a label whose name ends in "namespace"
// or "namespace_name" (e.g. "pod_namespace"), excluding OTel's
// service_namespace, which names a logical service namespace rather than a
// Kubernetes one.
func isNamespaceLabel(name string) bool {
	if name == "service_namespace" {
		return false
	}
	return strings.HasSuffix(name, "namespace") || strings.HasSuffix(name, "namespace_name")
}

// StreamLabels reports which stream labels this Loki server uses for a
// Kubernetes namespace and Pod name, read from the labels endpoint:
//  1. the first convention whose namespace and Pod labels are both indexed;
//  2. else the first convention whose namespace label alone is indexed;
//  3. else the alphabetically first label isNamespaceLabel accepts;
//  4. else (or when the list is unreadable) "namespace".
//
// pod is "" unless a complete pair was found (step 1).
func StreamLabels(ctx context.Context, c *Client) (namespace, pod string) {
	names, err := c.Labels(ctx)
	if err != nil {
		return labelConventions[0][0], ""
	}
	return streamLabels(names)
}

func streamLabels(names []string) (namespace, pod string) {
	indexed := map[string]bool{}
	for _, n := range names {
		indexed[n] = true
	}
	for _, pair := range labelConventions {
		if indexed[pair[0]] && indexed[pair[1]] {
			return pair[0], pair[1]
		}
	}
	for _, pair := range labelConventions {
		if indexed[pair[0]] {
			return pair[0], ""
		}
	}
	sorted := append([]string(nil), names...)
	sort.Strings(sorted)
	for _, n := range sorted {
		if isNamespaceLabel(n) {
			return n, ""
		}
	}
	return labelConventions[0][0], ""
}

// TargetQuery builds the LogQL query an investigation probe runs for one
// target. When the server indexes a Pod-name label, the selector matches
// the target's Pods (podnames.Pattern), since log lines rarely contain their
// Pod's name. Otherwise it uses the namespace selector plus a line filter on
// the target's name.
//
// Logs shipped only by OpenTelemetry SDKs through Loki's native OTLP
// ingestion, without the Collector's k8sattributes processor, carry no
// Kubernetes label at all; their stream is named by service_name, which
// deployments commonly set to the workload's name. When no namespace label
// is indexed but service_name is, a workload or Service target is looked up
// by that name instead of a namespace selector no stream has.
func TargetQuery(ctx context.Context, c *Client, kind, namespace, name string) string {
	names, err := c.Labels(ctx)
	if err != nil {
		names = nil
		logx.From(ctx).Named("probes").WarnEvery("loki-labels", "loki label list failed: %s; the logs probe guesses the namespace label instead of detecting it", labelsCause(err))
	}
	nsLabel, podLabel := streamLabels(names)
	if podLabel != "" {
		return fmt.Sprintf(`{%s=%q, %s=~%q}`, nsLabel, namespace, podLabel, podnames.Pattern(kind, name))
	}
	indexed := map[string]bool{}
	for _, n := range names {
		indexed[n] = true
	}
	if !indexed[nsLabel] && indexed["service_name"] {
		if kind == "Pod" {
			return fmt.Sprintf(`{service_name=~".+"} |= %q`, name)
		}
		return fmt.Sprintf(`{service_name=%q}`, name)
	}
	return fmt.Sprintf(`{%s=%q} |= %q`, nsLabel, namespace, name)
}

// labelsCause is err's text without the request URL a transport error
// carries.
func labelsCause(err error) string {
	var uerr *url.Error
	if errors.As(err, &uerr) {
		err = uerr.Err
	}
	return evidence.SafeText(err.Error(), 300)
}

func (p Probe) Query(ctx context.Context, query string, limit int) ([]string, error) {
	lookback := p.Lookback
	if lookback <= 0 {
		lookback = DefaultProbeLookback
	}
	end := time.Now()
	result, err := p.Client.QueryRange(ctx, query, end.Add(-lookback), end, limit, 0)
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

// QueryRange runs a LogQL range query. step applies to metric queries.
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
