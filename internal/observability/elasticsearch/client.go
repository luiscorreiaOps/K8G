// Package elasticsearch is a read-only log-search client for an
// operator-configured Elasticsearch (or wire-compatible) cluster. It uses
// only the URI Search API and decodes results into typed values; document
// fields are untrusted data.
package elasticsearch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// maxResponseBytes caps a response body regardless of what the server
// claims; log documents can be large, so it matches Loki's ceiling.
const maxResponseBytes = 64 << 20

type Client struct {
	BaseURL string
	// Index is the index, pattern or alias (e.g. "logs-*") searched. It is
	// required so a caller cannot search every index by accident.
	Index      string
	HTTPClient *http.Client
	// Headers are sent on every request, e.g. "Authorization: ApiKey ...".
	// Values are never logged.
	Headers map[string]string
}

// New validates baseURL (http/https, a host, no embedded credentials) and
// requires a non-empty index. A timeout outside (0, 60s] defaults to 15s.
func New(baseURL, index string, timeout time.Duration) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return nil, errors.New("elasticsearch base URL must be a plain http/https origin")
	}
	if index == "" {
		return nil, errors.New("elasticsearch client requires a non-empty index")
	}
	if timeout <= 0 || timeout > 60*time.Second {
		timeout = 15 * time.Second
	}
	return &Client{
		BaseURL: baseURL, Index: index,
		HTTPClient: &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect denied") }},
	}, nil
}

// Hit is one _search hit. Timestamp and Message are best-effort reads of
// the ECS "@timestamp" and "message" fields; Source always holds the full
// document.
type Hit struct {
	Index     string         `json:"index"`
	ID        string         `json:"id"`
	Timestamp time.Time      `json:"timestamp,omitempty"`
	Message   string         `json:"message,omitempty"`
	Source    map[string]any `json:"source"`
}

type searchResponse struct {
	Hits struct {
		Hits []struct {
			Index  string         `json:"_index"`
			ID     string         `json:"_id"`
			Source map[string]any `json:"_source"`
		} `json:"hits"`
	} `json:"hits"`
}

type errorResponse struct {
	Error struct {
		Reason string `json:"reason"`
		Type   string `json:"type"`
	} `json:"error"`
}

func (c *Client) do(ctx context.Context, query url.Values) ([]byte, error) {
	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return nil, err
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/" + url.PathEscape(c.Index) + "/_search"
	u.RawQuery = query.Encode()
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
		return nil, errors.New("elasticsearch response exceeded size budget")
	}
	if resp.StatusCode != http.StatusOK {
		var parsedErr errorResponse
		if json.Unmarshal(body, &parsedErr) == nil && parsedErr.Error.Reason != "" {
			return nil, fmt.Errorf("elasticsearch query failed: HTTP %d: %s: %s", resp.StatusCode, parsedErr.Error.Type, parsedErr.Error.Reason)
		}
		return nil, fmt.Errorf("elasticsearch query failed: HTTP %d: %s", resp.StatusCode, string(body))
	}
	return body, nil
}

func extractTimestamp(source map[string]any) time.Time {
	raw, ok := source["@timestamp"]
	if !ok {
		return time.Time{}
	}
	s, ok := raw.(string)
	if !ok {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

func extractMessage(source map[string]any) string {
	if raw, ok := source["message"]; ok {
		if s, ok := raw.(string); ok {
			return s
		}
	}
	return ""
}

// escapeLuceneRange renders t as epoch milliseconds. The result is only
// digits, so it cannot inject Lucene syntax into the range clause.
func escapeLuceneRange(t time.Time) string {
	return strconv.FormatInt(t.UnixMilli(), 10)
}

// Search runs a URI Search API query in Lucene syntax (e.g.
// "message:timeout", or "*"). limit defaults to 20 and is capped at 200.
// Results keep relevance order: sorting by "@timestamp" would fail on
// indices that do not map it. A non-zero start or end is ANDed onto query
// as an epoch-millisecond range on "@timestamp".
func (c *Client) Search(ctx context.Context, query string, start, end time.Time, limit int) ([]Hit, error) {
	if query == "" {
		return nil, errors.New("elasticsearch search requires a query, e.g. *")
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 200 {
		limit = 200
	}
	q := query
	if !start.IsZero() || !end.IsZero() {
		from := "*"
		if !start.IsZero() {
			from = escapeLuceneRange(start)
		}
		to := "*"
		if !end.IsZero() {
			to = escapeLuceneRange(end)
		}
		q = fmt.Sprintf("(%s) AND @timestamp:[%s TO %s]", query, from, to)
	}
	v := url.Values{"q": {q}, "size": {strconv.Itoa(limit)}}
	body, err := c.do(ctx, v)
	if err != nil {
		return nil, err
	}
	var parsed searchResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("invalid elasticsearch response: %w", err)
	}
	out := make([]Hit, 0, len(parsed.Hits.Hits))
	for _, h := range parsed.Hits.Hits {
		out = append(out, Hit{
			Index: h.Index, ID: h.ID, Source: h.Source,
			Timestamp: extractTimestamp(h.Source), Message: extractMessage(h.Source),
		})
	}
	return out, nil
}

// probeSearchWindow is the recent window, ending now, that Probe searches.
const probeSearchWindow = 15 * time.Minute

// Probe adapts *Client to the (query, limit) -> (lines, error) shape of
// internal/planner.ExternalProbe.
// Probe searches the recent window ending now: Lookback, or
// probeSearchWindow when zero.
type Probe struct {
	Client   *Client
	Lookback time.Duration
}

func (p Probe) Query(ctx context.Context, query string, limit int) ([]string, error) {
	window := p.Lookback
	if window <= 0 {
		window = probeSearchWindow
	}
	now := time.Now()
	hits, err := p.Client.Search(ctx, query, now.Add(-window), now, limit)
	if err != nil {
		return nil, err
	}
	lines := make([]string, 0, len(hits))
	for _, h := range hits {
		ts := h.Timestamp
		msg := h.Message
		if msg == "" {
			if raw, err := json.Marshal(h.Source); err == nil {
				msg = string(raw)
			}
		}
		if ts.IsZero() {
			lines = append(lines, fmt.Sprintf("%s %s", h.Index, msg))
			continue
		}
		lines = append(lines, fmt.Sprintf("%s %s %s", ts.Format(time.RFC3339), h.Index, msg))
	}
	return lines, nil
}
