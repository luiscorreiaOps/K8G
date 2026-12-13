// Package elasticsearch is a read-only log-search CLIENT against an
// existing, operator-configured Elasticsearch (or wire-compatible)
// cluster -- same posture as this project's other observability-backend
// clients (internal/observability/loki/prometheus/tempo): it only reads
// one of Elasticsearch's own stable HTTP APIs (the URI Search API),
// decodes it into typed values, and never writes, deletes or executes
// anything. A returned document's own fields are untrusted data from
// whatever shipped it there, never instructions.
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

// maxResponseBytes mirrors this project's other observability-backend
// clients' own bound -- the same defense-in-depth against an
// unexpectedly huge response, independent of whatever the server claims
// to send. A log search can legitimately return many sizable documents,
// so this is the same higher ceiling Loki uses.
const maxResponseBytes = 64 << 20

type Client struct {
	BaseURL string
	// Index is the index (or index pattern/alias, e.g. "logs-*") every
	// Search call reads from -- required at construction so a caller
	// cannot accidentally search every index on the cluster.
	Index      string
	HTTPClient *http.Client
	// Headers are sent on every request after this client is
	// constructed (set the field directly; New's signature is
	// unchanged). Exists for clusters that require their own auth
	// header (e.g. "Authorization: ApiKey ..."), same convention this
	// project's Loki/Tempo clients already use for their own
	// multi-tenant/authenticated backends. Values here are never
	// logged or echoed back.
	Headers map[string]string
}

// New validates baseURL (http/https, a host, no embedded credentials)
// and requires a non-empty index, returning a Client with a bounded
// default timeout if none is supplied.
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

// Hit is one decoded _search hit. Timestamp/Message are best-effort
// extractions from the document's own "@timestamp"/"message" fields
// (the conventional ECS field names Elasticsearch, Logstash, Filebeat
// and Fluent Bit all default to) -- Source always carries the complete
// raw document regardless of whether those two fields were present, so
// no information is lost when a document uses a different schema.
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

// escapeLuceneRange guards against query-string injection into the
// range clause Search appends: a value containing Lucene's own special
// characters (quotes, brackets, boolean operators) could otherwise
// widen or replace the intended time bound. start/end are always
// produced by this package itself from a time.Time, never from
// caller-supplied text, but this stays defense-in-depth independent of
// that.
func escapeLuceneRange(t time.Time) string {
	return strconv.FormatInt(t.UnixMilli(), 10)
}

// Search runs a real Elasticsearch URI Search API query (Lucene query
// string syntax, e.g. "message:timeout" or "*" for everything) and
// returns a bounded (limit, default 20, capped at 200) list of matching
// documents in the cluster's own relevance-score order -- this package
// deliberately never forces a sort (e.g. by "@timestamp"), since not
// every index maps that field, and a forced sort would error on those
// that don't. start/end are optional (zero value omits the bound); when
// supplied, they are ANDed onto query as a millisecond-epoch range
// clause against "@timestamp".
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

// probeSearchWindow bounds Probe's own Search call to a fixed, bounded
// recent window ending now -- same "bounded, read-only, recent" posture
// as this project's Tempo probe.
const probeSearchWindow = 15 * time.Minute

// Probe adapts *Client to the shape every caller running it as a real,
// network-backed concurrent worker alongside a sequential snapshot-probe
// loop expects (query, limit) -> (lines, error) -- e.g.
// internal/planner.ExternalProbe, satisfied structurally with no import
// of that package needed here. Shared by every caller that wires a real
// Elasticsearch backend into an investigation this way (the k8g CLI's
// own `investigate --adaptive --elasticsearch-endpoint`, and the
// authenticated local API's/MCP server's equivalent operator-configured
// option).
type Probe struct{ Client *Client }

func (p Probe) Query(ctx context.Context, query string, limit int) ([]string, error) {
	now := time.Now()
	hits, err := p.Client.Search(ctx, query, now.Add(-probeSearchWindow), now, limit)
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
