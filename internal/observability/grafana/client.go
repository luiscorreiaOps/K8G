// Package grafana is a read-only CLIENT against an existing, operator-
// configured Grafana server -- same posture as
// internal/observability/prometheus and internal/observability/loki: it
// only reads two of Grafana's own stable HTTP APIs (alert rule evaluation
// state, and dashboard search), decodes them into typed values, and never
// executes, alerts, or writes anything. Unlike those two siblings, most
// real Grafana deployments reject anonymous API access entirely, so this
// client (unlike its siblings) takes an explicit bearer Token -- a Grafana
// service account token or API key the caller already holds, never
// something this project mints or stores.
package grafana

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// maxResponseBytes mirrors the same defense-in-depth bound used by this
// project's other observability-backend clients, independent of whatever
// the server claims to send.
const maxResponseBytes = 16 << 20

type Client struct {
	BaseURL    string
	Token      string
	HTTPClient *http.Client
	// Headers are sent on every request after this client is constructed
	// (set the field directly; New's signature is unchanged), applied
	// before Token's own Authorization header so an explicit Token always
	// wins if both are set. Exists for anything beyond the single bearer
	// token this client already models explicitly. Values here are never
	// logged or echoed back.
	Headers map[string]string
}

// New validates baseURL (http/https, a host, no embedded credentials) and
// returns a Client with a bounded default timeout if none is supplied.
// token may be empty for a Grafana instance with anonymous Viewer access
// enabled for these specific read endpoints; most real deployments require
// one.
func New(baseURL, token string, timeout time.Duration) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return nil, errors.New("grafana base URL must be a plain http/https origin")
	}
	if timeout <= 0 || timeout > 60*time.Second {
		timeout = 15 * time.Second
	}
	return &Client{BaseURL: baseURL, Token: token, HTTPClient: &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect denied") }}}, nil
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
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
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
		return nil, errors.New("grafana response exceeded size budget")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("grafana request failed: %s: %s", resp.Status, string(body))
	}
	return body, nil
}

// AlertRule is one rule's current evaluation state, decoded from
// Grafana's own Prometheus-rules-API-compatible endpoint
// (/api/prometheus/grafana/api/v1/rules) -- the same contract Grafana
// exposes for its unified alerting regardless of which datasource(s) the
// underlying rule queries. State is one of "firing", "pending" or
// "inactive"; Health is "ok", "error" or "nodata".
type AlertRule struct {
	Name           string            `json:"name"`
	Folder         string            `json:"folder"`
	State          string            `json:"state"`
	Health         string            `json:"health"`
	LastError      string            `json:"lastError,omitempty"`
	ActiveAt       string            `json:"activeAt,omitempty"`
	Labels         map[string]string `json:"labels,omitempty"`
	LastEvaluation string            `json:"lastEvaluation,omitempty"`
}

type rulesResponse struct {
	Status string `json:"status"`
	Data   struct {
		Groups []struct {
			Name  string `json:"name"`
			File  string `json:"file"`
			Rules []struct {
				Name           string            `json:"name"`
				State          string            `json:"state"`
				Health         string            `json:"health"`
				LastError      string            `json:"lastError"`
				ActiveAt       string            `json:"activeAt"`
				Labels         map[string]string `json:"labels"`
				LastEvaluation string            `json:"lastEvaluation"`
			} `json:"rules"`
		} `json:"groups"`
	} `json:"data"`
}

// ListAlertRules returns every alert rule's current evaluation state
// across every folder/group Grafana's unified alerting knows about. An
// empty result is not evidence that nothing is configured -- it may just
// as well mean the token's role cannot see any rule group.
func (c *Client) ListAlertRules(ctx context.Context) ([]AlertRule, error) {
	body, err := c.get(ctx, "/api/prometheus/grafana/api/v1/rules", nil)
	if err != nil {
		return nil, err
	}
	var parsed rulesResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("invalid grafana rules response: %w", err)
	}
	if parsed.Status != "success" {
		return nil, fmt.Errorf("grafana rules query failed: status=%s", parsed.Status)
	}
	var out []AlertRule
	for _, g := range parsed.Data.Groups {
		folder := g.File
		if folder == "" {
			folder = g.Name
		}
		for _, r := range g.Rules {
			out = append(out, AlertRule{
				Name: r.Name, Folder: folder, State: r.State, Health: r.Health,
				LastError: r.LastError, ActiveAt: r.ActiveAt, Labels: r.Labels, LastEvaluation: r.LastEvaluation,
			})
		}
	}
	return out, nil
}

// DashboardHit is one /api/search result -- a real, clickable Grafana
// dashboard, never a claim that it covers any specific resource.
type DashboardHit struct {
	UID         string   `json:"uid"`
	Title       string   `json:"title"`
	URL         string   `json:"url"`
	FolderTitle string   `json:"folderTitle,omitempty"`
	Tags        []string `json:"tags,omitempty"`
}

// SearchDashboards runs a real Grafana dashboard search (the same
// endpoint Grafana's own UI search box uses) and returns a bounded
// (limit, default 20, capped at 100) list of matches. query may be empty
// to list recent/starred dashboards per Grafana's own default ordering.
func (c *Client) SearchDashboards(ctx context.Context, query string, limit int) ([]DashboardHit, error) {
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	v := url.Values{"type": {"dash-db"}, "limit": {fmt.Sprintf("%d", limit)}}
	if query != "" {
		v.Set("query", query)
	}
	body, err := c.get(ctx, "/api/search", v)
	if err != nil {
		return nil, err
	}
	var hits []struct {
		UID         string   `json:"uid"`
		Title       string   `json:"title"`
		URL         string   `json:"url"`
		FolderTitle string   `json:"folderTitle"`
		Tags        []string `json:"tags"`
	}
	if err := json.Unmarshal(body, &hits); err != nil {
		return nil, fmt.Errorf("invalid grafana search response: %w", err)
	}
	out := make([]DashboardHit, 0, len(hits))
	for _, h := range hits {
		out = append(out, DashboardHit{UID: h.UID, Title: h.Title, URL: h.URL, FolderTitle: h.FolderTitle, Tags: h.Tags})
	}
	return out, nil
}

// joinPath joins baseURL and p (an absolute "/..." path) correctly
// regardless of a trailing slash on baseURL -- shared by DashboardLink
// and (*Client).ProxyURL so both build a URL the exact same way.
func joinPath(baseURL, p string) string {
	b := baseURL
	for len(b) > 0 && b[len(b)-1] == '/' {
		b = b[:len(b)-1]
	}
	if len(p) == 0 || p[0] != '/' {
		p = "/" + p
	}
	return b + p
}

// DashboardLink builds a direct link to a dashboard from its own
// /api/search result -- no additional request, just baseURL+hit.URL
// joined correctly regardless of a trailing slash on either side. Grafana
// itself already returns URL as an absolute path (e.g. "/d/<uid>/<slug>"),
// so this is never a guess at Grafana's own URL scheme.
func DashboardLink(baseURL string, hit DashboardHit) string {
	return joinPath(baseURL, hit.URL)
}

// Datasource is one Grafana-configured datasource, decoded from
// /api/datasources -- enough to know what UID to pass ProxyURL and which
// wire format (Type) it actually speaks, never a claim that the
// datasource is reachable or correctly provisioned.
type Datasource struct {
	UID  string `json:"uid"`
	Name string `json:"name"`
	// Type is Grafana's own datasource plugin ID, e.g. "loki",
	// "prometheus", "tempo" -- whatever the operator configured Grafana
	// with, not something this project infers.
	Type string `json:"type"`
}

// ListDatasources returns every datasource this token's role can see,
// exactly as Grafana's own datasource list shows it. An empty result is
// not evidence that nothing is configured -- the token's role may simply
// lack permission to list datasources.
func (c *Client) ListDatasources(ctx context.Context) ([]Datasource, error) {
	body, err := c.get(ctx, "/api/datasources", nil)
	if err != nil {
		return nil, err
	}
	var raw []struct {
		UID  string `json:"uid"`
		Name string `json:"name"`
		Type string `json:"type"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("invalid grafana datasources response: %w", err)
	}
	out := make([]Datasource, 0, len(raw))
	for _, d := range raw {
		out = append(out, Datasource{UID: d.UID, Name: d.Name, Type: d.Type})
	}
	return out, nil
}

// ProxyURL builds the base URL of Grafana's own datasource-proxy API for
// one datasource UID (/api/datasources/proxy/uid/<uid>): Grafana forwards
// everything under this prefix byte-for-byte to the underlying
// datasource's own native API, unmodified. This project never
// reimplements a second decoder for a wire format it already has one
// for -- passing this URL (plus this Client's own Authorization header)
// as the base URL of internal/observability/loki.New or
// internal/observability/prometheus.New reuses that exact, already-tested
// decode logic to query a Grafana-managed Loki/Prometheus datasource
// instead of talking to it directly. Any other Grafana datasource Type
// (Elasticsearch, InfluxDB, CloudWatch, ...) has no such decoder in this
// project and is deliberately never guessed at.
func (c *Client) ProxyURL(uid string) string {
	return joinPath(c.BaseURL, "/api/datasources/proxy/uid/"+uid)
}
