// Package grafana is a read-only client for an operator-configured Grafana
// server: alert rule state, dashboard search and the datasource list, plus
// datasource proxy URLs. Most Grafana deployments reject anonymous API
// access, so the client takes a bearer Token (a service account token or
// API key the caller already holds).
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

	"github.com/luiscorreiaOps/K8G/internal/observability/upstream"
)

// maxResponseBytes caps a response body regardless of what the server
// claims.
const maxResponseBytes = 16 << 20

type Client struct {
	BaseURL    string
	Token      string
	HTTPClient *http.Client
	// Headers are sent on every request. They are applied before Token, so
	// Token wins over an Authorization header here. Values are never logged.
	Headers map[string]string
}

// New validates baseURL (http/https, a host, no embedded credentials). A
// timeout outside (0, 60s] defaults to 15s. token may be empty when
// anonymous Viewer access is enabled.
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
		return nil, errors.New("grafana response exceeded size budget")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, upstream.Error("grafana", resp.StatusCode, body, upstream.Secrets(c.Headers, c.Token)...)
	}
	return body, nil
}

// AlertRule is one rule's evaluation state from Grafana's
// Prometheus-compatible unified alerting endpoint
// (/api/prometheus/grafana/api/v1/rules). State is "firing", "pending" or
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

// ListAlertRules returns the evaluation state of every alert rule visible
// to the token. An empty result may mean the token cannot see any rule
// group.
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

// DashboardHit is one /api/search result. A hit does not imply the
// dashboard covers any particular resource.
type DashboardHit struct {
	UID         string   `json:"uid"`
	Title       string   `json:"title"`
	URL         string   `json:"url"`
	FolderTitle string   `json:"folderTitle,omitempty"`
	Tags        []string `json:"tags,omitempty"`
}

// SearchDashboards searches dashboards (/api/search). limit defaults to 20
// and is capped at 100; an empty query lists dashboards in Grafana's
// default order.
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

// joinPath joins baseURL and the path p regardless of trailing or leading
// slashes.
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

// DashboardLink builds a dashboard link from baseURL and the hit's URL,
// which Grafana returns as an absolute path (e.g. "/d/<uid>/<slug>").
func DashboardLink(baseURL string, hit DashboardHit) string {
	return joinPath(baseURL, hit.URL)
}

// Datasource is one entry from /api/datasources: the UID to pass to
// ProxyURL and the wire format it speaks. It says nothing about
// reachability.
type Datasource struct {
	UID  string `json:"uid"`
	Name string `json:"name"`
	// Type is Grafana's datasource plugin ID, e.g. "loki", "prometheus",
	// "tempo".
	Type string `json:"type"`
}

// ListDatasources returns the datasources visible to the token. An empty
// result may mean the token lacks permission to list them.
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

// ProxyURL returns the datasource proxy base URL for uid
// (/api/datasources/proxy/uid/<uid>), which Grafana forwards unmodified to
// the datasource's native API. Passing it, with this Client's Authorization
// header, as the base URL of e.g. loki.New or prometheus.New queries a
// Grafana-managed datasource with the existing decoders.
func (c *Client) ProxyURL(uid string) string {
	return joinPath(c.BaseURL, "/api/datasources/proxy/uid/"+uid)
}
