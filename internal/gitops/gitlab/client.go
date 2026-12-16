// Package gitlab implements only the GitLab Merge Request API operation
// required by gitops-pr. It does not push branches, merge requests or
// change repository settings.
package gitlab

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/gitops/prprovider"
)

const maxResponseBytes = 1 << 20

type Client struct {
	BaseURL    string
	Token      string
	HTTPClient *http.Client
}

func New(baseURL, token string, timeout time.Duration) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("gitlab base URL must be a plain http/https URL without credentials, query or fragment")
	}
	if u.Scheme == "http" && u.Hostname() != "localhost" && (net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).IsLoopback()) {
		return nil, errors.New("gitlab requires HTTPS except for loopback development hosts")
	}
	if token == "" {
		return nil, errors.New("gitlab requires a token")
	}
	if timeout <= 0 || timeout > 60*time.Second {
		timeout = 15 * time.Second
	}
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), Token: token, HTTPClient: &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect denied") }}}, nil
}

func (c *Client) CreatePullRequest(ctx context.Context, pr prprovider.Request) (prprovider.PullRequest, error) {
	if pr.Owner == "" || pr.Repository == "" || pr.Head == "" || pr.Base == "" || pr.Title == "" {
		return prprovider.PullRequest{}, errors.New("gitlab: owner, repository, head, base and title are required")
	}
	payload, err := json.Marshal(map[string]string{"source_branch": pr.Head, "target_branch": pr.Base, "title": pr.Title, "description": pr.Body})
	if err != nil {
		return prprovider.PullRequest{}, err
	}
	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return prprovider.PullRequest{}, err
	}
	project := pr.Owner + "/" + pr.Repository
	pathSuffix := "/projects/" + url.PathEscape(project) + "/merge_requests"
	basePath := strings.TrimRight(u.Path, "/")
	escapedBasePath := strings.TrimRight((&url.URL{Path: basePath}).EscapedPath(), "/")
	u.Path = basePath + "/projects/" + project + "/merge_requests"
	u.RawPath = escapedBasePath + pathSuffix
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(payload))
	if err != nil {
		return prprovider.PullRequest{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("PRIVATE-TOKEN", c.Token)
	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect denied") }}
	}
	resp, err := client.Do(req)
	if err != nil {
		return prprovider.PullRequest{}, prprovider.Ambiguous("gitlab", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return prprovider.PullRequest{}, prprovider.Ambiguous("gitlab", err)
	}
	if len(raw) > maxResponseBytes {
		return prprovider.PullRequest{}, errors.New("gitlab response exceeded size budget")
	}
	if resp.StatusCode != http.StatusCreated {
		return prprovider.PullRequest{}, fmt.Errorf("gitlab merge request creation failed: %s: %s", resp.Status, string(raw))
	}
	var result struct {
		IID int    `json:"iid"`
		URL string `json:"web_url"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return prprovider.PullRequest{}, fmt.Errorf("invalid gitlab response: %w", err)
	}
	if result.IID <= 0 || result.URL == "" {
		return prprovider.PullRequest{}, errors.New("gitlab response omitted merge request IID or URL")
	}
	return prprovider.PullRequest{Number: result.IID, URL: result.URL}, nil
}

// FindOpenPullRequest looks up an existing opened merge request for
// head, using GitLab's own source_branch filter scoped to this project.
func (c *Client) FindOpenPullRequest(ctx context.Context, owner, repository, head string) (prprovider.PullRequest, bool, error) {
	if owner == "" || repository == "" || head == "" {
		return prprovider.PullRequest{}, false, errors.New("gitlab: owner, repository and head are required")
	}
	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return prprovider.PullRequest{}, false, err
	}
	project := owner + "/" + repository
	pathSuffix := "/projects/" + url.PathEscape(project) + "/merge_requests"
	basePath := strings.TrimRight(u.Path, "/")
	escapedBasePath := strings.TrimRight((&url.URL{Path: basePath}).EscapedPath(), "/")
	u.Path = basePath + "/projects/" + project + "/merge_requests"
	u.RawPath = escapedBasePath + pathSuffix
	q := url.Values{}
	q.Set("state", "opened")
	q.Set("source_branch", head)
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return prprovider.PullRequest{}, false, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("PRIVATE-TOKEN", c.Token)
	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect denied") }}
	}
	resp, err := client.Do(req)
	if err != nil {
		return prprovider.PullRequest{}, false, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return prprovider.PullRequest{}, false, err
	}
	if len(raw) > maxResponseBytes {
		return prprovider.PullRequest{}, false, errors.New("gitlab response exceeded size budget")
	}
	if resp.StatusCode != http.StatusOK {
		return prprovider.PullRequest{}, false, fmt.Errorf("gitlab merge request lookup failed: %s: %s", resp.Status, string(raw))
	}
	var results []struct {
		IID int    `json:"iid"`
		URL string `json:"web_url"`
	}
	if err := json.Unmarshal(raw, &results); err != nil {
		return prprovider.PullRequest{}, false, fmt.Errorf("invalid gitlab response: %w", err)
	}
	if len(results) == 0 {
		return prprovider.PullRequest{}, false, nil
	}
	if results[0].IID <= 0 || results[0].URL == "" {
		return prprovider.PullRequest{}, false, errors.New("gitlab response omitted merge request IID or URL")
	}
	return prprovider.PullRequest{Number: results[0].IID, URL: results[0].URL}, true, nil
}
