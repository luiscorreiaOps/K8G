// Package github implements the narrow GitHub Pull Request API operation
// required by gitops-pr. It does not push branches, merge requests or
// manage repository settings.
package github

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
		return nil, errors.New("github base URL must be a plain http/https URL without credentials, query or fragment")
	}
	if u.Scheme == "http" && u.Hostname() != "localhost" && (net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).IsLoopback()) {
		return nil, errors.New("github requires HTTPS except for loopback development hosts")
	}
	if token == "" {
		return nil, errors.New("github requires a token")
	}
	if timeout <= 0 || timeout > 60*time.Second {
		timeout = 15 * time.Second
	}
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), Token: token, HTTPClient: &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect denied") }}}, nil
}

func (c *Client) CreatePullRequest(ctx context.Context, pr prprovider.Request) (prprovider.PullRequest, error) {
	if pr.Owner == "" || pr.Repository == "" || pr.Head == "" || pr.Base == "" || pr.Title == "" {
		return prprovider.PullRequest{}, errors.New("github: owner, repository, head, base and title are required")
	}
	payload, err := json.Marshal(map[string]string{"head": pr.Head, "base": pr.Base, "title": pr.Title, "body": pr.Body})
	if err != nil {
		return prprovider.PullRequest{}, err
	}
	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return prprovider.PullRequest{}, err
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/repos/" + url.PathEscape(pr.Owner) + "/" + url.PathEscape(pr.Repository) + "/pulls"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(payload))
	if err != nil {
		return prprovider.PullRequest{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.Token)
	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect denied") }}
	}
	resp, err := client.Do(req)
	if err != nil {
		return prprovider.PullRequest{}, prprovider.Ambiguous("github", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return prprovider.PullRequest{}, prprovider.Ambiguous("github", err)
	}
	if len(raw) > maxResponseBytes {
		return prprovider.PullRequest{}, errors.New("github response exceeded size budget")
	}
	if resp.StatusCode != http.StatusCreated {
		return prprovider.PullRequest{}, fmt.Errorf("github pull request creation failed: %s: %s", resp.Status, string(raw))
	}
	var result struct {
		Number int    `json:"number"`
		URL    string `json:"html_url"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return prprovider.PullRequest{}, fmt.Errorf("invalid github response: %w", err)
	}
	if result.Number <= 0 || result.URL == "" {
		return prprovider.PullRequest{}, errors.New("github response omitted pull request number or URL")
	}
	return prprovider.PullRequest{Number: result.Number, URL: result.URL}, nil
}

// FindOpenPullRequest looks up an existing open pull request for head,
// using GitHub's own head filter (owner:branch, scoped to this repo's
// default branch namespace since head is always a branch of this same
// repository in this project's usage).
func (c *Client) FindOpenPullRequest(ctx context.Context, owner, repository, head string) (prprovider.PullRequest, bool, error) {
	if owner == "" || repository == "" || head == "" {
		return prprovider.PullRequest{}, false, errors.New("github: owner, repository and head are required")
	}
	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return prprovider.PullRequest{}, false, err
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repository) + "/pulls"
	q := u.Query()
	q.Set("state", "open")
	q.Set("head", owner+":"+head)
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return prprovider.PullRequest{}, false, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("Authorization", "Bearer "+c.Token)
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
		return prprovider.PullRequest{}, false, errors.New("github response exceeded size budget")
	}
	if resp.StatusCode != http.StatusOK {
		return prprovider.PullRequest{}, false, fmt.Errorf("github pull request lookup failed: %s: %s", resp.Status, string(raw))
	}
	var results []struct {
		Number int    `json:"number"`
		URL    string `json:"html_url"`
	}
	if err := json.Unmarshal(raw, &results); err != nil {
		return prprovider.PullRequest{}, false, fmt.Errorf("invalid github response: %w", err)
	}
	if len(results) == 0 {
		return prprovider.PullRequest{}, false, nil
	}
	if results[0].Number <= 0 || results[0].URL == "" {
		return prprovider.PullRequest{}, false, errors.New("github response omitted pull request number or URL")
	}
	return prprovider.PullRequest{Number: results[0].Number, URL: results[0].URL}, true, nil
}
