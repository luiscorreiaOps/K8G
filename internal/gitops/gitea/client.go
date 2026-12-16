// Package gitea is a minimal client for the one Gitea REST API call this
// project needs: opening a pull request for a branch internal/gitops
// already pushed. Same posture as this project's other external-backend
// clients (internal/observability/*): a thin, explicit, bounded-response
// HTTP client, never a general-purpose SDK. Gitea's API is also what
// Forgejo (a Gitea fork many self-hosted instances run today) and
// several other self-hosted Git hosts implement compatibly; GitHub/GitLab
// each have their own, different pull/merge-request APIs and would need
// their own sibling client here, not a shared one guessed at from this
// one's shape.
package gitea

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/gitops/prprovider"
)

// maxResponseBytes mirrors the same defense-in-depth bound used by this
// project's other external-backend clients.
const maxResponseBytes = 1 << 20

type Client struct {
	BaseURL    string
	Token      string
	HTTPClient *http.Client
}

// New validates baseURL (http/https, a host, no embedded credentials) and
// returns a Client with a bounded default timeout if none is supplied.
func New(baseURL, token string, timeout time.Duration) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return nil, errors.New("gitea base URL must be a plain http/https origin")
	}
	if token == "" {
		return nil, errors.New("gitea requires a token")
	}
	if timeout <= 0 || timeout > 60*time.Second {
		timeout = 15 * time.Second
	}
	return &Client{BaseURL: baseURL, Token: token, HTTPClient: &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect denied") }}}, nil
}

// PullRequest is the subset of Gitea's own pull request response this
// project reads back -- enough to report a real, clickable result,
// never a claim the PR was merged or will be (that is for a human, or a
// separate real merge call, to decide).
type PullRequest struct {
	Number int    `json:"number"`
	URL    string `json:"html_url"`
	State  string `json:"state"`
}

// OpenPullRequest opens a real pull request from head into base in
// owner/repo, titled title with body as its description. Both head and
// base are branch names already pushed to this same repo (Gitea's own
// "create pull request" API does not itself push anything).
func (c *Client) OpenPullRequest(ctx context.Context, owner, repo, head, base, title, body string) (PullRequest, error) {
	if owner == "" || repo == "" || head == "" || base == "" || title == "" {
		return PullRequest{}, errors.New("gitea: owner, repo, head, base and title are all required")
	}
	payload, err := json.Marshal(map[string]string{"head": head, "base": base, "title": title, "body": body})
	if err != nil {
		return PullRequest{}, err
	}
	path := fmt.Sprintf("/api/v1/repos/%s/%s/pulls", url.PathEscape(owner), url.PathEscape(repo))
	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return PullRequest{}, err
	}
	u.Path = u.Path + path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(payload))
	if err != nil {
		return PullRequest{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "token "+c.Token)
	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return PullRequest{}, prprovider.Ambiguous("gitea", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return PullRequest{}, prprovider.Ambiguous("gitea", err)
	}
	if len(raw) > maxResponseBytes {
		return PullRequest{}, errors.New("gitea response exceeded size budget")
	}
	if resp.StatusCode != http.StatusCreated {
		return PullRequest{}, fmt.Errorf("gitea pull request creation failed: %s: %s", resp.Status, string(raw))
	}
	var pr PullRequest
	if err := json.Unmarshal(raw, &pr); err != nil {
		return PullRequest{}, fmt.Errorf("invalid gitea response: %w", err)
	}
	return pr, nil
}

// CreatePullRequest adapts the existing Gitea API client to the shared
// provider contract without changing its bounded HTTP behavior.
func (c *Client) CreatePullRequest(ctx context.Context, request prprovider.Request) (prprovider.PullRequest, error) {
	created, err := c.OpenPullRequest(ctx, request.Owner, request.Repository, request.Head, request.Base, request.Title, request.Body)
	if err != nil {
		return prprovider.PullRequest{}, err
	}
	return prprovider.PullRequest{Number: created.Number, URL: created.URL}, nil
}

// FindOpenPullRequest looks up an existing open pull request for head.
// Gitea's list-pulls API has no head-branch filter across the versions
// this project targets, so this lists open pull requests (bounded page
// size) and filters by head branch client-side.
func (c *Client) FindOpenPullRequest(ctx context.Context, owner, repository, head string) (prprovider.PullRequest, bool, error) {
	if owner == "" || repository == "" || head == "" {
		return prprovider.PullRequest{}, false, errors.New("gitea: owner, repository and head are required")
	}
	path := fmt.Sprintf("/api/v1/repos/%s/%s/pulls", url.PathEscape(owner), url.PathEscape(repository))
	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return prprovider.PullRequest{}, false, err
	}
	u.Path = u.Path + path
	q := u.Query()
	q.Set("state", "open")
	q.Set("limit", "50")
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return prprovider.PullRequest{}, false, err
	}
	req.Header.Set("Authorization", "token "+c.Token)
	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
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
		return prprovider.PullRequest{}, false, errors.New("gitea response exceeded size budget")
	}
	if resp.StatusCode != http.StatusOK {
		return prprovider.PullRequest{}, false, fmt.Errorf("gitea pull request lookup failed: %s: %s", resp.Status, string(raw))
	}
	var results []struct {
		Number int    `json:"number"`
		URL    string `json:"html_url"`
		Head   struct {
			Ref string `json:"ref"`
		} `json:"head"`
	}
	if err := json.Unmarshal(raw, &results); err != nil {
		return prprovider.PullRequest{}, false, fmt.Errorf("invalid gitea response: %w", err)
	}
	for _, r := range results {
		if r.Head.Ref != head {
			continue
		}
		if r.Number <= 0 || r.URL == "" {
			return prprovider.PullRequest{}, false, errors.New("gitea response omitted pull request number or URL")
		}
		return prprovider.PullRequest{Number: r.Number, URL: r.URL}, true, nil
	}
	return prprovider.PullRequest{}, false, nil
}
