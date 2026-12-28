package notify

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// Jira opens one issue per K8G incident through the Jira REST API v2, which
// both Jira Cloud and Jira Server/Data Center serve. Every issue carries the
// label k8g-<incident ID prefix>; before creating, Jira is searched for an
// unresolved issue with that label, so repeated deliveries of the same
// incident do not open duplicates.
type Jira struct {
	// BaseURL is the site root, for example https://example.atlassian.net.
	BaseURL   string
	Project   string
	IssueType string
	// Credentials is "email:api-token" (Jira Cloud, basic auth) or a
	// personal access token (Server/Data Center, bearer auth).
	Credentials string
	// ResolveTransition, when set, is the workflow transition (for example
	// "Done") applied after the cleared comment. Empty only comments.
	ResolveTransition string
	Client            *http.Client
}

var jiraProjectKey = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,31}$`)

// jiraLabel is what JiraLabel produces from a valid incident ID.
var jiraLabel = regexp.MustCompile(`^k8g-[A-Za-z0-9][A-Za-z0-9._:-]{0,15}$`)

// JiraLabel is the label that identifies an incident's issue.
func JiraLabel(incidentID string) string {
	if len(incidentID) > 16 {
		incidentID = incidentID[:16]
	}
	return "k8g-" + incidentID
}

func (j Jira) validate() (string, error) {
	base, err := validWebhookURL(strings.TrimRight(j.BaseURL, "/"))
	if err != nil {
		return "", errors.New("invalid Jira base URL")
	}
	if !credentialSafeURL(base) {
		return "", errors.New("jira base URL must use https (plain http is accepted only for loopback hosts)")
	}
	if !jiraProjectKey.MatchString(j.Project) {
		return "", errors.New("jira project must be an issue key prefix such as OPS")
	}
	if strings.TrimSpace(j.Credentials) == "" {
		return "", errors.New("jira credentials are empty")
	}
	return base, nil
}

func (j Jira) do(ctx context.Context, method, target string, body []byte) (int, []byte, error) {
	client := j.Client
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second, CheckRedirect: refuseRedirect}
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return 0, nil, err
	}
	creds := strings.TrimSpace(j.Credentials)
	if strings.Contains(creds, ":") {
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(creds)))
	} else {
		req.Header.Set("Authorization", "Bearer "+creds)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "k8g-notify/1")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, transportError(err, client.Timeout)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, raw, nil
}

// openIssue returns the key of an unresolved issue labeled label, if any.
// Jira Cloud serves search at /search/jql; Server and Data Center at
// /search.
func (j Jira) openIssue(ctx context.Context, base, label string) (string, error) {
	// Both values are interpolated into JQL: the project key is checked
	// against jiraProjectKey when the integration is built, and the label
	// here, so neither can carry a quote or an operator into the query.
	if !jiraProjectKey.MatchString(j.Project) || !jiraLabel.MatchString(label) {
		return "", errors.New("jira: refusing a project key or label that is not safe to put in a query")
	}
	q := url.Values{}
	q.Set("jql", fmt.Sprintf(`project = %s AND labels = "%s" AND statusCategory != Done`, j.Project, label))
	q.Set("fields", "key")
	q.Set("maxResults", "1")
	for _, path := range []string{"/rest/api/2/search/jql", "/rest/api/2/search"} {
		status, raw, err := j.do(ctx, http.MethodGet, base+path+"?"+q.Encode(), nil)
		if err != nil {
			return "", err
		}
		if status == http.StatusNotFound || status == http.StatusGone {
			continue
		}
		if status != http.StatusOK {
			return "", fmt.Errorf("jira search failed: status %d", status)
		}
		var result struct {
			Issues []struct {
				Key string `json:"key"`
			} `json:"issues"`
		}
		if err := json.Unmarshal(raw, &result); err != nil {
			return "", errors.New("jira search returned an unexpected body")
		}
		if len(result.Issues) > 0 {
			return result.Issues[0].Key, nil
		}
		return "", nil
	}
	return "", errors.New("jira search endpoint not found")
}

// incidentTitle is the one-line ticket title, cut to max bytes.
func incidentTitle(incident domain.Incident, max int) string {
	r := incident.Resource
	title := fmt.Sprintf("[k8g] %s incident on %s %s/%s", incident.Severity, r.Kind, r.Namespace, r.Name)
	if len(title) > max {
		title = title[:max]
	}
	return title
}

// incidentDescription is the ticket body shared by the Jira and ServiceNow
// adapters.
func incidentDescription(incident domain.Incident) string {
	r := incident.Resource
	return fmt.Sprintf("K8G detected a %s incident.\n\nResource: %s %s/%s\nStatus: %s\nFindings: %d\nRules: %s\nIncident ID: %s\n\nInvestigate with: k8g investigate %s/%s -n %s",
		incident.Severity, r.Kind, r.Namespace, r.Name, incident.Status, len(incident.FindingRefs), strings.Join(incident.Rules, ", "), incident.ID, strings.ToLower(r.Kind), r.Name, r.Namespace)
}

// SendIncident creates the incident's issue unless an unresolved one exists.
func (j Jira) SendIncident(ctx context.Context, incident domain.Incident) error {
	base, err := j.validate()
	if err != nil {
		return err
	}
	label := JiraLabel(incident.ID)
	existing, err := j.openIssue(ctx, base, label)
	if err != nil || existing != "" {
		return err
	}
	issueType := j.IssueType
	if issueType == "" {
		issueType = "Task"
	}
	body, err := json.Marshal(map[string]any{"fields": map[string]any{
		"project":     map[string]string{"key": j.Project},
		"issuetype":   map[string]string{"name": issueType},
		"summary":     incidentTitle(incident, 250),
		"description": incidentDescription(incident),
		"labels":      []string{"k8g", label},
	}})
	if err != nil {
		return err
	}
	status, _, err := j.do(ctx, http.MethodPost, base+"/rest/api/2/issue", body)
	if err != nil {
		return err
	}
	if status != http.StatusCreated && status != http.StatusOK {
		return fmt.Errorf("jira rejected the issue: status %d", status)
	}
	return nil
}

// ResolveIncident comments on the incident's unresolved issue that the
// incident cleared and, when ResolveTransition is set, moves the issue through
// that transition. Without an unresolved issue it does nothing.
func (j Jira) ResolveIncident(ctx context.Context, incident domain.Incident) error {
	base, err := j.validate()
	if err != nil {
		return err
	}
	key, err := j.openIssue(ctx, base, JiraLabel(incident.ID))
	if err != nil || key == "" {
		return err
	}
	issue := base + "/rest/api/2/issue/" + url.PathEscape(key)
	comment, err := json.Marshal(map[string]string{"body": fmt.Sprintf("K8G: incident %s cleared; a complete sample no longer contains it.", incident.ID)})
	if err != nil {
		return err
	}
	status, _, err := j.do(ctx, http.MethodPost, issue+"/comment", comment)
	if err != nil {
		return err
	}
	if status != http.StatusCreated && status != http.StatusOK {
		return fmt.Errorf("jira rejected the comment: status %d", status)
	}
	if j.ResolveTransition == "" {
		return nil
	}
	status, raw, err := j.do(ctx, http.MethodGet, issue+"/transitions", nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("jira transitions lookup failed: status %d", status)
	}
	var available struct {
		Transitions []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"transitions"`
	}
	if err := json.Unmarshal(raw, &available); err != nil {
		return errors.New("jira transitions returned an unexpected body")
	}
	for _, t := range available.Transitions {
		if !strings.EqualFold(t.Name, j.ResolveTransition) {
			continue
		}
		body, err := json.Marshal(map[string]any{"transition": map[string]string{"id": t.ID}})
		if err != nil {
			return err
		}
		status, _, err := j.do(ctx, http.MethodPost, issue+"/transitions", body)
		if err != nil {
			return err
		}
		if status != http.StatusNoContent && status != http.StatusOK {
			return fmt.Errorf("jira rejected transition %q: status %d", j.ResolveTransition, status)
		}
		return nil
	}
	return fmt.Errorf("jira issue %s has no transition named %q", key, j.ResolveTransition)
}

// SendTest checks credentials and project access without creating an issue.
func (j Jira) SendTest(ctx context.Context) error {
	base, err := j.validate()
	if err != nil {
		return err
	}
	status, _, err := j.do(ctx, http.MethodGet, base+"/rest/api/2/project/"+url.PathEscape(j.Project), nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("jira project check failed: status %d", status)
	}
	return nil
}
