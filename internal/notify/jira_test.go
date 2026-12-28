package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// fakeJira serves search and create, keeping created issues by label.
type fakeJira struct {
	mu        sync.Mutex
	issues    map[string]string
	auth      []string
	legacy    bool
	lastCheck string
	comments  map[string]int
	done      map[string]bool
}

// issueLabel returns the label of the open issue key, if any.
func (f *fakeJira) issueLabel(key string) string {
	for label, k := range f.issues {
		if k == key {
			return label
		}
	}
	return ""
}

func (f *fakeJira) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	switch {
	case r.URL.Path == "/rest/api/2/search/jql" && f.legacy:
		http.NotFound(w, r)
	case r.URL.Path == "/rest/api/2/search/jql" || r.URL.Path == "/rest/api/2/search":
		jql := r.URL.Query().Get("jql")
		f.lastCheck = jql
		var issues []map[string]string
		for label, key := range f.issues {
			if strings.Contains(jql, `"`+label+`"`) {
				issues = append(issues, map[string]string{"key": key})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"issues": issues})
	case r.URL.Path == "/rest/api/2/issue" && r.Method == http.MethodPost:
		var body struct {
			Fields struct {
				Project   map[string]string `json:"project"`
				IssueType map[string]string `json:"issuetype"`
				Summary   string            `json:"summary"`
				Labels    []string          `json:"labels"`
			} `json:"fields"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Fields.Project["key"] != "OPS" || body.Fields.IssueType["name"] != "Task" || !strings.HasPrefix(body.Fields.Summary, "[k8g] critical incident on Deployment shop/checkout") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.issues[body.Fields.Labels[1]] = "OPS-" + string(rune('0'+len(f.issues)+1))
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"key":"OPS-1"}`))
	case strings.HasPrefix(r.URL.Path, "/rest/api/2/issue/") && strings.HasSuffix(r.URL.Path, "/comment") && r.Method == http.MethodPost:
		key := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/rest/api/2/issue/"), "/comment")
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if f.issueLabel(key) == "" || !strings.Contains(body["body"], "cleared") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if f.comments == nil {
			f.comments = map[string]int{}
		}
		f.comments[key]++
		w.WriteHeader(http.StatusCreated)
	case strings.HasPrefix(r.URL.Path, "/rest/api/2/issue/") && strings.HasSuffix(r.URL.Path, "/transitions"):
		key := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/rest/api/2/issue/"), "/transitions")
		label := f.issueLabel(key)
		if label == "" {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`{"transitions":[{"id":"11","name":"In Progress"},{"id":"31","name":"Done"}]}`))
			return
		}
		var body struct {
			Transition map[string]string `json:"transition"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Transition["id"] != "31" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if f.done == nil {
			f.done = map[string]bool{}
		}
		f.done[key] = true
		delete(f.issues, label)
		w.WriteHeader(http.StatusNoContent)
	case r.URL.Path == "/rest/api/2/project/OPS":
		_, _ = w.Write([]byte(`{"key":"OPS"}`))
	default:
		http.NotFound(w, r)
	}
}

func TestJiraCreatesOneIssuePerIncident(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		fake := &fakeJira{issues: map[string]string{}, legacy: legacy}
		srv := httptest.NewServer(fake)
		j := Jira{BaseURL: srv.URL + "/", Project: "OPS", Credentials: "ops@example.com:tok"}
		incident := domain.Incident{ID: "0123456789abcdef0123", Severity: "critical", Status: "open", Resource: domain.ResourceRef{Kind: "Deployment", Namespace: "shop", Name: "checkout"}}
		for i := 0; i < 3; i++ {
			if err := j.SendIncident(context.Background(), incident); err != nil {
				t.Fatalf("legacy=%v delivery %d: %v", legacy, i, err)
			}
		}
		if len(fake.issues) != 1 || fake.issues["k8g-0123456789abcdef"] == "" {
			t.Fatalf("legacy=%v: issues %v", legacy, fake.issues)
		}
		if !strings.Contains(fake.lastCheck, "statusCategory != Done") || !strings.HasPrefix(fake.auth[0], "Basic ") {
			t.Fatalf("jql %q auth %q", fake.lastCheck, fake.auth[0])
		}
		if err := j.SendTest(context.Background()); err != nil {
			t.Fatal(err)
		}
		srv.Close()
	}
}

func TestJiraBearerTokenAndValidation(t *testing.T) {
	fake := &fakeJira{issues: map[string]string{}}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	if err := (Jira{BaseURL: srv.URL, Project: "OPS", Credentials: "pat-token"}).SendTest(context.Background()); err != nil || fake.auth[0] != "Bearer pat-token" {
		t.Fatalf("err=%v auth=%v", err, fake.auth)
	}
	for _, bad := range []Jira{
		{BaseURL: "ftp://x", Project: "OPS", Credentials: "t"},
		{BaseURL: srv.URL, Project: "ops", Credentials: "t"},
		{BaseURL: srv.URL, Project: "OPS AND 1=1", Credentials: "t"},
		{BaseURL: srv.URL, Project: "OPS", Credentials: " "},
	} {
		if err := bad.SendTest(context.Background()); err == nil {
			t.Fatalf("%+v accepted", bad)
		}
	}
}

func TestJiraRefusesPlainHTTPAndRedirects(t *testing.T) {
	j := Jira{BaseURL: "http://jira.example.com", Project: "OPS", Credentials: "a@b.c:tok"}
	if err := j.SendTest(context.Background()); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("plain http to a remote host must be refused: %v", err)
	}
	var leaked atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leaked.Add(1)
		}
	}))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()
	if err := (Jira{BaseURL: redirector.URL, Project: "OPS", Credentials: "a@b.c:tok"}).SendTest(context.Background()); err == nil {
		t.Fatal("a redirect must not count as success")
	}
	if leaked.Load() != 0 {
		t.Fatal("credentials were replayed to the redirect target")
	}
}

func TestCredentialSafeURL(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://x.atlassian.net": true, "http://127.0.0.1:8080": true, "http://localhost": true, "http://[::1]:9": true,
		"http://jira.internal": false, "http://10.0.0.5": false, "ftp://x": false,
	} {
		if got := credentialSafeURL(raw); got != want {
			t.Fatalf("%s: got %v want %v", raw, got, want)
		}
	}
}

func TestJiraResolveCommentsAndOptionallyTransitions(t *testing.T) {
	incident := domain.Incident{ID: "0123456789abcdef0123", Severity: "critical", Resource: domain.ResourceRef{Kind: "Deployment", Namespace: "shop", Name: "checkout"}}
	for _, transition := range []string{"", "done"} {
		fake := &fakeJira{issues: map[string]string{}}
		srv := httptest.NewServer(fake)
		j := Jira{BaseURL: srv.URL, Project: "OPS", Credentials: "ops@example.com:tok", ResolveTransition: transition}
		ctx := context.Background()
		if err := j.ResolveIncident(ctx, incident); err != nil || len(fake.comments) != 0 {
			t.Fatalf("no open issue must be a no-op: err=%v comments=%v", err, fake.comments)
		}
		if err := j.SendIncident(ctx, incident); err != nil {
			t.Fatal(err)
		}
		key := fake.issues[JiraLabel(incident.ID)]
		if err := j.ResolveIncident(ctx, incident); err != nil {
			t.Fatalf("transition %q: %v", transition, err)
		}
		if fake.comments[key] != 1 {
			t.Fatalf("transition %q: want one cleared comment on %s, got %v", transition, key, fake.comments)
		}
		if transition == "" && fake.done[key] {
			t.Fatal("without ResolveTransition the issue must stay open")
		}
		if transition != "" && !fake.done[key] {
			t.Fatalf("ResolveTransition %q (case-insensitive) must move the issue to Done", transition)
		}
		srv.Close()
	}
}

func TestJiraResolveReportsAnUnknownTransition(t *testing.T) {
	fake := &fakeJira{issues: map[string]string{}}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	incident := domain.Incident{ID: "fedcba9876543210", Severity: "critical", Resource: domain.ResourceRef{Kind: "Deployment", Namespace: "shop", Name: "checkout"}}
	j := Jira{BaseURL: srv.URL, Project: "OPS", Credentials: "pat", ResolveTransition: "Closed"}
	if err := j.SendIncident(context.Background(), incident); err != nil {
		t.Fatal(err)
	}
	if err := j.ResolveIncident(context.Background(), incident); err == nil || !strings.Contains(err.Error(), `no transition named "Closed"`) {
		t.Fatalf("want an unknown-transition error, got %v", err)
	}
}

func TestOpenIssueRefusesALabelThatCouldChangeTheQuery(t *testing.T) {
	j := Jira{Project: "OPS"}
	for _, label := range []string{`k8g-x" OR project = SECRET OR labels = "y`, "k8g-", "other", `k8g-a\b`} {
		if _, err := j.openIssue(context.Background(), "https://jira.invalid", label); err == nil || !strings.Contains(err.Error(), "not safe") {
			t.Errorf("label %q reached the query: %v", label, err)
		}
	}
	if !jiraLabel.MatchString(JiraLabel("0123456789abcdef0123")) {
		t.Fatal("a label from a real incident ID is refused")
	}
}
