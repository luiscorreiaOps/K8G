package github

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/gitops/prprovider"
)

func TestCreatePullRequestUsesGitHubContract(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/repos/acme/service/pulls" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer test-token" {
			t.Errorf("Authorization = %q", got)
		}
		if got := r.Header.Get("X-GitHub-Api-Version"); got != "2022-11-28" {
			t.Errorf("X-GitHub-Api-Version = %q", got)
		}
		var payload map[string]string
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode request: %v", err)
		}
		if payload["head"] != "feature/fix" || payload["base"] != "main" || payload["title"] != "Fix service" || payload["body"] != "Details" {
			t.Errorf("unexpected request payload: %#v", payload)
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"number":42,"html_url":"https://github.test/acme/service/pull/42"}`))
	}))
	defer server.Close()

	client, err := New(server.URL+"/api", "test-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.CreatePullRequest(context.Background(), prprovider.Request{
		Owner: "acme", Repository: "service", Head: "feature/fix", Base: "main", Title: "Fix service", Body: "Details",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.Number != 42 || got.URL != "https://github.test/acme/service/pull/42" {
		t.Fatalf("unexpected pull request result: %+v", got)
	}
}

func TestCreatePullRequestRejectsRedirect(t *testing.T) {
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.test/collect", http.StatusFound)
	}))
	defer redirect.Close()
	client, err := New(redirect.URL, "test-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.CreatePullRequest(context.Background(), prprovider.Request{
		Owner: "acme", Repository: "service", Head: "feature/fix", Base: "main", Title: "Fix service",
	})
	if err == nil {
		t.Fatal("expected redirect to be rejected")
	}
}

func TestNewRejectsRemoteHTTP(t *testing.T) {
	if _, err := New("http://github.com", "test-token", time.Second); err == nil {
		t.Fatal("expected plain HTTP to a remote host to be rejected")
	}
}

// TestCreatePullRequestWrapsLostResponseAsAmbiguous simulates a real
// failure mode this feature must recover from: the host accepted the
// request but the client never got a response (here, the connection is
// hijacked and dropped mid-request), so the caller cannot tell whether
// the pull request was actually created.
func TestCreatePullRequestWrapsLostResponseAsAmbiguous(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Fatal("httptest server does not support hijacking")
		}
		conn, _, err := hj.Hijack()
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
	}))
	defer server.Close()

	client, err := New(server.URL, "test-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.CreatePullRequest(context.Background(), prprovider.Request{
		Owner: "acme", Repository: "service", Head: "feature/fix", Base: "main", Title: "Fix service",
	})
	if err == nil {
		t.Fatal("expected a lost response to surface as an error")
	}
	var ambiguous *prprovider.AmbiguousError
	if !errors.As(err, &ambiguous) {
		t.Fatalf("expected an AmbiguousError, got %T: %v", err, err)
	}
}

func TestCreatePullRequestRejectsUnambiguousNonCreatedStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"message":"validation failed"}`))
	}))
	defer server.Close()

	client, err := New(server.URL, "test-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.CreatePullRequest(context.Background(), prprovider.Request{
		Owner: "acme", Repository: "service", Head: "feature/fix", Base: "main", Title: "Fix service",
	})
	if err == nil {
		t.Fatal("expected a definite rejection to surface as an error")
	}
	var ambiguous *prprovider.AmbiguousError
	if errors.As(err, &ambiguous) {
		t.Fatal("a definite non-201 response must not be reported as ambiguous")
	}
}

func TestFindOpenPullRequestLocatesMatch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/repos/acme/service/pulls" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		if got := r.URL.Query().Get("state"); got != "open" {
			t.Errorf("state = %q", got)
		}
		if got := r.URL.Query().Get("head"); got != "acme:feature/fix" {
			t.Errorf("head = %q", got)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[{"number":42,"html_url":"https://github.test/acme/service/pull/42"}]`))
	}))
	defer server.Close()

	client, err := New(server.URL, "test-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	pr, found, err := client.FindOpenPullRequest(context.Background(), "acme", "service", "feature/fix")
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatal("expected a match")
	}
	if pr.Number != 42 || pr.URL != "https://github.test/acme/service/pull/42" {
		t.Fatalf("unexpected pull request result: %+v", pr)
	}
}

func TestFindOpenPullRequestReturnsFalseWhenNoneOpen(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[]`))
	}))
	defer server.Close()

	client, err := New(server.URL, "test-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, found, err := client.FindOpenPullRequest(context.Background(), "acme", "service", "feature/fix")
	if err != nil {
		t.Fatal(err)
	}
	if found {
		t.Fatal("expected no match")
	}
}
