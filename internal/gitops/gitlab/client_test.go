package gitlab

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

func TestCreatePullRequestEncodesSubgroupProjectPath(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.EscapedPath() != "/api/v4/projects/platform%2Fpayments%2Fservice/merge_requests" {
			t.Errorf("unexpected request: %s %s (escaped %s)", r.Method, r.URL.Path, r.URL.EscapedPath())
		}
		if got := r.Header.Get("PRIVATE-TOKEN"); got != "test-token" {
			t.Errorf("PRIVATE-TOKEN = %q", got)
		}
		var payload map[string]string
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode request: %v", err)
		}
		if payload["source_branch"] != "feature/fix" || payload["target_branch"] != "main" || payload["title"] != "Fix service" || payload["description"] != "Details" {
			t.Errorf("unexpected request payload: %#v", payload)
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"iid":17,"web_url":"https://gitlab.test/platform/payments/service/-/merge_requests/17"}`))
	}))
	defer server.Close()

	client, err := New(server.URL+"/api/v4", "test-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.CreatePullRequest(context.Background(), prprovider.Request{
		Owner: "platform/payments", Repository: "service", Head: "feature/fix", Base: "main", Title: "Fix service", Body: "Details",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.Number != 17 || got.URL != "https://gitlab.test/platform/payments/service/-/merge_requests/17" {
		t.Fatalf("unexpected merge request result: %+v", got)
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
		Owner: "platform", Repository: "service", Head: "feature/fix", Base: "main", Title: "Fix service",
	})
	if err == nil {
		t.Fatal("expected redirect to be rejected")
	}
}

func TestNewRejectsRemoteHTTP(t *testing.T) {
	if _, err := New("http://gitlab.com", "test-token", time.Second); err == nil {
		t.Fatal("expected plain HTTP to a remote host to be rejected")
	}
}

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
		Owner: "platform", Repository: "service", Head: "feature/fix", Base: "main", Title: "Fix service",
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
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"message":"already exists"}`))
	}))
	defer server.Close()

	client, err := New(server.URL, "test-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.CreatePullRequest(context.Background(), prprovider.Request{
		Owner: "platform", Repository: "service", Head: "feature/fix", Base: "main", Title: "Fix service",
	})
	if err == nil {
		t.Fatal("expected a definite rejection to surface as an error")
	}
	var ambiguous *prprovider.AmbiguousError
	if errors.As(err, &ambiguous) {
		t.Fatal("a definite non-201 response must not be reported as ambiguous")
	}
}

func TestFindOpenPullRequestEncodesSubgroupProjectPath(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.EscapedPath() != "/api/v4/projects/platform%2Fpayments%2Fservice/merge_requests" {
			t.Errorf("unexpected request: %s %s (escaped %s)", r.Method, r.URL.Path, r.URL.EscapedPath())
		}
		if got := r.URL.Query().Get("state"); got != "opened" {
			t.Errorf("state = %q", got)
		}
		if got := r.URL.Query().Get("source_branch"); got != "feature/fix" {
			t.Errorf("source_branch = %q", got)
		}
		if got := r.Header.Get("PRIVATE-TOKEN"); got != "test-token" {
			t.Errorf("PRIVATE-TOKEN = %q", got)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[{"iid":17,"web_url":"https://gitlab.test/platform/payments/service/-/merge_requests/17"}]`))
	}))
	defer server.Close()

	client, err := New(server.URL+"/api/v4", "test-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	pr, found, err := client.FindOpenPullRequest(context.Background(), "platform/payments", "service", "feature/fix")
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatal("expected a match")
	}
	if pr.Number != 17 || pr.URL != "https://gitlab.test/platform/payments/service/-/merge_requests/17" {
		t.Fatalf("unexpected merge request result: %+v", pr)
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
	_, found, err := client.FindOpenPullRequest(context.Background(), "platform", "service", "feature/fix")
	if err != nil {
		t.Fatal(err)
	}
	if found {
		t.Fatal("expected no match")
	}
}
