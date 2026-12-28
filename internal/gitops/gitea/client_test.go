package gitea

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

func TestNewRejectsInvalidBaseURLOrMissingToken(t *testing.T) {
	// Plain http to a network host would carry the token in clear text.
	for _, bad := range []string{"", "not-a-url", "ftp://example.com", "http://user:pass@example.com", "http://gitea.example.com"} {
		if _, err := New(bad, "token", 0); err == nil {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}
	if _, err := New("https://gitea.example.com", "", 0); err == nil {
		t.Fatal("expected an empty token to be rejected")
	}
	if _, err := New("https://gitea.example.com", "token", 0); err != nil {
		t.Fatalf("expected valid inputs to be accepted: %v", err)
	}
}

func TestOpenPullRequestSendsExpectedRequestAndDecodesResponse(t *testing.T) {
	var gotPath, gotAuth, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		gotBody = body["head"] + "|" + body["base"] + "|" + body["title"]
		w.WriteHeader(http.StatusCreated)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"number":42,"html_url":"http://gitea.example.com/owner/repo/pulls/42","state":"open"}`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, "sa-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	pr, err := c.OpenPullRequest(context.Background(), "owner", "repo", "k8g/scale-checkout", "main", "Scale checkout to 2 replicas", "drafted by k8g")
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/api/v1/repos/owner/repo/pulls" {
		t.Fatalf("unexpected path: %s", gotPath)
	}
	if gotAuth != "token sa-token" {
		t.Fatalf("unexpected auth header: %s", gotAuth)
	}
	if gotBody != "k8g/scale-checkout|main|Scale checkout to 2 replicas" {
		t.Fatalf("unexpected request body fields: %s", gotBody)
	}
	if pr.Number != 42 || pr.URL != "http://gitea.example.com/owner/repo/pulls/42" || pr.State != "open" {
		t.Fatalf("unexpected decoded PR: %+v", pr)
	}
}

func TestOpenPullRequestPropagatesServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"message":"branch already has an open pull request"}`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, "sa-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.OpenPullRequest(context.Background(), "owner", "repo", "head", "main", "title", ""); err == nil {
		t.Fatal("expected a non-201 response to surface as an error")
	}
}

func TestOpenPullRequestWrapsLostResponseAsAmbiguous(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	defer srv.Close()
	c, err := New(srv.URL, "sa-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.OpenPullRequest(context.Background(), "owner", "repo", "head", "main", "title", "")
	if err == nil {
		t.Fatal("expected a lost response to surface as an error")
	}
	var ambiguous *prprovider.AmbiguousError
	if !errors.As(err, &ambiguous) {
		t.Fatalf("expected an AmbiguousError, got %T: %v", err, err)
	}
}

func TestOpenPullRequestServerErrorIsNotAmbiguous(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"message":"branch already has an open pull request"}`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, "sa-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.OpenPullRequest(context.Background(), "owner", "repo", "head", "main", "title", "")
	if err == nil {
		t.Fatal("expected a definite rejection to surface as an error")
	}
	var ambiguous *prprovider.AmbiguousError
	if errors.As(err, &ambiguous) {
		t.Fatal("a definite non-201 response must not be reported as ambiguous")
	}
}

func TestFindOpenPullRequestFiltersByHeadBranch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/repos/owner/repo/pulls" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		if got := r.URL.Query().Get("state"); got != "open" {
			t.Errorf("state = %q", got)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[
			{"number":10,"html_url":"http://gitea.example.com/owner/repo/pulls/10","head":{"ref":"other-branch"}},
			{"number":42,"html_url":"http://gitea.example.com/owner/repo/pulls/42","head":{"ref":"k8g/scale-checkout"}}
		]`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, "sa-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	pr, found, err := c.FindOpenPullRequest(context.Background(), "owner", "repo", "k8g/scale-checkout")
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatal("expected a match")
	}
	if pr.Number != 42 || pr.URL != "http://gitea.example.com/owner/repo/pulls/42" {
		t.Fatalf("unexpected pull request result: %+v", pr)
	}
}

func TestFindOpenPullRequestReturnsFalseWhenNoneMatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[{"number":10,"html_url":"http://gitea.example.com/owner/repo/pulls/10","head":{"ref":"other-branch"}}]`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, "sa-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, found, err := c.FindOpenPullRequest(context.Background(), "owner", "repo", "k8g/scale-checkout")
	if err != nil {
		t.Fatal(err)
	}
	if found {
		t.Fatal("expected no match")
	}
}

func TestOpenPullRequestRejectsMissingRequiredFields(t *testing.T) {
	c, err := New("https://gitea.example.com", "sa-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ owner, repo, head, base, title string }{
		{"", "repo", "head", "base", "title"},
		{"owner", "", "head", "base", "title"},
		{"owner", "repo", "", "base", "title"},
		{"owner", "repo", "head", "", "title"},
		{"owner", "repo", "head", "base", ""},
	} {
		if _, err := c.OpenPullRequest(context.Background(), tc.owner, tc.repo, tc.head, tc.base, tc.title, ""); err == nil {
			t.Fatalf("expected missing field to be rejected: %+v", tc)
		}
	}
}
