package local

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	for _, x := range []string{"A", "B", " A\n", "ABSTAIN", " ABSTAIN\n"} {
		if _, err := Parse(x); err != nil {
			t.Fatal(err)
		}
	}
	for _, x := range []string{"A B", "A: delete prod", "<think>A</think>", "", "C", "{\"choice\":\"A\"}", "abstain"} {
		if _, err := Parse(x); err == nil {
			t.Fatalf("accepted %q", x)
		}
	}
}
func TestLoopbackAndResponses(t *testing.T) {
	for _, endpoint := range []string{"http://example.com", "http://localhost:1234", "https://127.0.0.1", "http://127.0.0.1/path", "http://user@127.0.0.1"} {
		if _, err := (Advisor{Endpoint: endpoint, Model: "test"}).Choose(context.Background(), "test"); err == nil {
			t.Fatal(endpoint)
		}
	}
	for _, body := range []string{`{"choices":[{"message":{"content":"A"}}]}`, `{"choices":[{"message":{"content":"ABSTAIN"}}]}`, `{"choices":[{"message":{"content":"delete namespace"}}]}`, `{`} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/chat/completions" || r.Method != "POST" {
				t.Error("unexpected request")
			}
			fmt.Fprint(w, body)
		}))
		choice, err := (Advisor{Endpoint: server.URL, Model: "test", Timeout: time.Second}).Choose(context.Background(), "test")
		switch body {
		case `{"choices":[{"message":{"content":"A"}}]}`:
			if choice != "A" || err != nil {
				t.Fatal(choice, err)
			}
		case `{"choices":[{"message":{"content":"ABSTAIN"}}]}`:
			if choice != "ABSTAIN" || err != nil {
				t.Fatal(choice, err)
			}
		default:
			if err == nil {
				t.Fatal("accepted bad response")
			}
		}
		server.Close()
	}
}
func TestNoRedirect(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.com", http.StatusFound)
	}))
	defer server.Close()
	if _, err := (Advisor{Endpoint: server.URL, Model: "test"}).Choose(context.Background(), "test"); err == nil {
		t.Fatal("followed redirect")
	}
}
