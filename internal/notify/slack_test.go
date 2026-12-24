package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/guardian"
)

func TestSlackSendIncidentNoSignatureHeader(t *testing.T) {
	var gotBody map[string]any
	var gotSig string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("X-K8G-Signature")
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	s := Slack{WebhookURL: srv.URL}
	incident := domain.Incident{Severity: "warning", Status: "complete", Resource: domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: "checkout"}, FindingRefs: []string{"a", "b"}}
	if err := s.SendIncident(context.Background(), incident); err != nil {
		t.Fatal(err)
	}
	if gotSig != "" {
		t.Fatalf("Slack delivery must never carry X-K8G-Signature, got %q", gotSig)
	}
	text, _ := gotBody["text"].(string)
	for _, want := range []string{"warning", "Pod/demo/checkout", "complete", "2 finding"} {
		if !strings.Contains(text, want) {
			t.Fatalf("expected slack text to contain %q, got %q", want, text)
		}
	}
	if _, ok := gotBody["blocks"]; !ok {
		t.Fatal("expected a Block Kit 'blocks' field in the payload")
	}
}

func TestSlackSendGuardianSignalHandlesNilResource(t *testing.T) {
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&gotBody)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	s := Slack{WebhookURL: srv.URL}
	signal := guardian.Signal{Category: "mass-resource-disappearance", Status: "detected", Explanation: "5 of 6 pods vanished"}
	if err := s.SendGuardianSignal(context.Background(), signal); err != nil {
		t.Fatal(err)
	}
	text, _ := gotBody["text"].(string)
	if !strings.Contains(text, "mass-resource-disappearance") || !strings.Contains(text, "no single resource") {
		t.Fatalf("expected a nil-resource-safe message, got %q", text)
	}
}

func TestSlackRejectsInvalidURL(t *testing.T) {
	s := Slack{WebhookURL: "not-a-url"}
	if err := s.SendIncident(context.Background(), domain.Incident{}); err == nil {
		t.Fatal("expected an invalid webhook URL to be rejected")
	}
}

func TestSlackSendTestDeliversRealMessage(t *testing.T) {
	received := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	if err := (Slack{WebhookURL: srv.URL}).SendTest(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !received {
		t.Fatal("expected the test server to receive a real delivery")
	}
}

func TestSlackIncidentPriorityOnlyWhenRanked(t *testing.T) {
	var texts []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		text, _ := body["text"].(string)
		texts = append(texts, text)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	s := Slack{WebhookURL: srv.URL}
	incident := domain.Incident{Severity: "warning", Status: "complete", Resource: domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: "checkout"}}
	if err := s.SendIncident(context.Background(), incident); err != nil {
		t.Fatal(err)
	}
	incident.Rank = &domain.Rank{Score: 0.734, ModelVersion: 3, Scope: "within-severity"}
	if err := s.SendIncident(context.Background(), incident); err != nil {
		t.Fatal(err)
	}
	if len(texts) != 2 || strings.Contains(texts[0], "priority") || !strings.HasSuffix(texts[1], ", priority 0.73 (ranking model v3, advisory)") {
		t.Fatalf("unexpected texts %q", texts)
	}
}

// A Slack incoming webhook URL is the credential, so a failed request must
// not carry it into the error that is logged and stored in the outbox; a
// request that runs out of time names the limit it hit.
func TestSlackTransportErrorOmitsTheWebhookURL(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-release }))
	defer srv.Close()
	defer close(release)
	s := Slack{WebhookURL: srv.URL + "/services/T0/B0/webhook-secret-part", Client: &http.Client{Timeout: 50 * time.Millisecond}, MaxAttempts: 1}
	err := s.SendIncident(context.Background(), domain.Incident{ID: "i"})
	if err == nil {
		t.Fatal("expected a timeout")
	}
	if strings.Contains(err.Error(), "webhook-secret-part") || strings.Contains(err.Error(), srv.URL) {
		t.Fatalf("error leaks the webhook URL: %v", err)
	}
	if !strings.Contains(err.Error(), "no answer within the 50ms request limit") {
		t.Fatalf("error does not name the limit: %v", err)
	}
}
