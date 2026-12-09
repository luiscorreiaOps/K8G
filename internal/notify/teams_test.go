package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/guardian"
)

func TestTeamsSendIncidentNoSignatureHeader(t *testing.T) {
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
	tm := Teams{WebhookURL: srv.URL}
	incident := domain.Incident{Severity: "critical", Status: "complete", Resource: domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: "checkout"}, FindingRefs: []string{"a"}}
	if err := tm.SendIncident(context.Background(), incident); err != nil {
		t.Fatal(err)
	}
	if gotSig != "" {
		t.Fatalf("Teams delivery must never carry X-K8G-Signature, got %q", gotSig)
	}
	if gotBody["@type"] != "MessageCard" {
		t.Fatalf("expected a MessageCard payload, got %+v", gotBody)
	}
	text, _ := gotBody["text"].(string)
	for _, want := range []string{"Pod/demo/checkout", "complete", "1 finding"} {
		if !strings.Contains(text, want) {
			t.Fatalf("expected teams text to contain %q, got %q", want, text)
		}
	}
	if gotBody["themeColor"] != "FF0000" {
		t.Fatalf("expected a red theme color for a critical incident, got %v", gotBody["themeColor"])
	}
}

func TestTeamsSendGuardianSignalHandlesNilResource(t *testing.T) {
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&gotBody)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	tm := Teams{WebhookURL: srv.URL}
	signal := guardian.Signal{Category: "mass-resource-disappearance", Status: "detected", Explanation: "5 of 6 pods vanished"}
	if err := tm.SendGuardianSignal(context.Background(), signal); err != nil {
		t.Fatal(err)
	}
	text, _ := gotBody["text"].(string)
	if !strings.Contains(text, "no single resource") {
		t.Fatalf("expected a nil-resource-safe message, got %q", text)
	}
}

func TestTeamsRejectsInvalidURL(t *testing.T) {
	tm := Teams{WebhookURL: "not-a-url"}
	if err := tm.SendIncident(context.Background(), domain.Incident{}); err == nil {
		t.Fatal("expected an invalid webhook URL to be rejected")
	}
}

func TestTeamsSendTestDeliversRealMessage(t *testing.T) {
	received := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	if err := (Teams{WebhookURL: srv.URL}).SendTest(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !received {
		t.Fatal("expected the test server to receive a real delivery")
	}
}
