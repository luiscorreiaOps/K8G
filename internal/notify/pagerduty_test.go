package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/guardian"
)

func TestPagerDutyIncidentEvent(t *testing.T) {
	var got []pagerDutyEvent
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev pagerDutyEvent
		if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
			t.Error(err)
		}
		got = append(got, ev)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()
	p := PagerDuty{RoutingKey: " key123\n", EventsURL: srv.URL, MaxAttempts: 1}
	incident := domain.Incident{ID: "abc", Severity: "critical", Status: "open", Resource: domain.ResourceRef{Cluster: "c1", Kind: "Deployment", Namespace: "shop", Name: "checkout"}, FindingRefs: []string{"f1", "f2"}}
	if err := p.SendIncident(context.Background(), incident); err != nil {
		t.Fatal(err)
	}
	if err := p.SendGuardianSignal(context.Background(), guardian.Signal{ID: "s1", Category: "rbac-rule-change", Explanation: "role changed"}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("events = %d", len(got))
	}
	ev := got[0]
	if ev.RoutingKey != "key123" || ev.EventAction != "trigger" || ev.DedupKey != "k8g-incident-abc" {
		t.Fatalf("envelope: %+v", ev)
	}
	if ev.Payload.Severity != "critical" || ev.Payload.Component != "Deployment/checkout" || ev.Payload.Group != "shop" || ev.Payload.CustomDetails["incidentID"] != "abc" {
		t.Fatalf("payload: %+v", ev.Payload)
	}
	if got[1].DedupKey != "k8g-guardian-s1" || got[1].Payload.Severity != "warning" {
		t.Fatalf("signal event: %+v", got[1])
	}
}

func TestPagerDutyRejectsEmptyKeyAndMapsSeverity(t *testing.T) {
	if err := (PagerDuty{RoutingKey: "  "}).SendTest(context.Background()); err == nil {
		t.Fatal("empty routing key accepted")
	}
	for in, want := range map[string]string{"critical": "critical", "warning": "warning", "info": "info", "": "info", "unknown": "info"} {
		if got := pagerDutySeverity(in); got != want {
			t.Fatalf("severity %q -> %q, want %q", in, got, want)
		}
	}
}

func TestPagerDutyDoesNotFollowRedirectsWithTheRoutingKey(t *testing.T) {
	var leaked atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "secret-routing-key") {
			leaked.Add(1)
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusPermanentRedirect)
	}))
	defer redirector.Close()
	p := PagerDuty{RoutingKey: "secret-routing-key", EventsURL: redirector.URL, MaxAttempts: 1}
	if err := p.SendTest(context.Background()); err == nil {
		t.Fatal("a redirect must not count as delivery")
	}
	if leaked.Load() != 0 {
		t.Fatal("routing key was resent to the redirect target")
	}
	if err := (PagerDuty{RoutingKey: "k", EventsURL: "http://events.example.com/v2/enqueue"}).SendTest(context.Background()); err == nil {
		t.Fatal("plain http to a remote host must be refused")
	}
}
