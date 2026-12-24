package cli

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/notify"
)

func TestReadPrivateSecret(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "key")
	if err := os.WriteFile(good, []byte(" abc123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readPrivateSecret(good); err != nil || got != "abc123" {
		t.Fatalf("got %q, %v", got, err)
	}
	open := filepath.Join(dir, "open")
	if err := os.WriteFile(open, []byte("abc"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readPrivateSecret(open); err == nil {
		t.Fatal("world-readable secret accepted")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readPrivateSecret(link); err == nil {
		t.Fatal("symlinked secret accepted")
	}
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPrivateSecret(empty); err == nil {
		t.Fatal("empty secret accepted")
	}
}

func TestOutboxSenderDeliversPagerDutyIncident(t *testing.T) {
	var dedup string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev struct {
			DedupKey string `json:"dedup_key"`
		}
		_ = json.NewDecoder(r.Body).Decode(&ev)
		dedup = ev.DedupKey
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()
	send := outboxSender(nil, nil, nil, &notify.PagerDuty{RoutingKey: "k", EventsURL: srv.URL}, nil, nil)
	payload, _ := json.Marshal(domain.Incident{ID: "inc-1", Severity: "warning", Resource: domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: "web"}})
	if err := send(context.Background(), "pagerduty", "incident", payload); err != nil {
		t.Fatal(err)
	}
	if dedup != "k8g-incident-inc-1" {
		t.Fatalf("dedup key = %q", dedup)
	}
	if err := outboxSender(nil, nil, nil, nil, nil, nil)(context.Background(), "pagerduty", "incident", payload); err == nil {
		t.Fatal("unconfigured destination must fail so the outbox retries or dead-letters it")
	}
}
