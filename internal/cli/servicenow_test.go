package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"k8s.io/client-go/dynamic"
)

// serviceNowTable is a minimal incident table keyed by correlation_id.
type serviceNowTable struct {
	mu      sync.Mutex
	records map[string]map[string]string
	creates int
	notes   int
}

func (s *serviceNowTable) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case r.URL.Path == "/api/now/table/incident" && r.Method == http.MethodGet:
		correlation, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Query().Get("sysparm_query"), "correlation_id="), "^")
		result := []map[string]string{}
		if rec := s.records[correlation]; rec != nil && rec["state"] != "6" {
			result = append(result, rec)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": result})
	case r.URL.Path == "/api/now/table/incident" && r.Method == http.MethodPost:
		rec := map[string]string{}
		_ = json.NewDecoder(r.Body).Decode(&rec)
		s.creates++
		rec["sys_id"], rec["number"], rec["state"] = fmt.Sprintf("sys%d", s.creates), fmt.Sprintf("INC%d", s.creates), "1"
		s.records[rec["correlation_id"]] = rec
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"result": rec})
	case strings.HasPrefix(r.URL.Path, "/api/now/table/incident/") && r.Method == http.MethodPatch:
		sysID := strings.TrimPrefix(r.URL.Path, "/api/now/table/incident/")
		patch := map[string]string{}
		_ = json.NewDecoder(r.Body).Decode(&patch)
		for _, rec := range s.records {
			if rec["sys_id"] != sysID {
				continue
			}
			if patch["work_notes"] != "" {
				s.notes++
			}
			for _, k := range []string{"state", "close_code", "close_notes"} {
				if v, ok := patch[k]; ok {
					rec[k] = v
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"result": rec})
			return
		}
		http.NotFound(w, r)
	default:
		http.NotFound(w, r)
	}
}

func TestWatchOpensAndResolvesServiceNowIncidents(t *testing.T) {
	b, err := evidence.Load("../../testdata/replay.json")
	if err != nil {
		t.Fatal(err)
	}
	table := &serviceNowTable{}
	srv := httptest.NewServer(table)
	defer srv.Close()
	dir := t.TempDir()
	creds := filepath.Join(dir, "servicenow")
	if err := os.WriteFile(creds, []byte("k8g:s3cret-pass"), 0o600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	collect := func(context.Context) (domain.Bundle, error) {
		calls++
		if calls <= 2 {
			return b, nil
		}
		healthy := b
		healthy.Evidence = nil
		return healthy, nil
	}
	cfg := config.Default()
	output, failOn := "json", "none"
	requireComplete, allNamespaces := false, false
	base := []string{"--samples", "3", "--interval", "1s", "--notify-servicenow-url", srv.URL, "--notify-servicenow-credentials-file", creds, "--notify-servicenow-assignment-group", "grp"}
	for _, args := range [][]string{base, append(append([]string{}, base...), "--db", filepath.Join(dir, "w.db"))} {
		calls = 0
		table.mu.Lock()
		table.records, table.creates, table.notes = map[string]map[string]string{}, 0, 0
		table.mu.Unlock()
		cmd := watchCommand(&bytes.Buffer{}, &cfg, &output, &requireComplete, &failOn, &allNamespaces, collect, func() (dynamic.Interface, error) { return nil, nil })
		cmd.SetArgs(args)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		cmd.SetContext(ctx)
		if err := cmd.Execute(); err != nil {
			cancel()
			t.Fatal(err)
		}
		cancel()
		table.mu.Lock()
		if table.creates == 0 || table.creates != len(table.records) {
			t.Fatalf("%v: creates=%d distinct incidents=%d", args[len(args)-1], table.creates, len(table.records))
		}
		for id, rec := range table.records {
			if rec["state"] != "6" || rec["close_code"] != "Resolved by caller" || rec["assignment_group"] != "grp" {
				t.Fatalf("%s not resolved as configured: %v", id, rec)
			}
		}
		if table.notes != table.creates {
			t.Fatalf("want exactly one cleared work note per incident and none for unchanged repeats: notes=%d creates=%d", table.notes, table.creates)
		}
		table.mu.Unlock()
	}
}

func TestWatchServiceNowFailuresDoNotLogCredentials(t *testing.T) {
	b, err := evidence.Load("../../testdata/replay.json")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"message": "User Not Authenticated " + r.Header.Get("Authorization")}})
	}))
	defer srv.Close()
	dir := t.TempDir()
	creds := filepath.Join(dir, "servicenow")
	if err := os.WriteFile(creds, []byte("oauth-token-value-123"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	output, failOn := "json", "none"
	requireComplete, allNamespaces := false, false
	cmd := watchCommand(&bytes.Buffer{}, &cfg, &output, &requireComplete, &failOn, &allNamespaces, func(context.Context) (domain.Bundle, error) { return b, nil }, func() (dynamic.Interface, error) { return nil, nil })
	cmd.SetArgs([]string{"--samples", "1", "--interval", "1s", "--notify-servicenow-url", srv.URL, "--notify-servicenow-credentials-file", creds})
	var logs bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd.SetContext(logx.WithLogger(ctx, logx.New(&logs, logx.Options{})))
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), "ServiceNow incident delivery failed") || !strings.Contains(logs.String(), "status 401") {
		t.Fatalf("delivery failure not logged:\n%s", logs.String())
	}
	if strings.Contains(logs.String(), "oauth-token-value-123") {
		t.Fatalf("log leaks the token:\n%s", logs.String())
	}
}

func TestServiceNowFromFlags(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good")
	open := filepath.Join(dir, "open")
	if err := os.WriteFile(good, []byte("u:p\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(open, []byte("u:p"), 0o644); err != nil {
		t.Fatal(err)
	}
	if s, err := serviceNowFromFlags(serviceNowOptions{closeCode: "Resolved by caller"}); s != nil || err != nil {
		t.Fatalf("unconfigured: %v %v", s, err)
	}
	for _, bad := range []serviceNowOptions{
		{url: "https://x.service-now.com"},
		{credentialsFile: good},
		{assignmentGroup: "grp"},
		{url: "https://x.service-now.com", credentialsFile: open},
	} {
		if _, err := serviceNowFromFlags(bad); err == nil {
			t.Fatalf("%+v accepted", bad)
		}
	}
	s, err := serviceNowFromFlags(serviceNowOptions{url: "https://x.service-now.com", credentialsFile: good, caller: "c", category: "software", closeCode: "Solution provided"})
	if err != nil || s.Credentials != "u:p" || s.Caller != "c" || s.Category != "software" || s.CloseCode != "Solution provided" {
		t.Fatalf("%+v %v", s, err)
	}
}

func TestOutboxSenderDeliversServiceNowIncident(t *testing.T) {
	table := &serviceNowTable{records: map[string]map[string]string{}}
	srv := httptest.NewServer(table)
	defer srv.Close()
	creds := filepath.Join(t.TempDir(), "c")
	if err := os.WriteFile(creds, []byte("tok"), 0o600); err != nil {
		t.Fatal(err)
	}
	serviceNow, err := serviceNowFromFlags(serviceNowOptions{url: srv.URL, credentialsFile: creds, closeCode: "Resolved by caller"})
	if err != nil {
		t.Fatal(err)
	}
	send := outboxSender(nil, nil, nil, nil, nil, serviceNow)
	payload, _ := json.Marshal(domain.Incident{ID: "abc123", Severity: "warning", Resource: domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: "web"}})
	if err := send(context.Background(), "servicenow", "incident", payload); err != nil {
		t.Fatal(err)
	}
	if err := send(context.Background(), "servicenow", "incident-resolved", payload); err != nil {
		t.Fatal(err)
	}
	rec := table.records["k8g-incident-abc123"]
	if rec == nil || rec["urgency"] != "2" || rec["state"] != "6" {
		t.Fatalf("record %v", rec)
	}
	if err := outboxSender(nil, nil, nil, nil, nil, nil)(context.Background(), "servicenow", "incident", payload); err == nil {
		t.Fatal("unconfigured destination must fail so the outbox retries or dead-letters it")
	}
}

func TestDoctorServiceNowCheck(t *testing.T) {
	ctx := context.Background()
	if got := checkServiceNow(ctx, serviceNowOptions{}); got.Status != doctorNotConfigured {
		t.Fatalf("%+v", got)
	}
	if got := checkServiceNow(ctx, serviceNowOptions{url: "https://x.service-now.com"}); got.Status != doctorFail {
		t.Fatalf("partial flags: %+v", got)
	}
	table := &serviceNowTable{records: map[string]map[string]string{}}
	srv := httptest.NewServer(table)
	defer srv.Close()
	creds := filepath.Join(t.TempDir(), "c")
	if err := os.WriteFile(creds, []byte("u:p"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := checkServiceNow(ctx, serviceNowOptions{url: srv.URL, credentialsFile: creds}); got.Status != doctorOK {
		t.Fatalf("%+v", got)
	}
	fixed := withFixes([]doctorCheck{{Name: "servicenow", Status: doctorFail, Detail: "servicenow incident table check failed: status 401: User Not Authenticated"}}, nil)
	if !strings.Contains(fixed[0].Fix, "user:password") {
		t.Fatalf("fix %q", fixed[0].Fix)
	}
}
