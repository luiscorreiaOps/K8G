package cli

import (
	"bytes"
	"context"
	"encoding/json"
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
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"k8s.io/client-go/dynamic"
)

// TestWatchPersistsIncidentsWhenDBConfigured: with --db, watch must persist
// sampled incidents to the incidents table, not only use the store for the
// notification outbox.
func TestWatchPersistsIncidentsWhenDBConfigured(t *testing.T) {
	b, err := evidence.Load("../../testdata/replay.json")
	if err != nil {
		t.Fatal(err)
	}
	collect := func(context.Context) (domain.Bundle, error) { return b, nil }
	connect := func() (dynamic.Interface, error) { return nil, nil }

	cfg := config.Default()
	output := "json"
	requireComplete := false
	failOn := "none"
	allNamespaces := false
	cmd := watchCommand(&bytes.Buffer{}, &cfg, &output, &requireComplete, &failOn, &allNamespaces, collect, connect)

	dbPath := filepath.Join(t.TempDir(), "watch.db")
	cmd.SetArgs([]string{"--samples", "1", "--db", dbPath})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd.SetContext(ctx)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}

	store, err := incidentstore.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	records, err := store.List(context.Background(), incidentstore.ListFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(records) == 0 {
		t.Fatal("expected the sampled incident(s) to be persisted into the incidents table, got none")
	}
}

// TestWatchInvestigatePersistsHistoryPerIncidentOnce: --investigate runs one
// deterministic investigation per new incident ID and persists it; a later
// sample with the same open incident adds no duplicate run.
func TestWatchInvestigatePersistsHistoryPerIncidentOnce(t *testing.T) {
	b, err := evidence.Load("../../testdata/replay.json")
	if err != nil {
		t.Fatal(err)
	}
	collect := func(context.Context) (domain.Bundle, error) { return b, nil }
	connect := func() (dynamic.Interface, error) { return nil, nil }

	cfg := config.Default()
	output := "json"
	requireComplete := false
	failOn := "none"
	allNamespaces := false
	cmd := watchCommand(&bytes.Buffer{}, &cfg, &output, &requireComplete, &failOn, &allNamespaces, collect, connect)

	dbPath := filepath.Join(t.TempDir(), "watch.db")
	cmd.SetArgs([]string{"--samples", "2", "--interval", "1s", "--db", dbPath, "--investigate"})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd.SetContext(ctx)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}

	store, err := incidentstore.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	incidents, err := store.List(context.Background(), incidentstore.ListFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(incidents) == 0 {
		t.Fatal("expected at least one sampled incident to exercise --investigate against")
	}
	history, err := store.InvestigationHistory(context.Background(), incidents[0].ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 1 {
		t.Fatalf("expected exactly one investigation run across both samples (same incident ID both times), got %d: %+v", len(history), history)
	}
	if history[0].IncidentID != incidents[0].ID {
		t.Fatalf("expected history keyed by incident ID, got %+v", history[0])
	}
}

// TestWatchInvestigateRequiresDB: --investigate without --db fails fast,
// since it exists to persist history.
func TestWatchInvestigateRequiresDB(t *testing.T) {
	b, err := evidence.Load("../../testdata/replay.json")
	if err != nil {
		t.Fatal(err)
	}
	collect := func(context.Context) (domain.Bundle, error) { return b, nil }
	connect := func() (dynamic.Interface, error) { return nil, nil }

	cfg := config.Default()
	output := "json"
	requireComplete := false
	failOn := "none"
	allNamespaces := false
	cmd := watchCommand(&bytes.Buffer{}, &cfg, &output, &requireComplete, &failOn, &allNamespaces, collect, connect)
	cmd.SetArgs([]string{"--samples", "1", "--investigate"})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd.SetContext(ctx)
	if err := cmd.Execute(); err == nil {
		t.Fatal("expected --investigate without --db to fail")
	}
}

// TestWatchDoesNotPersistIncidentsWithoutDB: without --db nothing is
// persisted and nothing errors.
func TestWatchDoesNotPersistIncidentsWithoutDB(t *testing.T) {
	b, err := evidence.Load("../../testdata/replay.json")
	if err != nil {
		t.Fatal(err)
	}
	collect := func(context.Context) (domain.Bundle, error) { return b, nil }
	connect := func() (dynamic.Interface, error) { return nil, nil }

	cfg := config.Default()
	output := "json"
	requireComplete := false
	failOn := "none"
	allNamespaces := false
	cmd := watchCommand(&bytes.Buffer{}, &cfg, &output, &requireComplete, &failOn, &allNamespaces, collect, connect)
	cmd.SetArgs([]string{"--samples", "1"})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd.SetContext(ctx)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
}

// TestWatchResolvesPagerDutyAlertWhenIncidentClears: an incident alerted in
// one sample and absent from the next complete sample is resolved in
// PagerDuty under the same dedup key.
func TestWatchResolvesPagerDutyAlertWhenIncidentClears(t *testing.T) {
	b, err := evidence.Load("../../testdata/replay.json")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	actions := map[string][]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev struct {
			EventAction string `json:"event_action"`
			DedupKey    string `json:"dedup_key"`
		}
		_ = json.NewDecoder(r.Body).Decode(&ev)
		mu.Lock()
		actions[ev.DedupKey] = append(actions[ev.DedupKey], ev.EventAction)
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()
	keyFile := filepath.Join(t.TempDir(), "pd-key")
	if err := os.WriteFile(keyFile, []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	collect := func(context.Context) (domain.Bundle, error) {
		calls++
		if calls == 1 {
			return b, nil
		}
		healthy := b
		healthy.Evidence = nil
		return healthy, nil
	}
	connect := func() (dynamic.Interface, error) { return nil, nil }
	cfg := config.Default()
	output, failOn := "json", "none"
	requireComplete, allNamespaces := false, false
	for _, args := range [][]string{
		{"--samples", "2", "--interval", "1s", "--notify-pagerduty-routing-key-file", keyFile, "--notify-pagerduty-events-url", srv.URL},
		{"--samples", "2", "--interval", "1s", "--notify-pagerduty-routing-key-file", keyFile, "--notify-pagerduty-events-url", srv.URL, "--db", filepath.Join(t.TempDir(), "w.db")},
	} {
		calls = 0
		mu.Lock()
		actions = map[string][]string{}
		mu.Unlock()
		cmd := watchCommand(&bytes.Buffer{}, &cfg, &output, &requireComplete, &failOn, &allNamespaces, collect, connect)
		cmd.SetArgs(args)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		cmd.SetContext(ctx)
		if err := cmd.Execute(); err != nil {
			cancel()
			t.Fatal(err)
		}
		cancel()
		mu.Lock()
		resolved := 0
		for key, acts := range actions {
			if !strings.HasPrefix(key, "k8g-incident-") {
				continue
			}
			if len(acts) != 2 || acts[0] != "trigger" || acts[1] != "resolve" {
				t.Fatalf("%v: %s got %v, want trigger then resolve", args, key, acts)
			}
			resolved++
		}
		mu.Unlock()
		if resolved == 0 {
			t.Fatalf("%v: no incident was alerted", args)
		}
	}
}

func TestWatchKeepsPagerDutyAlertOpenAfterPartialSample(t *testing.T) {
	b, err := evidence.Load("../../testdata/replay.json")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	resolves := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev struct {
			EventAction string `json:"event_action"`
		}
		_ = json.NewDecoder(r.Body).Decode(&ev)
		mu.Lock()
		if ev.EventAction == "resolve" {
			resolves++
		}
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()
	keyFile := filepath.Join(t.TempDir(), "pd-key")
	if err := os.WriteFile(keyFile, []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	collect := func(context.Context) (domain.Bundle, error) {
		calls++
		if calls == 1 {
			return b, nil
		}
		partial := b
		partial.Evidence = nil
		partial.Coverage = append([]domain.Coverage{}, b.Coverage...)
		partial.Coverage[0].Status = "unavailable"
		partial.Coverage[0].Reason = "access-denied"
		return partial, nil
	}
	cfg := config.Default()
	output, failOn := "json", "none"
	requireComplete, allNamespaces := false, false
	cmd := watchCommand(&bytes.Buffer{}, &cfg, &output, &requireComplete, &failOn, &allNamespaces, collect, func() (dynamic.Interface, error) { return nil, nil })
	cmd.SetArgs([]string{"--samples", "2", "--interval", "1s", "--notify-pagerduty-routing-key-file", keyFile, "--notify-pagerduty-events-url", srv.URL})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd.SetContext(ctx)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if resolves != 0 {
		t.Fatalf("partial sample resolved %d alert(s)", resolves)
	}
}

func TestWatchOpensOneJiraIssuePerIncidentAcrossSamples(t *testing.T) {
	b, err := evidence.Load("../../testdata/replay.json")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	labels := map[string]bool{}
	creates := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/rest/api/2/search/jql":
			var issues []map[string]string
			for l := range labels {
				if strings.Contains(r.URL.Query().Get("jql"), `"`+l+`"`) {
					issues = append(issues, map[string]string{"key": "OPS-1"})
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"issues": issues})
		case "/rest/api/2/issue":
			var body struct {
				Fields struct {
					Labels []string `json:"labels"`
				} `json:"fields"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			labels[body.Fields.Labels[1]] = true
			creates++
			w.WriteHeader(http.StatusCreated)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	creds := filepath.Join(dir, "jira")
	if err := os.WriteFile(creds, []byte("ops@example.com:tok"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	output, failOn := "json", "none"
	requireComplete, allNamespaces := false, false
	cmd := watchCommand(&bytes.Buffer{}, &cfg, &output, &requireComplete, &failOn, &allNamespaces, func(context.Context) (domain.Bundle, error) { return b, nil }, func() (dynamic.Interface, error) { return nil, nil })
	cmd.SetArgs([]string{"--samples", "2", "--interval", "1s", "--db", filepath.Join(dir, "w.db"), "--notify-jira-url", srv.URL, "--notify-jira-project", "OPS", "--notify-jira-credentials-file", creds})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd.SetContext(ctx)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if creates == 0 || creates != len(labels) {
		t.Fatalf("creates=%d distinct incidents=%d", creates, len(labels))
	}
}

func TestWatchStoreKeepRetainsOnlyTheNewestBundles(t *testing.T) {
	b, err := evidence.Load("../../testdata/replay.json")
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	output, failOn := "json", "none"
	requireComplete, allNamespaces := false, false
	dir := filepath.Join(t.TempDir(), "run")
	cmd := watchCommand(&bytes.Buffer{}, &cfg, &output, &requireComplete, &failOn, &allNamespaces, func(context.Context) (domain.Bundle, error) { return b, nil }, func() (dynamic.Interface, error) { return nil, nil })
	cmd.SetArgs([]string{"--samples", "3", "--interval", "1s", "--store-dir", dir, "--store-keep", "1"})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd.SetContext(ctx)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("--store-keep 1 after 3 samples: want 1 bundle, got %d", len(entries))
	}
}

func TestWatchStoreKeepRequiresStoreDir(t *testing.T) {
	cfg := config.Default()
	output, failOn := "json", "none"
	requireComplete, allNamespaces := false, false
	cmd := watchCommand(&bytes.Buffer{}, &cfg, &output, &requireComplete, &failOn, &allNamespaces, func(context.Context) (domain.Bundle, error) { return domain.Bundle{}, nil }, func() (dynamic.Interface, error) { return nil, nil })
	cmd.SetArgs([]string{"--samples", "1", "--store-keep", "2"})
	cmd.SetContext(context.Background())
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "require store-dir") {
		t.Fatalf("want a store-dir requirement error, got %v", err)
	}
}

func TestWatchClosesJiraIssueWhenIncidentClears(t *testing.T) {
	b, err := evidence.Load("../../testdata/replay.json")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	open := map[string]string{} // label -> key
	var comments, transitions int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.URL.Path == "/rest/api/2/search/jql":
			var issues []map[string]string
			for l, k := range open {
				if strings.Contains(r.URL.Query().Get("jql"), `"`+l+`"`) {
					issues = append(issues, map[string]string{"key": k})
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"issues": issues})
		case r.URL.Path == "/rest/api/2/issue":
			var body struct {
				Fields struct {
					Labels []string `json:"labels"`
				} `json:"fields"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			open[body.Fields.Labels[1]] = "OPS-" + body.Fields.Labels[1]
			w.WriteHeader(http.StatusCreated)
		case strings.HasSuffix(r.URL.Path, "/comment"):
			comments++
			w.WriteHeader(http.StatusCreated)
		case strings.HasSuffix(r.URL.Path, "/transitions") && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`{"transitions":[{"id":"31","name":"Done"}]}`))
		case strings.HasSuffix(r.URL.Path, "/transitions"):
			key := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/rest/api/2/issue/"), "/transitions")
			for l, k := range open {
				if k == key {
					delete(open, l)
				}
			}
			transitions++
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	creds := filepath.Join(dir, "jira")
	if err := os.WriteFile(creds, []byte("pat"), 0o600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	collect := func(context.Context) (domain.Bundle, error) {
		calls++
		if calls == 1 {
			return b, nil
		}
		healthy := b
		healthy.Evidence = nil
		return healthy, nil
	}
	cfg := config.Default()
	output, failOn := "json", "none"
	requireComplete, allNamespaces := false, false
	base := []string{"--samples", "2", "--interval", "1s", "--notify-jira-url", srv.URL, "--notify-jira-project", "OPS", "--notify-jira-credentials-file", creds, "--notify-jira-resolve-transition", "Done"}
	for _, args := range [][]string{base, append(append([]string{}, base...), "--db", filepath.Join(dir, "w.db"))} {
		calls, comments, transitions = 0, 0, 0
		cmd := watchCommand(&bytes.Buffer{}, &cfg, &output, &requireComplete, &failOn, &allNamespaces, collect, func() (dynamic.Interface, error) { return nil, nil })
		cmd.SetArgs(args)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		cmd.SetContext(ctx)
		if err := cmd.Execute(); err != nil {
			cancel()
			t.Fatal(err)
		}
		cancel()
		mu.Lock()
		if comments == 0 || transitions != comments || len(open) != 0 {
			mu.Unlock()
			t.Fatalf("%v: every cleared incident needs a comment and a transition: comments=%d transitions=%d still open=%v", args[len(args)-1], comments, transitions, open)
		}
		mu.Unlock()
	}
}

// TestWatchOutboxNotifiesOncePerIncidentOpenPeriod: with --db, an incident
// that stays open across samples is delivered once, not once per sample,
// and is delivered again only after it resolved and came back.
func TestWatchOutboxNotifiesOncePerIncidentOpenPeriod(t *testing.T) {
	b, err := evidence.Load("../../testdata/replay.json")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	deliveries := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p struct {
			Event string `json:"event"`
			Data  struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		_ = json.NewDecoder(r.Body).Decode(&p)
		if p.Event == "incident" {
			mu.Lock()
			deliveries[p.Data.ID]++
			mu.Unlock()
		}
	}))
	defer srv.Close()
	// Samples 1-3 show the incidents, sample 4 is a complete healthy
	// sample that resolves them, sample 5 shows them again.
	calls := 0
	collect := func(context.Context) (domain.Bundle, error) {
		calls++
		if calls == 4 {
			healthy := b
			healthy.Evidence = nil
			return healthy, nil
		}
		return b, nil
	}
	connect := func() (dynamic.Interface, error) { return nil, nil }
	cfg := config.Default()
	output, failOn := "json", "none"
	requireComplete, allNamespaces := false, false
	cmd := watchCommand(&bytes.Buffer{}, &cfg, &output, &requireComplete, &failOn, &allNamespaces, collect, connect)
	cmd.SetArgs([]string{"--samples", "5", "--interval", "1s", "--notify-webhook", srv.URL, "--db", filepath.Join(t.TempDir(), "w.db")})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd.SetContext(ctx)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(deliveries) == 0 {
		t.Fatal("expected at least one incident to be delivered")
	}
	for id, n := range deliveries {
		if n != 2 {
			t.Fatalf("incident %s delivered %d time(s); want 2 (once for each open period, not once per sample)", id, n)
		}
	}
}

// TestThePagerDutyEventsURLNeedsARoutingKey pins that the events URL is
// never ignored: without a routing key file both commands refuse it
// before touching the cluster or any destination.
func TestThePagerDutyEventsURLNeedsARoutingKey(t *testing.T) {
	cfg := config.Default()
	output, failOn := "json", "none"
	requireComplete, allNamespaces := false, false
	collect := func(context.Context) (domain.Bundle, error) {
		t.Fatal("watch collected with a refused flag")
		return domain.Bundle{}, nil
	}
	watch := watchCommand(&bytes.Buffer{}, &cfg, &output, &requireComplete, &failOn, &allNamespaces, collect, func() (dynamic.Interface, error) { return nil, nil })
	watch.SetArgs([]string{"--samples", "1", "--notify-pagerduty-events-url", "https://events.eu.pagerduty.com/v2/enqueue"})
	watch.SetContext(context.Background())
	if err := watch.Execute(); err == nil || !strings.Contains(err.Error(), "requires --notify-pagerduty-routing-key-file") {
		t.Fatalf("watch: %v", err)
	}
	// A destination that fails the test if anything reaches it: a
	// refused command must send nothing, to any destination.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("a refused integrations test reached %s", r.URL.Path)
	}))
	defer srv.Close()
	test := integrationsCommand(&bytes.Buffer{}, &bytes.Buffer{})
	test.SetArgs([]string{"test", "--notify-webhook", srv.URL, "--notify-pagerduty-events-url", "https://events.eu.pagerduty.com/v2/enqueue"})
	test.SetContext(context.Background())
	if err := test.Execute(); err == nil || !strings.Contains(err.Error(), "requires --notify-pagerduty-routing-key-file") {
		t.Fatalf("integrations test: %v", err)
	}
}
