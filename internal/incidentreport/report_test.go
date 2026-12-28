package incidentreport

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
)

var update = flag.Bool("update", false, "rewrite the golden files")

var t0 = time.Date(2026, 11, 2, 10, 0, 0, 0, time.UTC)

// fixtureStore holds two incidents: "checkout", resolved, with a full
// history, and "bare", open, with nothing but its row.
func fixtureStore(t *testing.T) *incidentstore.Store {
	t.Helper()
	s, err := incidentstore.Open(filepath.Join(t.TempDir(), "incidents.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	ctx := context.Background()
	deploy := domain.ResourceRef{Kind: "Deployment", Namespace: "shop", Name: "checkout"}
	pod := domain.ResourceRef{Kind: "Pod", Namespace: "shop", Name: "checkout-7d9f"}
	checkout := domain.Incident{ID: "checkout", Resource: deploy, Severity: "critical", Rules: []string{"pod.oom-killed", "pod.crash-loop"}, FindingRefs: []string{"f1", "f2"}, Correlation: "ownership",
		Timeline: []domain.IncidentObservation{{EvidenceID: "ev-oom", ObservedAt: t0.Add(time.Minute), Resource: pod}}}
	bare := domain.Incident{ID: "bare", Resource: domain.ResourceRef{Kind: "Service", Namespace: "edge", Name: "api"}, Severity: "warning", Rules: []string{"service.no-endpoints"}, FindingRefs: []string{"f3"}}
	if err := s.Upsert(ctx, "c1", "shop", []domain.Incident{checkout}, t0, false, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.Upsert(ctx, "c1", "edge", []domain.Incident{bare}, t0, false, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.Upsert(ctx, "c1", "shop", []domain.Incident{checkout}, t0.Add(20*time.Minute), false, "/vault/checkout.json"); err != nil {
		t.Fatal(err)
	}
	if err := s.Upsert(ctx, "c1", "shop", nil, t0.Add(3*time.Hour), true, ""); err != nil {
		t.Fatal(err)
	}
	inv := domain.Investigation{
		RunbookID: "oom-killed", DecisionSource: "deterministic", StopReason: "snapshot-query-budget-exhausted",
		Steps: []domain.InvestigationStep{{ID: "inspect-workload-status", ReadOnly: true}},
		RecentChanges: &domain.RecentChanges{Root: deploy, FirstFailureAt: t0.Add(30 * time.Second).Format(time.RFC3339),
			Changes:     []domain.RecentChange{{At: t0.Add(-5 * time.Minute).Format(time.RFC3339), Resource: deploy, Kind: "rollout", Summary: "image changed to shop/checkout:2.1 *new* <b>"}},
			Limitations: []string{"Events older than 1h have expired"}},
		Hypotheses: []domain.Hypothesis{
			{ID: "h1", Resource: pod, Category: "memory-limit", State: "supporting-event-observed", EvidenceRefs: []string{"ev-oom"}, Confidence: 0.62, Role: "probable-cause", Explanation: "Container exceeded its memory limit."},
			{ID: "h2", Resource: pod, Category: "probe-failure", State: "insufficient-evidence", Explanation: "No probe failure events."},
		},
		BlastRadius:         &domain.BlastRadius{Root: "Deployment/shop/checkout", Related: []string{"a", "b", "c"}, ObservedCount: 2, TotalCount: 3, Coverage: 0.67, Uncertain: true},
		ConcurrentIncidents: []domain.ConcurrentIncident{{IncidentID: "cart", Resource: domain.ResourceRef{Kind: "Deployment", Namespace: "shop", Name: "cart"}, Severity: "warning"}},
		ExternalProbes:      []domain.ExternalProbeResult{{Probe: "logs", Err: "loki timeout\x1b[2J"}},
	}
	if err := s.SaveInvestigation(ctx, "checkout", "c1", "shop", "Deployment", "checkout", t0.Add(2*time.Minute), inv); err != nil {
		t.Fatal(err)
	}
	finished := t0.Add(16 * time.Minute)
	for _, r := range []incidentstore.RemediationRecord{
		{PlanID: "plan-1", Operation: "bump-memory-request", ResourceKind: "Deployment", ResourceNamespace: "shop", ResourceName: "checkout", Status: "verification-failed", Stage: "verify", StartedAt: t0.Add(5 * time.Minute), FinishedAt: &finished, IncidentID: "checkout", Plan: []byte("{}"), Result: []byte("{}")},
		{PlanID: "plan-2", Operation: "bump-memory-request", ResourceKind: "Deployment", ResourceNamespace: "shop", ResourceName: "checkout", Status: "verified", Stage: "verify", StartedAt: t0.Add(18 * time.Minute), IncidentID: "checkout", Plan: []byte("{}"), Result: []byte("{}")},
	} {
		if err := s.UpsertRemediation(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []incidentstore.FeedbackRecord{
		{IncidentID: "checkout", Label: "actionable", Source: "operator", Actor: "alice", Note: "Raised the request to 512Mi; see [runbook](http://x) | `kubectl` AKIA" + "ABCDEFGHIJKLMNOP", CreatedAt: t0.Add(25 * time.Minute)},
		{IncidentID: "checkout", Label: "actionable", Source: "remediation-verified", Actor: "system:remediation", CreatedAt: t0.Add(19 * time.Minute)},
	} {
		f.Weight, f.FeatureSet, f.Features, f.FeaturesOrigin = 1, "f", []byte("{}"), "snapshot"
		if _, err := s.RecordFeedback(ctx, f); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, got, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s differs from the golden file (go test -run %s -update):\n%s", name, t.Name(), got)
	}
}

func render(t *testing.T, s *incidentstore.Store, id string) (markdown, js []byte) {
	t.Helper()
	in, err := Load(context.Background(), s, id)
	if err != nil {
		t.Fatal(err)
	}
	r := Build(in)
	var md bytes.Buffer
	if err := WriteMarkdown(&md, r); err != nil {
		t.Fatal(err)
	}
	raw, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return md.Bytes(), append(raw, '\n')
}

func TestReportGoldenFullHistory(t *testing.T) {
	md, js := render(t, fixtureStore(t), "checkout")
	golden(t, "checkout.md", md)
	golden(t, "checkout.json", js)
	text := string(md)
	for _, leak := range []string{"AKIA" + "ABCDEFGHIJKLMNOP", "\x1b", "<b>", "[runbook](http://x)"} {
		if strings.Contains(text, leak) {
			t.Errorf("%q reached the Markdown", leak)
		}
	}
}

func TestReportGoldenWithoutHistorySaysNoEvidence(t *testing.T) {
	md, js := render(t, fixtureStore(t), "bare")
	golden(t, "bare.md", md)
	golden(t, "bare.json", js)
	var r Report
	if err := json.Unmarshal(js, &r); err != nil {
		t.Fatal(err)
	}
	empty := map[string]bool{}
	for _, s := range r.Sections {
		if s.Empty {
			empty[s.Title] = true
			if want := map[bool]string{true: NoActionItems, false: NoEvidence}[s.Title == SectionActionItems]; len(s.Entries) != 1 || s.Entries[0].Text != want {
				t.Errorf("%s: %+v", s.Title, s.Entries)
			}
		}
	}
	for _, title := range []string{SectionImpact, SectionRootCause, SectionResolution, SectionActionItems} {
		if !empty[title] {
			t.Errorf("%s should be empty for an incident with no history", title)
		}
	}
}

func TestReportSectionsAreFixedAndOrdered(t *testing.T) {
	r := Build(Input{})
	var titles []string
	for _, s := range r.Sections {
		titles = append(titles, s.Title)
		if !s.Empty {
			t.Errorf("%s has entries without any record: %+v", s.Title, s.Entries)
		}
	}
	if got := strings.Join(titles, ","); got != "Summary,Timeline,Impact,Root cause,Detection,Resolution,Action items,Evidence gaps" {
		t.Fatal(got)
	}
}

func TestLoadReportsAMissingIncident(t *testing.T) {
	if _, err := Load(context.Background(), fixtureStore(t), "nope"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("got %v", err)
	}
}

func TestEscapeMarkdown(t *testing.T) {
	if got := EscapeMarkdown("a*b_c `d` [e](f) <g> | ~h & \\"); got != `a\*b\_c \`+"`"+`d\`+"`"+` \[e\](f) &lt;g&gt; \| \~h &amp; \\` {
		t.Fatal(got)
	}
}
