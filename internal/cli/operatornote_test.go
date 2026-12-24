package cli

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/llm/local"
)

var noteAt = time.Date(2026, 11, 2, 14, 30, 0, 0, time.UTC)

func notedIncident() similarIncident {
	return similarIncident{Resource: "Deployment/shop/checkout-api", Severity: "critical", Lifecycle: "resolved", Rules: []string{"pod.oom-killed"},
		OperatorNote: &domain.OperatorNote{Text: "Raised checkout-api memory to 512Mi in shop; ask ops@example.com, password=hunter2hunter2", Actor: "alice@example.com", RecordedAt: noteAt, Unverified: true}}
}

func TestToSimilarIncidentCarriesTheOperatorNote(t *testing.T) {
	note := &domain.OperatorNote{Text: "restart fixed it", Actor: "alice", RecordedAt: noteAt, Unverified: true}
	got := toSimilarIncident(incidentstore.IncidentDigest{Kind: "Deployment", Namespace: "shop", Name: "api", OperatorNote: note})
	if got.OperatorNote != note || got.Resource != "Deployment/shop/api" {
		t.Fatalf("%+v", got)
	}
}

func TestPromptIncidentsDropTheActorAndKeepTheNoteUnverified(t *testing.T) {
	in := []similarIncident{notedIncident(), {Resource: "Pod/shop/x"}}
	out := promptIncidents(in)
	if out[0].OperatorNote.Actor != "" || !out[0].OperatorNote.Unverified || !out[0].OperatorNote.RecordedAt.Equal(time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)) || out[1].OperatorNote != nil {
		t.Fatalf("%+v", out)
	}
	if in[0].OperatorNote.Actor == "" {
		t.Fatal("promptIncidents changed its input")
	}
}

func TestGraphContextAdvisorPutsTheOperatorNoteInsideTheUntrustedBlock(t *testing.T) {
	inner := &capturingAdvisor{}
	if _, err := (graphContextAdvisor{inner: inner, incidents: []similarIncident{notedIncident()}}).Choose(context.Background(), "base prompt", []string{"A", "B"}); err != nil {
		t.Fatal(err)
	}
	header := strings.Index(inner.prompt, "untrusted JSON reference data")
	note := strings.Index(inner.prompt, `"operatorNote":{"text":"Raised checkout-api memory`)
	if header < 0 || note < header || !strings.Contains(inner.prompt, `"unverified":true`) {
		t.Fatalf("note not inside the untrusted block: %s", inner.prompt)
	}
	if strings.Contains(inner.prompt, "alice") {
		t.Fatalf("the actor reached the prompt: %s", inner.prompt)
	}
}

func TestOperatorNoteGoesThroughTheEgressGuard(t *testing.T) {
	guard, err := local.NewEgressGuard(local.DefaultEgressPolicy(), true)
	if err != nil {
		t.Fatal(err)
	}
	var preview bytes.Buffer
	guard.DryRun = &preview
	key, err := local.NewCredential("sk-test-0123456789abcdefghij")
	if err != nil {
		t.Fatal(err)
	}
	hosted := local.Advisor{Endpoint: "https://api.openai.com/v1", Model: "m", Timeout: time.Second, Provider: local.ProviderOpenAICompatible, APIKey: key, AllowExternal: true, AllowedHosts: []string{"api.openai.com"}, Guard: guard}
	advisor := graphContextAdvisor{inner: hosted, incidents: []similarIncident{notedIncident()}, guard: guard}
	if _, err := advisor.Choose(context.Background(), "base prompt", []string{"A", "B"}); !errors.Is(err, local.ErrEgressDryRun) {
		t.Fatalf("expected a dry run, got %v", err)
	}
	sent := preview.String()
	for _, leak := range []string{"checkout-api", "shop", "hunter2hunter2", "ops@example.com", "alice"} {
		if strings.Contains(sent, leak) {
			t.Errorf("%q reached the provider: %s", leak, sent)
		}
	}
	for _, kept := range []string{"operatorNote", "Raised", "512Mi", "[redacted:", "unverified"} {
		if !strings.Contains(sent, kept) {
			t.Errorf("expected %q in the request: %s", kept, sent)
		}
	}
}

func TestInvestigateTextOutputLabelsOperatorNotesUnverified(t *testing.T) {
	inv := &domain.Investigation{
		PriorKnowledge:   &domain.PriorIncidentKnowledge{IncidentID: "inc-1", OperatorNote: &domain.OperatorNote{Text: "rolled back\x1b[2J the config", Actor: "bob", RecordedAt: noteAt, Unverified: true}},
		SimilarIncidents: []similarIncident{notedIncident(), {Resource: "Pod/shop/x"}},
	}
	var out bytes.Buffer
	if err := render(&out, domain.Report{Investigation: inv}, "table", "investigate", false); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"Operator note on prior incident inc-1 (unverified; bob, 2026-11-02T14:30:00Z): rolled back[2J the config",
		"Operator note on similar incident Deployment/shop/checkout-api (unverified; alice@example.com, 2026-11-02T14:30:00Z): Raised checkout-api memory",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	if strings.Contains(text, "\x1b") || strings.Count(text, "Operator note") != 2 {
		t.Fatalf("unexpected output:\n%s", text)
	}
}

func TestSearchRunbooksToolReturnsOperatorNotes(t *testing.T) {
	embed, _ := conceptEmbeddingServer(t)
	dir, db := indexedCollection(t, embed.URL, "concept")
	store, err := incidentstore.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	records, err := store.List(context.Background(), incidentstore.ListFilter{})
	_ = store.Close()
	if err != nil || len(records) == 0 {
		t.Fatalf("no persisted incidents: %v", err)
	}
	for _, r := range records {
		if code, _, errOut := run(t, "incidents", "feedback", "--db", db, "--id", r.ID, "--label", "actionable", "--actor", "oncall", "--note", "resolved "+r.ResourceName); code != 0 {
			t.Fatal(errOut)
		}
	}
	var stderr bytes.Buffer
	o, err := buildToolOptions(t, &stderr, "--incidents-db", db, "--runbooks-path", dir, "--embedding-endpoint", embed.URL, "--embedding-model", "concept")
	if err != nil {
		t.Fatal(err)
	}
	out := searchTool(t, o, `{"query":"memory","k":3,"target":"Deployment/demo/checkout"}`)
	if len(out.SimilarIncidents) == 0 {
		t.Fatalf("no similar incidents: %+v", out)
	}
	for _, si := range out.SimilarIncidents {
		n := si.OperatorNote
		name := si.Resource[strings.LastIndexByte(si.Resource, '/')+1:]
		if n == nil || n.Text != "resolved "+name || n.Actor != "oncall" || !n.Unverified || n.RecordedAt.IsZero() {
			t.Fatalf("operator note missing or wrong on %s: %+v", si.Resource, n)
		}
	}
}
