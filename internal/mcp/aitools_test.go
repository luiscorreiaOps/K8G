package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/knowledge"
	"github.com/luiscorreiaOps/K8G/internal/runbook"
)

func callOne(t *testing.T, o Options, name, args string) CallResult {
	t.Helper()
	resp := run(t, o, []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + name + `","arguments":` + args + `}}`,
	})
	if len(resp) != 1 {
		t.Fatalf("expected 1 response, got %d", len(resp))
	}
	var result CallResult
	if err := json.Unmarshal(resp[0].Result, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func openStore(t *testing.T) *incidentstore.Store {
	t.Helper()
	store, err := incidentstore.Open(filepath.Join(t.TempDir(), "incidents.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// TestToolRegistryIsReadOnlyAndStrict: every tool rejects unknown
// arguments, and no tool can execute, approve, label or train anything.
func TestToolRegistryIsReadOnlyAndStrict(t *testing.T) {
	names := map[string]bool{}
	for _, tool := range Tools {
		names[tool.Name] = true
		schema, ok := tool.InputSchema.(map[string]any)
		if !ok || schema["additionalProperties"] != false {
			t.Fatalf("tool %s must reject unknown arguments: %+v", tool.Name, tool.InputSchema)
		}
		for _, forbidden := range []string{"exec", "approve", "apply", "feedback", "label", "train", "promote", "rollback", "index"} {
			if strings.Contains(tool.Name, forbidden) {
				t.Fatalf("tool %s must not exist: agents cannot change the cluster or the ranking model", tool.Name)
			}
		}
	}
	for _, want := range []string{"search_runbooks", "describe_rule"} {
		if !names[want] {
			t.Fatalf("expected tool %s in the registry", want)
		}
	}
}

func TestSearchRunbooksRequiresConfiguration(t *testing.T) {
	result := callOne(t, testOptions(t), "search_runbooks", `{"query":"oom killed"}`)
	if !result.IsError || !strings.Contains(result.Content[0].Text, "--runbooks-path") {
		t.Fatalf("expected a --runbooks-path configuration error, got %+v", result)
	}
}

func TestSearchRunbooksRejectsInvalidArguments(t *testing.T) {
	called := false
	o := testOptions(t)
	o.RunbookSearch = func(context.Context, RunbookSearchRequest) (RunbookSearchResult, error) {
		called = true
		return RunbookSearchResult{}, nil
	}
	for _, args := range []string{
		`{}`,
		`{"query":""}`,
		`{"query":"   "}`,
		`{"query":"` + strings.Repeat("a", MaxRunbookQueryBytes+1) + `"}`,
		`{"query":"oom\u0000killed"}`,
		`{"query":"oom\u202ekilled"}`,
		`{"query":"oom","k":0}`,
		`{"query":"oom","k":11}`,
		`{"query":"oom","mode":"vector"}`,
		`{"query":"oom","query":"other"}`,
		`{"query":"oom","target":"checkout"}`,
		`{"query":"oom","target":"Widget/payments/api"}`,
		`{"query":"oom","target":"Deployment/payments/api/extra"}`,
		`{"query":"oom","target":"Deployment/pay%/api"}`,
		`{"query":"oom","target":"Deployment/payments/API"}`,
		`{"query":"oom","target":"Deployment//api"}`,
	} {
		result := callOne(t, o, "search_runbooks", args)
		if !result.IsError {
			t.Fatalf("args %s: expected a tool error result, got %+v", args, result)
		}
	}
	if called {
		t.Fatal("an invalid request must never reach the searcher")
	}
	if result := callOne(t, o, "search_runbooks", `{"query":"oom","k":11}`); !strings.Contains(fmt.Sprint(result), fmt.Sprintf("k must be between 1 and %d", MaxRunbookResults)) {
		t.Fatalf("an out-of-range k must name the bounds, got %+v", result)
	}
}

func TestSearchRunbooksPassesAValidatedRequestAndScopesIncidentsToTheServer(t *testing.T) {
	bundle := freshBundle(t)
	var got RunbookSearchRequest
	o := testOptions(t)
	o.RunbookSearch = func(_ context.Context, req RunbookSearchRequest) (RunbookSearchResult, error) {
		got = req
		return RunbookSearchResult{Mode: "lexical", Fallback: "no embedding model configured on this server; lexical retrieval only", Passages: []RunbookPassage{{Path: "oom-killed.md", Heading: "Container OOMKilled", Snippet: "Raise the memory limit", Score: 0.0328, Signals: []string{"bm25", "entity"}}}}, nil
	}

	result := callOne(t, o, "search_runbooks", `{"query":"  container OOMKilled  ","k":3,"target":"deployment/`+bundle.Namespace+`/checkout"}`)
	if result.IsError {
		t.Fatalf("expected search_runbooks to succeed: %+v", result)
	}
	if got.Query != "container OOMKilled" || got.K != 3 || got.Target == nil || *got.Target != (RunbookTarget{Kind: "Deployment", Namespace: bundle.Namespace, Name: "checkout"}) || got.IncidentScope != nil {
		t.Fatalf("unexpected request without an incidents database: %+v target %+v", got, got.Target)
	}
	var out RunbookSearchResult
	if err := json.Unmarshal([]byte(result.Content[0].Text), &out); err != nil {
		t.Fatal(err)
	}
	if out.Mode != "lexical" || !strings.Contains(out.Fallback, "lexical") || len(out.Passages) != 1 || out.Passages[0].Path != "oom-killed.md" {
		t.Fatalf("unexpected result: %s", result.Content[0].Text)
	}

	o.IncidentStore = openStore(t)
	result = callOne(t, o, "search_runbooks", `{"query":"oom","target":"Deployment/`+bundle.Namespace+`/checkout"}`)
	if result.IsError || got.K != DefaultRunbookK || got.IncidentScope == nil || *got.IncidentScope != (IncidentScope{Cluster: bundle.Cluster, Namespace: bundle.Namespace}) {
		t.Fatalf("expected incidents scoped to the server's own cluster and namespace: %+v %+v", result, got.IncidentScope)
	}

	result = callOne(t, o, "search_runbooks", `{"query":"oom","target":"Deployment/other-namespace/checkout"}`)
	if result.IsError || got.IncidentScope != nil || !strings.Contains(result.Content[0].Text, "limited to this server's namespace") {
		t.Fatalf("a target outside the server's namespace must get no incident history: %+v %+v", result, got.IncidentScope)
	}

	result = callOne(t, o, "search_runbooks", `{"query":"oom"}`)
	if result.IsError || got.IncidentScope != nil || !strings.Contains(result.Content[0].Text, "pass target") {
		t.Fatalf("without a target no incident history is searched: %+v", result)
	}

	o.Collect = func(context.Context) (domain.Bundle, error) { return domain.Bundle{}, errors.New("unreachable") }
	result = callOne(t, o, "search_runbooks", `{"query":"oom","target":"Deployment/payments/checkout"}`)
	if result.IsError || got.IncidentScope != nil || !strings.Contains(result.Content[0].Text, "collection failed") {
		t.Fatalf("a collection failure must still return runbook passages: %+v", result)
	}
}

func TestSearchRunbooksErrorsAreClearAndDoNotLeakDetail(t *testing.T) {
	o := testOptions(t)
	o.RunbookSearch = func(context.Context, RunbookSearchRequest) (RunbookSearchResult, error) {
		return RunbookSearchResult{}, ErrRunbooksNotIndexed
	}
	result := callOne(t, o, "search_runbooks", `{"query":"oom"}`)
	if !result.IsError || !strings.Contains(result.Content[0].Text, "k8g docs index") {
		t.Fatalf("expected a not-indexed hint, got %+v", result)
	}
	o.RunbookSearch = func(context.Context, RunbookSearchRequest) (RunbookSearchResult, error) {
		return RunbookSearchResult{}, errors.New("open /srv/secret/path/incidents.db: permission denied")
	}
	result = callOne(t, o, "search_runbooks", `{"query":"oom"}`)
	if !result.IsError || result.Content[0].Text != "cannot search runbooks" {
		t.Fatalf("expected a generic error without internal detail, got %+v", result)
	}
}

func TestDescribeRuleReturnsThePackNoteAndTypedRunbook(t *testing.T) {
	result := callOne(t, testOptions(t), "describe_rule", `{"rule":"pod.crash-loop"}`)
	if result.IsError {
		t.Fatalf("expected describe_rule to succeed: %+v", result)
	}
	var d RuleDescription
	if err := json.Unmarshal([]byte(result.Content[0].Text), &d); err != nil {
		t.Fatal(err)
	}
	entry, _ := knowledge.Lookup("pod.crash-loop")
	proc, _ := runbook.Lookup("pod.crash-loop")
	if d.Rule != "pod.crash-loop" || d.Entry != "pod.crash-loop" || d.Meaning != entry.Meaning || len(d.SafeChecks) == 0 || len(d.DoNot) == 0 {
		t.Fatalf("unexpected description: %+v", d)
	}
	if d.Pack.Version != knowledge.Version() || d.Pack.SHA256 != knowledge.SHA256() {
		t.Fatalf("expected the embedded pack's version and hash, got %+v", d.Pack)
	}
	if !d.HasTypedRunbook || d.TypedRunbook == nil || d.TypedRunbook.ID != proc.ID || len(d.TypedRunbook.Steps) != 2 {
		t.Fatalf("expected the typed runbook %s, got %+v", proc.ID, d.TypedRunbook)
	}

	result = callOne(t, testOptions(t), "describe_rule", `{"rule":"falco:terminal-shell-in-container"}`)
	if result.IsError || !strings.Contains(result.Content[0].Text, `"entry":"falco:*"`) || !strings.Contains(result.Content[0].Text, `"hasTypedRunbook":false`) {
		t.Fatalf("expected the falco family entry without a typed runbook, got %+v", result)
	}
}

func TestDescribeRuleRejectsUnknownAndMalformedRules(t *testing.T) {
	for _, args := range []string{
		`{}`,
		`{"rule":""}`,
		`{"rule":"Pod.CrashLoop"}`,
		`{"rule":"pod.crash-loop","extra":1}`,
		`{"rule":"falco:*"}`,
		`{"rule":"../../etc/passwd"}`,
		`{"rule":"` + strings.Repeat("a", maxRuleBytes+1) + `"}`,
		`{"rule":"no.such-rule-xyz"}`,
	} {
		result := callOne(t, testOptions(t), "describe_rule", args)
		if !result.IsError {
			t.Fatalf("args %s: expected a tool error result, got %+v", args, result)
		}
		if strings.Contains(result.Content[0].Text, "no.such-rule-xyz") || strings.Contains(result.Content[0].Text, "passwd") {
			t.Fatalf("args %s: the error must not echo the input: %s", args, result.Content[0].Text)
		}
	}
}

func TestIncidentsRankingIsOffByDefaultAndReadOnlyWhenEnabled(t *testing.T) {
	plain := callOne(t, testOptions(t), "incidents", `{}`)
	if plain.IsError || strings.Contains(plain.Content[0].Text, `"rank"`) {
		t.Fatalf("incidents must be unranked by default: %+v", plain)
	}
	o := testOptions(t)
	o.IncidentStore = openStore(t)
	o.Ranking = true
	if again := callOne(t, o, "incidents", `{}`); again.IsError {
		t.Fatalf("expected ranked incidents: %+v", again)
	} else {
		var r domain.Report
		if err := json.Unmarshal([]byte(again.Content[0].Text), &r); err != nil {
			t.Fatal(err)
		}
		if len(r.Incidents) == 0 {
			t.Fatal("fixture has no incidents")
		}
		for _, inc := range r.Incidents {
			if inc.Rank == nil || inc.Rank.Scope != "within-severity" || len(inc.Rank.Contributions) == 0 || len(inc.Rank.Contributions) > 3 {
				t.Fatalf("expected a rank with its top contributions on every incident, got %+v", inc.Rank)
			}
		}
		for i := 1; i < len(r.Incidents); i++ {
			if severityIndex(r.Incidents[i-1].Severity) > severityIndex(r.Incidents[i].Severity) {
				t.Fatalf("within-severity ranking must keep severity order: %s before %s", r.Incidents[i-1].Severity, r.Incidents[i].Severity)
			}
		}
	}
	if plainAgain := callOne(t, testOptions(t), "incidents", `{}`); plainAgain.IsError || strings.Contains(plainAgain.Content[0].Text, `"rank"`) {
		t.Fatalf("ranking must stay off without the option: %+v", plainAgain)
	}

	o.IncidentStore = nil
	if result := callOne(t, o, "incidents", `{}`); !result.IsError || result.Content[0].Text != "cannot rank incidents" {
		t.Fatalf("ranking without an incidents database must fail closed, got %+v", result)
	}
}

func severityIndex(s string) int {
	switch s {
	case "critical":
		return 0
	case "warning":
		return 1
	case "info":
		return 2
	}
	return 3
}
