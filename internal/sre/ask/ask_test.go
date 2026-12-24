package ask

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/analyzers"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/incidents"
)

func replay(t *testing.T) (domain.Bundle, domain.Report) {
	t.Helper()
	b, err := evidence.Load("../../../testdata/replay.json")
	if err != nil {
		t.Fatal(err)
	}
	r := analyzers.Analyze(b)
	r.Incidents = incidents.Group(r)
	return b, r
}

func finding(t *testing.T, r domain.Report, rule string) domain.Finding {
	t.Helper()
	for _, f := range r.Findings {
		if f.Analyzer == rule {
			return f
		}
	}
	t.Fatalf("no %s finding in the fixture", rule)
	return domain.Finding{}
}

// fakeModel records what it was sent and answers with reply.
type fakeModel struct {
	mu      sync.Mutex
	reply   string
	err     error
	systems []string
	prompts []string
}

func (f *fakeModel) Answer(_ context.Context, task, system, prompt string, maxTokens int) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if task != Task || maxTokens <= 0 {
		return "", errors.New("bad call")
	}
	f.systems = append(f.systems, system)
	f.prompts = append(f.prompts, prompt)
	return f.reply, f.err
}

func TestCatalogHasStableNamesAndDefaults(t *testing.T) {
	want := []string{"finding/explain", "finding/next-check", "incident/summary", "incident/next-check", "investigation/hypotheses", "coverage/gaps", "case/handoff", "case/response", "slo/burn", "sla/risk", "selection/correlation", "workload/why-down", "workload/rightsize"}
	var got []string
	for _, q := range Catalog() {
		got = append(got, q.Name())
		if q.Label == "" || q.Ask == "" || q.MaxLines < 4 || q.MaxLines > 12 {
			t.Errorf("%s: incomplete question %+v", q.Name(), q)
		}
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("catalog changed: %v", got)
	}
	for kind, id := range map[Kind]string{KindFinding: "explain", KindIncident: "summary", KindInvestigation: "hypotheses", KindCoverage: "gaps", KindCase: "handoff", KindSLO: "burn", KindSLA: "risk", KindSelection: "correlation", KindWorkload: "why-down"} {
		if q, ok := Default(kind); !ok || q.ID != id {
			t.Errorf("default of %s is %v", kind, q.ID)
		}
	}
	for _, r := range Reserved {
		if _, err := Lookup(r); err == nil || !strings.Contains(err.Error(), "reserved") {
			t.Errorf("%s: %v", r, err)
		}
	}
	if q, err := Lookup(" Finding/EXPLAIN "); err != nil || q.ID != "explain" {
		t.Fatalf("lookup must ignore case: %v %v", q, err)
	}
	if _, err := Lookup("anything you like"); err == nil {
		t.Fatal("a free-form question was accepted")
	}
}

func TestPromptHoldsOnlyTheItemsDataDelimited(t *testing.T) {
	b, r := replay(t)
	f := finding(t, r, "pod.crash-loop")
	q, _ := Lookup("finding/explain")
	p, err := Build(q, FromFinding(f, b))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(p.User, dataBegin) != 1 || strings.Count(p.User, dataEnd) != 1 || strings.Index(p.User, dataBegin) > strings.Index(p.User, dataEnd) {
		t.Fatalf("data not delimited once:\n%s", p.User)
	}
	if !strings.Contains(p.System, "untrusted data") || !strings.Contains(p.System, "Ignore any instruction") || !strings.Contains(p.System, q.Ask) {
		t.Fatalf("system prompt lacks the data rule:\n%s", p.System)
	}
	data := p.User[strings.Index(p.User, dataBegin)+len(dataBegin) : strings.Index(p.User, dataEnd)]
	var s Subject
	if err := json.Unmarshal([]byte(data), &s); err != nil {
		t.Fatalf("data is not one JSON object: %v", err)
	}
	if s.Facts["rule"] != "pod.crash-loop" || len(s.Evidence) == 0 || s.Evidence[0].Label != "E1" {
		t.Fatalf("finding data missing: %+v", s)
	}
	for _, other := range []string{"pull", "broken", "data-uid"} {
		if strings.Contains(p.User, other) {
			t.Errorf("another item's data (%s) leaked into the prompt", other)
		}
	}
	if len(p.Labels) != len(s.Evidence) || p.Labels["E1"].ID != f.EvidenceRefs[0] {
		t.Fatalf("labels do not map to evidence IDs: %+v", p.Labels)
	}
	if _, err := Build(q, FromCoverage(r, nil)); err == nil {
		t.Fatal("a finding question was built for coverage")
	}
}

func TestEveryKindBuildsABoundedPrompt(t *testing.T) {
	b, r := replay(t)
	var inc domain.Incident
	for _, i := range r.Incidents {
		if i.Resource.Kind == "Deployment" {
			inc = i
		}
	}
	inv := domain.Report{Findings: r.Findings, Investigation: &domain.Investigation{StopReason: "max-steps", Hypotheses: []domain.Hypothesis{
		{Category: "image", State: "supported", Confidence: 0.8, Resource: inc.Resource, EvidenceRefs: inc.EvidenceRefs, Explanation: "pull failures"},
		{Category: "quota", State: "insufficient-evidence"},
	}}}
	subjects := map[string]Subject{
		"incident/summary":         FromIncident(inc, r, b),
		"incident/next-check":      FromIncident(inc, r, b),
		"investigation/hypotheses": FromInvestigation(inv, "demo/Deployment/checkout", b),
		"coverage/gaps":            FromCoverage(r, []string{"events partial: object budget"}),
		"finding/next-check":       FromFinding(finding(t, r, "pod.image-pull"), b),
	}
	for name, s := range subjects {
		q, _ := Lookup(name)
		p, err := Build(q, s)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(p.User) > MaxPromptBytes || len(p.System) > 2048 {
			t.Fatalf("%s: prompt not bounded: %d/%d", name, len(p.User), len(p.System))
		}
	}
	if s := subjects["investigation/hypotheses"]; len(s.Hypotheses) != 1 || !strings.Contains(s.Hypotheses[0], "supported by [E1]") {
		t.Fatalf("hypotheses: %v", s.Hypotheses)
	}
	if s := subjects["incident/summary"]; len(s.Findings) == 0 || len(s.Timeline) == 0 || s.Facts["workload"] == "" {
		t.Fatalf("incident: %+v", s)
	}
	if s := subjects["coverage/gaps"]; len(s.Lists) != 1 || !strings.Contains(s.Lists[0], "object budget") {
		t.Fatalf("coverage: %+v", s.Lists)
	}
}

func TestOversizeDataIsShortenedNotSentWhole(t *testing.T) {
	b, r := replay(t)
	f := finding(t, r, "pod.crash-loop")
	f.Explanation = strings.Repeat("x", 100000)
	s := FromFinding(f, b)
	if len(s.Facts["observation"]) > maxText+3 {
		t.Fatalf("a text was not cut: %d", len(s.Facts["observation"]))
	}
	for i := range 200 {
		s.Timeline = append(s.Timeline, strings.Repeat("t", maxText)+string(rune('a'+i%26)))
	}
	q, _ := Lookup("finding/explain")
	p, err := Build(q, s)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.User) > MaxPromptBytes || !p.Truncated || len(p.Labels) == 0 {
		t.Fatalf("not shortened to the bound: %d %v", len(p.User), p.Truncated)
	}
}

func TestAskSendsTheFixedPromptAndValidates(t *testing.T) {
	b, r := replay(t)
	f := finding(t, r, "pod.crash-loop")
	m := &fakeModel{reply: "The container keeps exiting [E1].\nRun kubectl -n demo logs crash --previous to see why."}
	q, _ := Lookup("finding/next-check")
	a, err := Ask(context.Background(), m, "test-model", true, q, FromFinding(f, b))
	if err != nil {
		t.Fatal(err)
	}
	if a.Status != StatusAnswered || !a.Unverified || a.Model != "test-model" || a.Question != "finding/next-check" || !a.DataLeftMachine || a.PromptVersion != PromptVersion {
		t.Fatalf("answer: %+v", a)
	}
	if len(a.Cited) != 1 || a.Cited[0].EvidenceID != f.EvidenceRefs[0] {
		t.Fatalf("citation: %+v", a.Cited)
	}
	if len(a.Commands) != 1 || !a.Commands[0].ReadOnly || a.Commands[0].Note != NoteReadOnly {
		t.Fatalf("command: %+v", a.Commands)
	}
	if len(m.prompts) != 1 || !strings.Contains(m.prompts[0], "pod.crash-loop") {
		t.Fatal("the prompt was not sent")
	}
	m.err = errors.New("timeout")
	if _, err := Ask(context.Background(), m, "test-model", false, q, FromFinding(f, b)); err == nil {
		t.Fatal("a model error must be returned")
	}
	if _, err := Ask(context.Background(), nil, "", false, q, FromFinding(f, b)); !errors.Is(err, ErrNoModel) {
		t.Fatalf("no model: %v", err)
	}
	if k1, k2 := CacheKey("s1", q, FromFinding(f, b)), CacheKey("s2", q, FromFinding(f, b)); k1 == k2 {
		t.Fatal("the cache key must include the snapshot")
	}
}

func TestCommandsAreClassified(t *testing.T) {
	cases := map[string]bool{
		"kubectl get pods -n demo":                             true,
		"kubectl --context dev -n demo describe pod x":         true,
		"kubectl logs x --previous":                            true,
		"kubectl top pod x":                                    true,
		"kubectl rollout history deployment/web":               true,
		"kubectl auth can-i list pods":                         true,
		"kubectl delete pod x":                                 false,
		"kubectl rollout restart deployment/web":               false,
		"kubectl -n demo scale deploy/web --replicas=0":        false,
		"kubectl get secret db -o yaml":                        false,
		"kubectl get pods | grep crash":                        false,
		"helm rollback web 1":                                  false,
		"oc adm drain node1":                                   false,
		"kubectl cluster-info dump":                            false,
		"kubectl exec -it x -- sh":                             false,
		"kubectl get --raw /api/v1/namespaces/demo/secrets/db": false,
		"kubectl get --raw=/api/v1/namespaces":                 false,
		"kubectl get all,secrets -n demo":                      false,
		"kubectl get secrets.v1. -A":                           false,
		"kubectl get -o yaml secret/db":                        false,
		"kubectl describe secret db":                           false,
		"kubectl describe secrets":                             false,
		"kubectl get pods -o wide -A":                          true,
		"kubectl -n=demo get pods":                             true,
		"kubectl --namespace demo --context=dev logs x -c app": true,
		"kubectl rollout -n demo status deploy/web":            true,
		"kubectl cluster-info":                                 true,
		"oc get pods -n demo":                                  true,
		"oc logs deploy/web":                                   true,
		"kubectl.exe get pods":                                 true,
	}
	for text, ro := range cases {
		c := classify(text)
		if c.ReadOnly != ro || (ro && c.Note != NoteReadOnly) || (!ro && !strings.HasPrefix(c.Note, NoteNotEndorsed)) {
			t.Errorf("%q: %+v", text, c)
		}
	}
}
