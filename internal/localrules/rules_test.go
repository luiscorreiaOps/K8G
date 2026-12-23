package localrules

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

var now = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

func ptr[T any](v T) *T { return &v }

func baseRule() Rule {
	return Rule{
		ID: "local.payments-config-error", Description: "Payments Pods stuck on a missing ConfigMap key", Severity: "warning",
		Created: "2026-12-01T00:00:00Z", Expires: "2027-03-01T00:00:00Z",
		Match: Match{Kind: "Pod", Namespaces: []string{"payments"}},
		When: []Condition{
			{Field: "phase", Op: OpEq, Value: ptr("Pending")},
			{Field: "containers[].waiting", Op: OpIn, Values: []string{"CreateContainerConfigError"}},
			{Field: "labels.team", Op: OpEq, Value: ptr("payments")},
		},
		Explanation: "Payments Pods wait on configuration rendered by the release job; it usually means the job did not run.",
		NextSteps:   []string{"Check the payments release job in the ci namespace."},
	}
}

func fileOf(rules ...Rule) []byte {
	raw, _ := json.Marshal(File{SchemaVersion: SchemaVersion, Rules: rules})
	return raw
}

func pod(ns, name, phase, waiting string, labels map[string]string) domain.Evidence {
	hashed := map[string]string{}
	for k, v := range labels {
		hashed[domain.Hash(k)] = domain.Hash(v)
	}
	o := domain.Observation{
		Ref:    domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Pod", Namespace: ns, Name: name, UID: "uid-" + name},
		Phase:  phase,
		Labels: hashed,
	}
	if waiting != "" {
		o.Containers = []domain.Container{{Name: "app", Waiting: waiting}}
	}
	return evidence.New(o, now)
}

func bundle(ev ...domain.Evidence) domain.Bundle {
	return domain.Bundle{SchemaVersion: domain.Version, Cluster: "c", ClusterIdentity: "endpoint-and-CA-sha256; not immutable cluster UID", Namespace: "*", CollectedAt: now, Evidence: ev}
}

func TestRuleFiresOnlyWhereEveryConditionHolds(t *testing.T) {
	s, err := Parse(fileOf(baseRule()), now)
	if err != nil {
		t.Fatal(err)
	}
	team := map[string]string{"team": "payments"}
	b := bundle(
		pod("payments", "hit", "Pending", "CreateContainerConfigError", team),
		pod("payments", "other-team", "Pending", "CreateContainerConfigError", map[string]string{"team": "ops"}),
		pod("payments", "running", "Running", "", team),
		pod("shop", "other-ns", "Pending", "CreateContainerConfigError", team),
		pod("payments", "image", "Pending", "ImagePullBackOff", team),
	)
	rep := domain.Report{Status: "complete", Findings: []domain.Finding{{ID: "native", Analyzer: "pod.pending", Severity: "warning"}}}
	res := s.Apply(b, &rep, now)
	if res.Fired["local.payments-config-error"] != 1 || len(rep.Findings) != 2 {
		t.Fatalf("fired %v, findings %+v", res.Fired, rep.Findings)
	}
	var local domain.Finding
	for _, f := range rep.Findings {
		if f.Analyzer == "local.payments-config-error" {
			local = f
		}
	}
	if local.Resource.Name != "hit" || local.Severity != "warning" || local.Confidence != "low" || len(local.EvidenceRefs) != 1 || !strings.HasPrefix(local.AnalyzerVersion, "local-rules/") {
		t.Fatalf("finding %+v", local)
	}
	if rep.Findings[0].ID != "native" && rep.Findings[1].ID != "native" {
		t.Fatal("the built-in finding was changed or removed")
	}
	if !strings.Contains(strings.Join(rep.Limitations, " "), "advisory") {
		t.Fatalf("limitations %v", rep.Limitations)
	}
}

func TestOperators(t *testing.T) {
	o := domain.Observation{
		Ref:        domain.ResourceRef{Kind: "Deployment", Namespace: "n", Name: "d", APIVersion: "apps/v1"},
		Desired:    3,
		Available:  1,
		Conditions: []domain.Condition{{Type: "Available", Status: "False", Reason: "MinimumReplicasUnavailable"}, {Type: "Progressing", Status: "True"}},
	}
	doc := document(o)
	cases := []struct {
		c    Condition
		want bool
	}{
		{Condition{Field: "desired", Op: OpGte, Number: ptr(3.0)}, true},
		{Condition{Field: "available", Op: OpLt, Number: ptr(1.0)}, false},
		{Condition{Field: "available", Op: OpEq, Value: ptr("1")}, true},
		{Condition{Field: "phase", Op: OpAbsent}, true},
		{Condition{Field: "phase", Op: OpNe, Value: ptr("Running")}, true},
		{Condition{Field: "conditions[].type", Op: OpNotIn, Values: []string{"Ready"}}, true},
		{Condition{Field: "conditions[].reason", Op: OpPrefix, Value: ptr("Minimum")}, true},
		{Condition{Field: "conditions[]", Op: OpAny, Where: []Condition{{Field: "type", Op: OpEq, Value: ptr("Available")}, {Field: "status", Op: OpEq, Value: ptr("False")}}}, true},
		// The two conditions hold on different elements only: not a match.
		{Condition{Field: "conditions[]", Op: OpAny, Where: []Condition{{Field: "type", Op: OpEq, Value: ptr("Progressing")}, {Field: "status", Op: OpEq, Value: ptr("False")}}}, false},
		{Condition{Field: "ref.name", Op: OpEq, Value: ptr("d")}, true},
		{Condition{Field: "desired", Op: OpGt, Number: ptr(2.5)}, true},
		{Condition{Field: "ref.name", Op: OpGt, Number: ptr(0.0)}, false},
	}
	for _, tc := range cases {
		c, err := compileCond(tc.c, true)
		if err != nil {
			t.Fatalf("%+v: %v", tc.c, err)
		}
		if got := c.holds(doc, nil); got != tc.want {
			t.Errorf("%s %s = %v, want %v", tc.c.Field, tc.c.Op, got, tc.want)
		}
	}
}

// TestHostileRulesAreRefused: a rules file is data written outside K8G;
// anything that could raise severity, impersonate a built-in rule, carry a
// secret or control characters into reports, or cost unbounded work is
// refused before any evaluation.
func TestHostileRulesAreRefused(t *testing.T) {
	mut := func(f func(*Rule)) []byte { r := baseRule(); f(&r); return fileOf(r) }
	many := make([]Condition, MaxConditions+1)
	for i := range many {
		many[i] = Condition{Field: "phase", Op: OpExists}
	}
	cases := map[string][]byte{
		"critical":            mut(func(r *Rule) { r.Severity = "critical" }),
		"built-in id":         mut(func(r *Rule) { r.ID = "pod.crash-loop" }),
		"ext id":              mut(func(r *Rule) { r.ID = "ext.x.y" }),
		"id traversal":        mut(func(r *Rule) { r.ID = "local.../x" }),
		"no expiry":           mut(func(r *Rule) { r.Expires = "" }),
		"too long":            mut(func(r *Rule) { r.Expires = "2027-12-31T00:00:00Z" }),
		"future":              mut(func(r *Rule) { r.Created = "2027-02-01T00:00:00Z"; r.Expires = "2027-03-01T00:00:00Z" }),
		"secret":              mut(func(r *Rule) { r.Explanation = "token AKIAIOSFODNN7EXAMPLE leaked" }),
		"ansi":                mut(func(r *Rule) { r.Explanation = "fine \x1b[2J\x1b]52;c;cmVt\x07" }),
		"bidi":                mut(func(r *Rule) { r.NextSteps = []string{"run \u202ekubectl"} }),
		"empty explanation":   mut(func(r *Rule) { r.Explanation = "" }),
		"unknown op":          mut(func(r *Rule) { r.When = []Condition{{Field: "phase", Op: "regex", Value: ptr(".*")}} }),
		"no conditions":       mut(func(r *Rule) { r.When = nil }),
		"too many conditions": mut(func(r *Rule) { r.When = many }),
		"operand mismatch":    mut(func(r *Rule) { r.When = []Condition{{Field: "phase", Op: OpEq, Values: []string{"a"}}} }),
		"path injection":      mut(func(r *Rule) { r.When = []Condition{{Field: "containers[0].waiting", Op: OpExists}} }),
		"deep path":           mut(func(r *Rule) { r.When = []Condition{{Field: "a.b.c.d.e.f.g", Op: OpExists}} }),
		"hashed selector":     mut(func(r *Rule) { r.When = []Condition{{Field: "selector", Op: OpExists}} }),
		"raw labels":          mut(func(r *Rule) { r.When = []Condition{{Field: "labels", Op: OpExists}} }),
		"label prefix op":     mut(func(r *Rule) { r.When = []Condition{{Field: "labels.team", Op: OpPrefix, Value: ptr("pay")}} }),
		"nested any": mut(func(r *Rule) {
			r.When = []Condition{{Field: "conditions[]", Op: OpAny, Where: []Condition{{Field: "x[]", Op: OpAny, Where: []Condition{{Field: "y", Op: OpExists}}}}}}
		}),
		"any without list": mut(func(r *Rule) {
			r.When = []Condition{{Field: "phase", Op: OpAny, Where: []Condition{{Field: "y", Op: OpExists}}}}
		}),
		"where without any": mut(func(r *Rule) {
			r.When = []Condition{{Field: "phase", Op: OpExists, Where: []Condition{{Field: "y", Op: OpExists}}}}
		}),
		"bad namespace":        mut(func(r *Rule) { r.Match.Namespaces = []string{"../etc"} }),
		"wildcard kind":        mut(func(r *Rule) { r.Match.Kind = "*" }),
		"wrong schema":         []byte(`{"schemaVersion":"v0","rules":[]}`),
		"unknown field":        []byte(`{"schemaVersion":"` + SchemaVersion + `","rules":[],"exec":"/bin/sh"}`),
		"trailing data":        append(fileOf(baseRule()), []byte(`{"x":1}`)...),
		"oversized":            []byte(`{"schemaVersion":"` + SchemaVersion + `","rules":[],"pad":"` + strings.Repeat("a", MaxFileBytes) + `"}`),
		"duplicate":            fileOf(baseRule(), baseRule()),
		"non-finite via value": mut(func(r *Rule) { r.When = []Condition{{Field: "desired", Op: OpGt, Value: ptr("1e999")}} }),
	}
	for name, raw := range cases {
		if _, err := Parse(raw, now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestExpiredAndForeignRulesDoNotRun(t *testing.T) {
	r := baseRule()
	r.ID, r.Created, r.Expires = "local.old", "2026-06-01T00:00:00Z", "2026-11-01T00:00:00Z"
	s, err := Parse(fileOf(r, baseRule()), now)
	if err != nil {
		t.Fatal(err)
	}
	b := bundle(pod("payments", "hit", "Pending", "CreateContainerConfigError", map[string]string{"team": "payments"}))
	rep := domain.Report{Status: "complete"}
	res := s.Apply(b, &rep, now)
	if len(res.Expired) != 1 || res.Fired["local.old"] != 0 || res.Fired["local.payments-config-error"] != 1 {
		t.Fatalf("%+v", res)
	}
	if !strings.Contains(strings.Join(rep.Limitations, " "), "local.old expired") {
		t.Fatalf("limitations %v", rep.Limitations)
	}

	raw, _ := json.Marshal(File{SchemaVersion: SchemaVersion, Cluster: "another-cluster", Rules: []Rule{baseRule()}})
	s, err = Parse(raw, now)
	if err != nil {
		t.Fatal(err)
	}
	rep = domain.Report{Status: "complete"}
	if res := s.Apply(b, &rep, now); !res.OtherCluster || len(rep.Findings) != 0 {
		t.Fatalf("a rule for another cluster ran: %+v", res)
	}
	// Every collected bundle has the same clusterIdentity text; pinning
	// must use the cluster field, which differs between clusters.
	raw, _ = json.Marshal(File{SchemaVersion: SchemaVersion, Cluster: b.ClusterIdentity, Rules: []Rule{baseRule()}})
	if s, err = Parse(raw, now); err != nil {
		t.Fatal(err)
	}
	rep = domain.Report{Status: "complete"}
	if res := s.Apply(b, &rep, now); !res.OtherCluster {
		t.Fatal("rules pinned to the identity method text ran on a cluster")
	}
	raw, _ = json.Marshal(File{SchemaVersion: SchemaVersion, Cluster: b.Cluster, Rules: []Rule{baseRule()}})
	if s, err = Parse(raw, now); err != nil {
		t.Fatal(err)
	}
	rep = domain.Report{Status: "complete"}
	if res := s.Apply(b, &rep, now); res.OtherCluster || len(rep.Findings) == 0 {
		t.Fatalf("rules pinned to this cluster did not run: %+v", res)
	}
}

func TestFindingsAreBounded(t *testing.T) {
	r := baseRule()
	r.Match.Namespaces = nil
	r.When = []Condition{{Field: "phase", Op: OpEq, Value: ptr("Pending")}}
	var ev []domain.Evidence
	for i := 0; i < MaxFindingsByRule+20; i++ {
		ev = append(ev, pod("n", "p"+strings.Repeat("x", i%3)+string(rune('a'+i%26))+strings.Repeat("y", i/26), "Pending", "", nil))
	}
	s, err := Parse(fileOf(r), now)
	if err != nil {
		t.Fatal(err)
	}
	res := s.Evaluate(bundle(ev...), "complete", now)
	if len(res.Findings) != MaxFindingsByRule || res.Capped == 0 {
		t.Fatalf("%d findings, %d capped", len(res.Findings), res.Capped)
	}
}

// TestLabelValuesStayHashed: a rule names a label in plaintext, but the
// evaluation compares hashes and no plaintext value reaches a finding.
func TestLabelValuesStayHashed(t *testing.T) {
	s, err := Parse(fileOf(baseRule()), now)
	if err != nil {
		t.Fatal(err)
	}
	res := s.Evaluate(bundle(pod("payments", "hit", "Pending", "CreateContainerConfigError", map[string]string{"team": "payments"})), "complete", now)
	raw, _ := json.Marshal(res.Findings)
	if len(res.Findings) != 1 || strings.Contains(string(raw), `"team"`) {
		t.Fatalf("%s", raw)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(fileOf(baseRule()))
	f.Add([]byte(`{"schemaVersion":"` + SchemaVersion + `","rules":[{"id":"local.a"}]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		s, err := Parse(raw, now)
		if err != nil {
			return
		}
		res := s.Evaluate(bundle(pod("payments", "hit", "Pending", "CreateContainerConfigError", map[string]string{"team": "payments"})), "complete", now)
		for _, fd := range res.Findings {
			if fd.Severity == "critical" || !strings.HasPrefix(fd.Analyzer, "local.") || fd.Explanation != evidence.SafeText(fd.Explanation, MaxExplanation) {
				t.Fatalf("unsafe finding %+v", fd)
			}
		}
	})
}

func TestGateNeedsPositivesAndNoFalseAlarms(t *testing.T) {
	loose := baseRule()
	loose.ID = "local.any-pending"
	loose.Match.Namespaces = nil
	loose.When = []Condition{{Field: "phase", Op: OpEq, Value: ptr("Pending")}}
	s, err := Parse(fileOf(baseRule(), loose), now)
	if err != nil {
		t.Fatal(err)
	}
	team := map[string]string{"team": "payments"}
	positive := []domain.Bundle{
		bundle(pod("payments", "a", "Pending", "CreateContainerConfigError", team)),
		bundle(pod("payments", "b", "Pending", "CreateContainerConfigError", team)),
	}
	// A healthy cluster where a Pod is briefly Pending while it schedules.
	healthy := []domain.Bundle{bundle(pod("payments", "c", "Running", "", team), pod("shop", "new", "Pending", "", nil))}
	g := s.Check(positive, healthy, 2, now)
	if g.Passed || !g.Rules[0].Passed || g.Rules[1].Passed || g.Rules[1].HealthyBundles != 1 {
		t.Fatalf("%+v", g)
	}
	if g := s.Check(nil, healthy, 1, now); g.Passed || g.Rules[0].Reason == "" {
		t.Fatalf("a gate without positive bundles passed: %+v", g)
	}
	if g := s.Check(positive[:1], nil, 2, now); g.Rules[0].Passed {
		t.Fatalf("too few positives passed: %+v", g)
	}
}
