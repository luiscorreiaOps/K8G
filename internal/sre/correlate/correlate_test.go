// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package correlate

import (
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/analyzers"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/sre/correlate/fixture"
)

var (
	shopOnce sync.Once
	shopB    domain.Bundle
	shopR    domain.Report
)

// shop is the 500-Pod snapshot: 50 failing on node-3 after a ConfigMap
// was created 4 minutes before the first failure.
func shop(t testing.TB) (domain.Bundle, domain.Report) {
	t.Helper()
	shopOnce.Do(func() {
		shopB = fixture.Shop(fixture.Options{})
		shopR = analyzers.Analyze(shopB)
	})
	return shopB, shopR
}

func mustSelect(t *testing.T, q Query) Selection {
	t.Helper()
	b, r := shop(t)
	s, err := Select(b, r, q)
	if err != nil {
		t.Fatalf("Select(%+v): %v", q, err)
	}
	return s
}

func TestSelectCriteria(t *testing.T) {
	cases := []struct {
		name  string
		q     Query
		total int
	}{
		{"zero query selects every Pod", Query{}, 503},
		{"label", Query{Labels: "app=checkout"}, 500},
		{"set-based label", Query{Labels: "app in (checkout,db)"}, 503},
		{"not in", Query{Labels: "app notin (checkout)"}, 3},
		{"exists and not exists", Query{Labels: "app,!canary"}, 503},
		{"owner Deployment through ReplicaSet", Query{Owner: "Deployment/checkout"}, 500},
		{"owner with namespace and alias", Query{Owner: "shop/deploy/db"}, 3},
		{"node", Query{Node: "node-3"}, 51},
		{"status failing", Query{Status: "failing"}, 50},
		{"status any of", Query{Status: "pending,failing"}, 50},
		{"status healthy", Query{Labels: "app=checkout", Status: "healthy"}, 450},
		{"name words, separators equivalent", Query{Name: "CHECKOUT 7d9_0004"}, 11},
		{"name exact", Query{Name: "checkout-7d9-00042"}, 1},
		{"name no match", Query{Name: "exemple-pod"}, 0},
		{"kind alias", Query{Kinds: []string{"deploy"}}, 2},
		{"all kinds but Event", Query{Kinds: []string{"*"}, Name: "db"}, 7},
		{"namespace list", Query{Namespace: "shop,other"}, 503},
		{"other namespace", Query{Namespace: "other"}, 0},
		{"refs any kind", Query{Refs: []domain.ResourceRef{{Kind: "node", Name: "node-1"}, {Kind: "Pod", Namespace: "shop", Name: "db-5f6-0"}}}, 2},
		{"refs and status", Query{Refs: []domain.ResourceRef{{Kind: "Pod", Namespace: "shop", Name: "checkout-7d9-00001"}, {Kind: "Pod", Namespace: "shop", Name: "checkout-7d9-00499"}}, Status: "failing"}, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if s := mustSelect(t, tc.q); s.Total != tc.total || len(s.Members) != tc.total {
				t.Fatalf("total %d members %d, want %d", s.Total, len(s.Members), tc.total)
			}
		})
	}
}

func TestSelectLimitOrderAndUnresolved(t *testing.T) {
	s := mustSelect(t, Query{Labels: "app=checkout", Limit: 50})
	if !s.Truncated || s.Total != 500 || len(s.Members) != 50 || s.Members[0].Name != "checkout-7d9-00000" || s.Members[49].Name != "checkout-7d9-00049" {
		t.Fatalf("limit: %+v", s.Members[:2])
	}
	s = mustSelect(t, Query{Refs: []domain.ResourceRef{{Kind: "Pod", Namespace: "shop", Name: "gone"}, {Kind: "Pod", Namespace: "shop", Name: "checkout-7d9-00000", UID: "wrong"}}})
	if s.Total != 0 || len(s.Unresolved) != 2 {
		t.Fatalf("unresolved: %+v", s)
	}
}

func TestSelectRefusesBadInput(t *testing.T) {
	b, r := shop(t)
	for _, q := range []Query{
		{Labels: "app in ("},
		{Labels: "replicas>3"},
		{Labels: strings.Repeat("a", 2000)},
		{Status: "broken"},
		{Owner: "checkout"},
		{Owner: "a/b/c/d"},
		{Limit: -1},
		{Limit: MaxLimit + 1},
		{Kinds: []string{""}},
		{Kinds: []string{"\x1b[2J"}},
		{Kinds: []string{"pods; rm"}},
		{Refs: []domain.ResourceRef{{Kind: "Pod"}}},
	} {
		if _, err := Select(b, r, q); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v: err %v, want ErrInvalid", q, err)
		}
	}
}

func TestSelectOwnerAmbiguousAcrossNamespaces(t *testing.T) {
	a := fixture.Shop(fixture.Options{Pods: 5, Failing: 1})
	other := fixture.Shop(fixture.Options{Namespace: "shop2", Pods: 5, Failing: 1})
	a.Evidence = append(a.Evidence, other.Evidence...)
	r := analyzers.Analyze(a)
	if _, err := Select(a, r, Query{Owner: "Deployment/checkout"}); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "several namespaces") {
		t.Fatalf("err = %v", err)
	}
	s, err := Select(a, r, Query{Owner: "shop2/Deployment/checkout"})
	if err != nil || s.Total != 5 {
		t.Fatalf("%v %d", err, s.Total)
	}
}

func TestSummarizeFailingSubset(t *testing.T) {
	b, r := shop(t)
	s := mustSelect(t, Query{Labels: "app=checkout", Status: "failing"})
	sum := Summarize(b, r, s)
	if sum.Members != 50 || sum.Nodes[0] != (Count{"node-3", 50}) || len(sum.Nodes) != 1 {
		t.Fatalf("nodes %+v", sum.Nodes)
	}
	if sum.Restarts.Members != 50 || sum.Restarts.Max != 6 || len(sum.Restarts.Top) != MaxSample {
		t.Fatalf("restarts %+v", sum.Restarts)
	}
	rules := map[string]int{}
	for _, f := range sum.Findings {
		rules[f.Rule] = f.Members
	}
	if rules["pod.crash-loop"] != 50 {
		t.Fatalf("findings %+v", sum.Findings)
	}
	if len(sum.Events) != 1 || sum.Events[0].Reason != "BackOff" || sum.Events[0].Members != 20 {
		t.Fatalf("events %+v", sum.Events)
	}
	if len(sum.Versions) != 1 || !strings.HasPrefix(sum.Versions[0].Name, "ReplicaSet checkout-7d9 (revision 7)") || len(sum.Versions[0].Images) != 1 {
		t.Fatalf("versions %+v", sum.Versions)
	}
	if len(sum.Zones) != 1 || !strings.HasPrefix(sum.Zones[0].Value, "zone#") {
		t.Fatalf("zones %+v", sum.Zones)
	}
	all := Summarize(b, r, mustSelect(t, Query{Labels: "app=checkout"}))
	var conc []string
	for _, c := range all.Concentrations {
		conc = append(conc, c.Status+"/"+c.Dimension+"="+c.Value)
	}
	if !strings.Contains(strings.Join(conc, ","), "failing/node=node-3") {
		t.Fatalf("concentrations %v", conc)
	}
}

func TestCompareSelectionWithRestOfOwner(t *testing.T) {
	b, r := shop(t)
	c := Compare(b, r, mustSelect(t, Query{Labels: "app=checkout", Status: "failing"}))
	if c.Basis != BasisOwner || c.Selected != 50 || c.Rest != 450 || len(c.Scope) != 1 || c.Scope[0] != "Deployment shop/checkout" {
		t.Fatalf("comparison header %+v", c)
	}
	found := false
	for _, d := range c.Differences {
		if d.Dimension == "node" && d.Value == "node-3" {
			found = d.Selected == 50 && d.Rest == 0 && d.Notable
		}
	}
	if !found || c.SelectedRestarts.Members != 50 || c.RestRestarts.Members != 0 {
		t.Fatalf("differences %+v", c.Differences)
	}
	whole := Compare(b, r, mustSelect(t, Query{Owner: "Deployment/db"}))
	if whole.Rest != 0 || len(whole.Notes) == 0 {
		t.Fatalf("whole set: %+v", whole)
	}
}

func relation(c Correlation, kind string) *Relation {
	for i := range c.Relations {
		if c.Relations[i].Kind == kind {
			return &c.Relations[i]
		}
	}
	return nil
}

func correlateWith(t *testing.T, q Query, with domain.ResourceRef) Correlation {
	t.Helper()
	b, r := shop(t)
	c, err := Correlate(b, r, mustSelect(t, q), with)
	if err != nil {
		t.Fatalf("Correlate %+v: %v", with, err)
	}
	return c
}

var failing = Query{Labels: "app=checkout", Status: "failing"}

func TestCorrelateConfigMapChangeFourMinutesBefore(t *testing.T) {
	c := correlateWith(t, failing, domain.ResourceRef{Kind: "cm", Name: fixture.ConfigMap})
	m := relation(c, RelMountsConfigMap)
	if m == nil || m.Holds != 50 || m.Coverage != "50 of 50 members" || len(m.Sample) != MaxSample || len(m.EvidenceRefs) == 0 {
		t.Fatalf("mounts %+v", m)
	}
	ch := relation(c, RelChangeBefore)
	if ch == nil || ch.BeforeSeconds != 240 || ch.Holds != 50 || ch.Proximity != "high" || !strings.Contains(ch.Summary, "4 minutes before") {
		t.Fatalf("timing %+v", ch)
	}
	if c.FailingMembers != 50 || c.FirstFailureAt != "2026-12-07T12:10:00Z" {
		t.Fatalf("failing %d first %s", c.FailingMembers, c.FirstFailureAt)
	}
	for _, r := range c.Relations {
		if strings.Contains(strings.ToLower(r.Summary), "cause") {
			t.Fatalf("a relation claims a cause: %s", r.Summary)
		}
	}
}

func TestCorrelateNodeSameNodeAndPressure(t *testing.T) {
	c := correlateWith(t, failing, domain.ResourceRef{Kind: "Node", Name: "node-3"})
	if r := relation(c, RelSameNode); r == nil || r.Holds != 50 {
		t.Fatalf("same node %+v", c.Relations)
	}
	if r := relation(c, RelChangeBefore); r == nil || r.BeforeSeconds != 120 || !strings.Contains(r.Summary, "MemoryPressure") {
		t.Fatalf("node change %+v", c.Relations)
	}
	if !strings.Contains(strings.Join(c.WithState, ";"), "MemoryPressure True") {
		t.Fatalf("state %v", c.WithState)
	}
	healthy := correlateWith(t, Query{Labels: "app=checkout", Status: "healthy"}, domain.ResourceRef{Kind: "Node", Name: "node-3"})
	if relation(healthy, RelSameNode) != nil {
		t.Fatalf("healthy Pods never run on node-3: %+v", healthy.Relations)
	}
}

func TestCorrelateDatabaseDeniedByPolicy(t *testing.T) {
	c := correlateWith(t, failing, domain.ResourceRef{Kind: "Deployment", Name: "db"})
	r := relation(c, RelReachTo)
	if r == nil || r.Verdict != "denied" || r.Port != "TCP/5432" || r.Holds != 50 {
		t.Fatalf("reach %+v", c.Relations)
	}
	if relation(c, RelOwnedBy) != nil {
		t.Fatal("db does not own checkout Pods")
	}
	p := correlateWith(t, failing, domain.ResourceRef{Kind: "NetworkPolicy", Name: fixture.Policy})
	if relation(p, RelPolicySelects) != nil {
		t.Fatalf("the policy selects only db Pods: %+v", p.Relations)
	}
}

func TestCorrelateServicePVCOwnerAndPod(t *testing.T) {
	if r := relation(correlateWith(t, failing, domain.ResourceRef{Kind: "svc", Name: "checkout"}), RelSelectedBy); r == nil || r.Holds != 50 || !strings.Contains(r.Summary, "450 ready endpoints") {
		t.Fatalf("service %+v", r)
	}
	if r := relation(correlateWith(t, Query{Labels: "app=checkout"}, domain.ResourceRef{Kind: "pvc", Name: fixture.PVC}), RelMountsPVC); r == nil || r.Holds != 50 || r.Of != 500 || r.Coverage != "50 of 500 members" {
		t.Fatalf("pvc %+v", r)
	}
	if r := relation(correlateWith(t, failing, domain.ResourceRef{Kind: "Deployment", Name: "checkout"}), RelOwnedBy); r == nil || r.Holds != 50 {
		t.Fatalf("owner %+v", r)
	}
	pod := correlateWith(t, failing, domain.ResourceRef{Kind: "Pod", Namespace: "shop", Name: "checkout-7d9-00400"})
	if relation(pod, RelSameOwner) == nil || relation(pod, RelSameVersion) == nil || relation(pod, RelSameImage) == nil {
		t.Fatalf("pod relations %+v", pod.Relations)
	}
}

func TestCorrelateSecretByNameOnly(t *testing.T) {
	c := correlateWith(t, failing, domain.ResourceRef{Kind: "Secret", Name: fixture.Secret})
	if r := relation(c, RelMountsSecret); r == nil || r.Holds != 50 {
		t.Fatalf("secret %+v", c.Relations)
	}
	if c.WithObserved || !strings.Contains(strings.Join(c.NotObservable, " "), "Secrets are never collected") {
		t.Fatalf("secret gaps %+v", c.NotObservable)
	}
}

func TestCorrelateNoRelationSaysWhatWasChecked(t *testing.T) {
	c := correlateWith(t, Query{Owner: "Deployment/db"}, domain.ResourceRef{Kind: "ConfigMap", Name: fixture.ConfigMap})
	if !c.NoRelation || len(c.Relations) != 0 || len(c.Checked) == 0 || len(c.NotObservable) == 0 {
		t.Fatalf("no relation %+v", c)
	}
}

func TestCorrelateErrors(t *testing.T) {
	b, r := shop(t)
	if _, err := Correlate(b, r, Selection{}, domain.ResourceRef{Kind: "Node", Name: "node-3"}); !errors.Is(err, ErrEmpty) {
		t.Fatalf("empty: %v", err)
	}
	s := mustSelect(t, failing)
	if _, err := Correlate(b, r, s, domain.ResourceRef{Kind: "Node"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("no name: %v", err)
	}
	if _, err := CorrelateWithin(b, r, s, domain.ResourceRef{Kind: "Node", Name: "node-3"}, time.Second); !errors.Is(err, ErrInvalid) {
		t.Fatalf("window: %v", err)
	}
	c, err := Correlate(b, r, s, domain.ResourceRef{Kind: "Deployment", Name: "missing"})
	if err != nil || c.WithObserved || !c.NoRelation {
		t.Fatalf("missing with: %v %+v", err, c)
	}
}

func TestCorrelateWindowExcludesOlderChanges(t *testing.T) {
	b := fixture.Shop(fixture.Options{Pods: 60, Failing: 10, ConfigBefore: 40 * time.Minute})
	r := analyzers.Analyze(b)
	s, _ := Select(b, r, failing)
	c, err := Correlate(b, r, s, domain.ResourceRef{Kind: "ConfigMap", Name: fixture.ConfigMap})
	if err != nil || relation(c, RelChangeBefore) != nil {
		t.Fatalf("a change 40 minutes before falls outside 30m: %+v", c.Relations)
	}
	c, _ = CorrelateWithin(b, r, s, domain.ResourceRef{Kind: "ConfigMap", Name: fixture.ConfigMap}, time.Hour)
	if rel := relation(c, RelChangeBefore); rel == nil || rel.BeforeSeconds != 2400 {
		t.Fatalf("a 1h window holds it: %+v", c.Relations)
	}
}

func TestParseRefs(t *testing.T) {
	refs, err := ParseRefs([]byte("# chosen\npod/web-1\n\nshop/Deployment/api\r\npod/web-1\n"), "demo")
	if err != nil || len(refs) != 2 || refs[0] != (domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: "web-1"}) || refs[1].Namespace != "shop" {
		t.Fatalf("%v %+v", err, refs)
	}
	for _, bad := range []string{"pod", "a/b/c/d", "Bad_NS/pod/x", "pod/x y", "pod/$(rm -rf)", "po d/x", "pod/x\x00", strings.Repeat("a", 400)} {
		if _, err := ParseRefs([]byte(bad), "demo"); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := ParseRefs(make([]byte, MaxRefsFileBytes+1), ""); !errors.Is(err, ErrInvalid) {
		t.Fatal("oversized file accepted")
	}
}

func TestResultsAreJSON(t *testing.T) {
	b, r := shop(t)
	s := mustSelect(t, failing)
	for _, v := range []any{s, Summarize(b, r, s), Compare(b, r, s), correlateWith(t, failing, domain.ResourceRef{Kind: "Node", Name: "node-3"})} {
		if _, err := json.Marshal(v); err != nil {
			t.Fatal(err)
		}
	}
}

// TestScaleTenThousandPods: Select, Summarize and Correlate stay fast on
// a 10,000-Pod snapshot. The ceiling leaves room for slow CI machines and
// the race detector; the target on a workstation is about 200ms.
func TestScaleTenThousandPods(t *testing.T) {
	if testing.Short() {
		t.Skip("scale test")
	}
	b := fixture.Shop(fixture.Options{Pods: 10000, Failing: 1000})
	r := analyzers.Analyze(b)
	best := time.Hour
	for i := 0; i < 3; i++ {
		start := time.Now()
		s, err := Select(b, r, Query{Labels: "app=checkout"})
		if err != nil || s.Total != 10000 {
			t.Fatalf("%v %d", err, s.Total)
		}
		Summarize(b, r, s)
		if _, err := Correlate(b, r, s, domain.ResourceRef{Kind: "Node", Name: "node-3"}); err != nil {
			t.Fatal(err)
		}
		best = min(best, time.Since(start))
	}
	ceiling := 600 * time.Millisecond
	if raceEnabled {
		ceiling = 6 * time.Second
	}
	t.Logf("select+summarize+correlate over 10,000 Pods: %s", best)
	if best > ceiling {
		t.Fatalf("took %s, ceiling %s", best, ceiling)
	}
}
