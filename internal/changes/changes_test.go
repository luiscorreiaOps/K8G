package changes

import (
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/graph"
)

var collectedAt = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

func at(clock string) string { return "2026-12-07T" + clock + "Z" }

func ref(kind, name string) domain.ResourceRef {
	r := domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: kind, Namespace: "demo", Name: name, UID: "uid-" + name}
	switch kind {
	case "Deployment", "ReplicaSet":
		r.APIVersion = "apps/v1"
	case "HorizontalPodAutoscaler":
		r.APIVersion = "autoscaling/v2"
	case "Node":
		r.Namespace = ""
	case "Kustomization":
		r.APIVersion = "kustomize.toolkit.fluxcd.io/v1"
		r.Namespace = "flux-system"
	}
	return r
}

func event(name, reason, when string, regarding domain.ResourceRef, count int64) domain.Observation {
	return domain.Observation{Ref: ref("Event", name), EventReason: reason, EventTime: when, EventCount: count, Regarding: &regarding, EventCategory: "unclassified"}
}

// rollout is a Deployment with an old ReplicaSet (revision 6) and a new one
// (revision 7) created at newRSAt, whose Pod became not ready at failAt and
// crash-loops on Node node-a.
func rollout(newRSAt, failAt string, newImage string) []domain.Observation {
	dep := ref("Deployment", "checkout")
	oldRS, newRS := ref("ReplicaSet", "checkout-6c9"), ref("ReplicaSet", "checkout-7d9")
	return []domain.Observation{
		{Ref: dep, CreatedAt: "2026-12-01T09:00:00Z", Revision: "7", Desired: 2, Available: 1, Conditions: []domain.Condition{{Type: "Available", Status: "False", LastTransitionTime: at("11:58:00")}}},
		{Ref: oldRS, Owners: []domain.ResourceRef{dep}, CreatedAt: "2026-12-05T10:00:00Z", Revision: "6", Containers: []domain.Container{{Name: "app", ImageHash: domain.Hash("example.invalid/checkout:v1.4.2")}}},
		{Ref: newRS, Owners: []domain.ResourceRef{dep}, CreatedAt: newRSAt, Revision: "7", Containers: []domain.Container{{Name: "app", ImageHash: domain.Hash(newImage)}}},
		{Ref: ref("Pod", "checkout-7d9-a"), Owners: []domain.ResourceRef{newRS}, Node: "node-a", Phase: "Running", CreatedAt: newRSAt, Containers: []domain.Container{{Name: "app", Waiting: "CrashLoopBackOff", Restarts: 4}}, Conditions: []domain.Condition{{Type: "Ready", Status: "False", LastTransitionTime: failAt}}},
		{Ref: ref("Node", "node-a"), CreatedAt: "2026-11-20T00:00:00Z", Conditions: []domain.Condition{{Type: "Ready", Status: "True", LastTransitionTime: "2026-11-20T00:01:00Z"}}},
	}
}

func bundle(obs ...domain.Observation) (domain.Bundle, domain.Graph) {
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "c", Namespace: "demo", CollectedAt: collectedAt}
	for _, o := range obs {
		b.Evidence = append(b.Evidence, evidence.New(o, collectedAt))
	}
	return b, graph.Build(b)
}

func failing(kind, name string) domain.Finding {
	return domain.Finding{Analyzer: "pod.crash-loop", Severity: "warning", Resource: ref(kind, name)}
}

func TestRolloutBeforeCrashLoop(t *testing.T) {
	b, g := bundle(rollout(at("11:50:00"), at("11:55:00"), "example.invalid/checkout:v1.5.0")...)
	findings := []domain.Finding{failing("Pod", "checkout-7d9-a")}
	// Investigating the Pod covers its whole Deployment.
	view := ForTarget(b, g, findings, ref("Pod", "checkout-7d9-a").Key(), DefaultWindow)
	if view == nil {
		t.Fatal("expected a view")
	}
	if view.Root.Kind != "Deployment" || view.FirstFailureAt != at("11:55:00") || view.Window != "30m0s" || len(view.FirstFailureEvidenceRefs) != 1 {
		t.Fatalf("unexpected view header: %+v", view)
	}
	if len(view.Changes) != 1 {
		t.Fatalf("expected only the new ReplicaSet, got %+v", view.Changes)
	}
	c := view.Changes[0]
	if c.Kind != KindRollout || c.BeforeFailureSeconds != 300 || c.Resource.Name != "checkout-7d9" || c.Summary != "new ReplicaSet (revision 7); image changed for container app" || len(c.EvidenceRefs) != 2 {
		t.Fatalf("unexpected change: %+v", c)
	}
	if Proximity(5*time.Minute) != "high" || Proximity(10*time.Minute) != "medium" || Proximity(20*time.Minute) != "low" {
		t.Fatal("unexpected proximity grades")
	}
}

func TestChangeOutsideWindowIsNotListed(t *testing.T) {
	b, g := bundle(rollout(at("10:00:00"), at("11:55:00"), "example.invalid/checkout:v1.5.0")...)
	view := ForTarget(b, g, []domain.Finding{failing("Pod", "checkout-7d9-a")}, ref("Deployment", "checkout").Key(), DefaultWindow)
	if view == nil || len(view.Changes) != 0 {
		t.Fatalf("expected an empty view, got %+v", view)
	}
	// A wider window includes it.
	view = ForTarget(b, g, []domain.Finding{failing("Pod", "checkout-7d9-a")}, ref("Deployment", "checkout").Key(), 2*time.Hour)
	if view == nil || len(view.Changes) != 1 {
		t.Fatalf("expected the rollout within 2h, got %+v", view)
	}
}

func TestChangeAfterFailureIsNotListed(t *testing.T) {
	b, g := bundle(rollout(at("11:56:00"), at("11:55:00"), "example.invalid/checkout:v1.5.0")...)
	view := ForTarget(b, g, []domain.Finding{failing("Pod", "checkout-7d9-a")}, ref("Deployment", "checkout").Key(), DefaultWindow)
	if view == nil || len(view.Changes) != 0 {
		t.Fatalf("a change after the first failure signal must not be listed, got %+v", view)
	}
}

func TestNoTimestampsNoView(t *testing.T) {
	obs := rollout("", "", "example.invalid/checkout:v1.5.0")
	obs[0].Conditions = nil
	b, g := bundle(obs...)
	if view := ForTarget(b, g, []domain.Finding{failing("Pod", "checkout-7d9-a")}, ref("Deployment", "checkout").Key(), DefaultWindow); view != nil {
		t.Fatalf("expected no view without a timestamped failure signal, got %+v", view)
	}
	// Without a failing finding there is nothing to anchor on either.
	b, g = bundle(rollout(at("11:50:00"), at("11:55:00"), "x")...)
	if view := ForTarget(b, g, []domain.Finding{{Analyzer: "pod.missing-resource-requests", Severity: "info", Resource: ref("Pod", "checkout-7d9-a")}}, ref("Deployment", "checkout").Key(), DefaultWindow); view != nil {
		t.Fatalf("an info finding is not a failure signal, got %+v", view)
	}
}

func TestImageDiff(t *testing.T) {
	h := domain.Hash
	for _, tc := range []struct {
		name          string
		before, after []domain.Container
		want          string
		ok            bool
	}{
		{"unchanged", []domain.Container{{Name: "app", ImageHash: h("a")}}, []domain.Container{{Name: "app", ImageHash: h("a")}}, "container images unchanged from the previous revision", true},
		{"changed-added-removed", []domain.Container{{Name: "app", ImageHash: h("a")}, {Name: "old", ImageHash: h("o")}}, []domain.Container{{Name: "app", ImageHash: h("b")}, {Name: "side", ImageHash: h("s")}}, "image changed for container app; container side added; container old removed", true},
		{"hash-missing", []domain.Container{{Name: "app"}}, []domain.Container{{Name: "app", ImageHash: h("b")}}, "", false},
		{"no-template", nil, []domain.Container{{Name: "app", ImageHash: h("b")}}, "", false},
	} {
		got, ok := imageDiff(tc.before, tc.after)
		if got != tc.want || ok != tc.ok {
			t.Errorf("%s: got %q %v", tc.name, got, ok)
		}
	}
	// Without image hashes the summary names only the revision.
	obs := rollout(at("11:50:00"), at("11:55:00"), "x")
	obs[1].Containers = nil
	b, g := bundle(obs...)
	view := ForTarget(b, g, []domain.Finding{failing("Pod", "checkout-7d9-a")}, ref("Deployment", "checkout").Key(), DefaultWindow)
	if view == nil || len(view.Changes) != 1 || view.Changes[0].Summary != "new ReplicaSet (revision 7)" || len(view.Changes[0].EvidenceRefs) != 1 {
		t.Fatalf("unexpected view: %+v", view)
	}
}

func TestNodeCordonBeforePodEviction(t *testing.T) {
	obs := rollout("2026-12-05T10:00:01Z", at("11:53:00"), "x")
	pod := ref("Pod", "checkout-7d9-a")
	evicted := ref("Pod", "checkout-6c9-b")
	obs[4].NodeUnschedulable = true
	obs = append(obs,
		domain.Observation{Ref: evicted, Owners: []domain.ResourceRef{ref("ReplicaSet", "checkout-6c9")}, Node: "node-a", Phase: "Failed", Containers: []domain.Container{{Name: "app", Restarts: 2}, {Name: "proxy", Restarts: 0}}},
		event("cordon", "NodeNotSchedulable", at("11:50:00"), ref("Node", "node-a"), 1),
		event("evicted", "Evicted", at("11:51:00"), evicted, 1),
		// A Normal event on a Pod that is not a disruption is not a change.
		event("pulled", "Pulled", at("11:51:30"), pod, 3),
	)
	b, g := bundle(obs...)
	view := ForTarget(b, g, []domain.Finding{{Analyzer: "pod.pending", Severity: "warning", Resource: pod}}, pod.Key(), DefaultWindow)
	if view == nil || view.FirstFailureAt != at("11:53:00") || view.Basis != Basis || view.WindowStart != at("11:23:00") {
		t.Fatalf("unexpected view header: %+v", view)
	}
	if len(view.Changes) != 2 {
		t.Fatalf("expected the cordon and the eviction, got %+v", view.Changes)
	}
	cordon, eviction := view.Changes[0], view.Changes[1]
	if cordon.Kind != KindNode || cordon.Resource.Name != "node-a" || cordon.Summary != "cordoned (event NodeNotSchedulable)" || cordon.BeforeFailureSeconds != 180 {
		t.Fatalf("unexpected cordon entry: %+v", cordon)
	}
	if eviction.Kind != KindDisruption || eviction.Resource.Name != "checkout-6c9-b" || eviction.Summary != "evicted (event Evicted)" || len(eviction.Containers) != 2 || eviction.Containers[0] != (domain.ContainerRestarts{Name: "app", Restarts: 2}) {
		t.Fatalf("unexpected eviction entry: %+v", eviction)
	}
	if len(view.Context) != 1 || !strings.Contains(view.Context[0], "node-a is cordoned") {
		t.Fatalf("expected the cordon state as context, got %v", view.Context)
	}
}

func TestLimitationsAreStated(t *testing.T) {
	// Events reach back only to 11:45, after the window start (11:25).
	obs := append(rollout(at("11:50:00"), at("11:55:00"), "x"), event("scaled", "ScalingReplicaSet", at("11:45:00"), ref("Deployment", "checkout"), 1))
	obs[4].NodeTaints = []string{"node.kubernetes.io/unschedulable"}
	b, g := bundle(obs...)
	b.Coverage = []domain.Coverage{{Resource: "apps/v1, Resource=replicasets", Namespace: "demo", Status: "partial", Reason: "continuation-expired"}, {Resource: "/v1, Resource=events", Namespace: "demo", Status: "complete"}}
	view := ForTarget(b, g, []domain.Finding{failing("Pod", "checkout-7d9-a")}, ref("Deployment", "checkout").Key(), DefaultWindow)
	if view == nil || view.OldestEventAt != at("11:45:00") {
		t.Fatalf("unexpected view: %+v", view)
	}
	want := []string{
		"Events older than 2026-12-07T11:45:00Z are not in the collected evidence (Events expire, by default after 1h); event-based changes before then cannot be shown.",
		"replicasets evidence is partial (continuation-expired); changes recorded there may be missing.",
	}
	if strings.Join(view.Limitations, "\n") != strings.Join(want, "\n") {
		t.Fatalf("unexpected limitations:\n%s", strings.Join(view.Limitations, "\n"))
	}
	if len(view.Context) != 1 || !strings.Contains(view.Context[0], "taint(s) node.kubernetes.io/unschedulable") {
		t.Fatalf("expected the taint as context, got %v", view.Context)
	}
}

// TestForbiddenReplicaSetsExpectNoChangeEntry: without ReplicaSet evidence
// no rollout entry appears, and the view says why instead of claiming that
// nothing changed.
func TestForbiddenReplicaSetsExpectNoChangeEntry(t *testing.T) {
	obs := rollout(at("11:50:00"), at("11:55:00"), "x")
	dep, pod := obs[0], obs[3]
	pod.Owners = []domain.ResourceRef{ref("ReplicaSet", "checkout-7d9")}
	b, g := bundle(dep, pod, obs[4])
	b.Coverage = []domain.Coverage{{Resource: "apps/v1, Resource=replicasets", Namespace: "demo", Status: "access-denied", Reason: "forbidden"}}
	view := ForTarget(b, g, []domain.Finding{failing("Pod", "checkout-7d9-a")}, pod.Ref.Key(), DefaultWindow)
	if view == nil {
		t.Fatal("expected a view")
	}
	if len(view.Changes) != 0 {
		t.Fatalf("expected no change entry, got %+v", view.Changes)
	}
	joined := strings.Join(view.Limitations, "\n")
	if !strings.Contains(joined, "replicasets evidence is access-denied (forbidden)") || !strings.Contains(joined, "No timestamped Events were collected") || !strings.Contains(joined, "events were not collected") {
		t.Fatalf("limitations must name the forbidden and missing evidence, got:\n%s", joined)
	}
}

func TestDependenciesAndOrdering(t *testing.T) {
	obs := rollout(at("11:50:00"), at("11:55:00"), "example.invalid/checkout:v1.4.2")
	dep := ref("Deployment", "checkout")
	hpa := ref("HorizontalPodAutoscaler", "checkout")
	kustomization := ref("Kustomization", "apps")
	obs[0].Labels = map[string]string{domain.Hash("kustomize.toolkit.fluxcd.io/name"): domain.Hash("apps"), domain.Hash("kustomize.toolkit.fluxcd.io/namespace"): domain.Hash("flux-system")}
	obs[4].Conditions = append(obs[4].Conditions, domain.Condition{Type: "MemoryPressure", Status: "True", Reason: "KubeletHasInsufficientMemory", LastTransitionTime: at("11:40:00")})
	obs = append(obs,
		domain.Observation{Ref: hpa, CreatedAt: "2026-11-01T00:00:00Z", HPATargetRef: &domain.ResourceRef{Cluster: "c", APIVersion: "apps/v1", Kind: "Deployment", Namespace: "demo", Name: "checkout"}},
		domain.Observation{Ref: kustomization, Conditions: []domain.Condition{{Type: "Ready", Status: "True", Reason: "ReconciliationSucceeded", LastTransitionTime: at("11:49:00")}}},
		event("rescale", "SuccessfulRescale", at("11:45:00"), hpa, 1),
		event("scaled", "ScalingReplicaSet", at("11:50:00"), dep, 2),
		// A reason from another Kind's vocabulary is ignored.
		event("odd", "SuccessfulRescale", at("11:46:00"), dep, 1),
	)
	b, g := bundle(obs...)
	view := ForTarget(b, g, []domain.Finding{failing("Pod", "checkout-7d9-a")}, dep.Key(), DefaultWindow)
	if view == nil {
		t.Fatal("expected a view")
	}
	var got []string
	for _, c := range view.Changes {
		got = append(got, c.Kind+" "+c.Resource.Kind+"/"+c.Resource.Name+": "+c.Summary)
	}
	want := []string{
		"node Node/node-a: condition MemoryPressure became True (KubeletHasInsufficientMemory)",
		"autoscale HorizontalPodAutoscaler/checkout: changed the target's replica count (event SuccessfulRescale)",
		"gitops Kustomization/apps: condition Ready became True (ReconciliationSucceeded)",
		"scale Deployment/checkout: scaled a ReplicaSet (event ScalingReplicaSet); latest of 2 occurrences",
		"rollout ReplicaSet/checkout-7d9: new ReplicaSet (revision 7); container images unchanged from the previous revision",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("unexpected changes:\n%s", strings.Join(got, "\n"))
	}
	// Deterministic: the same input gives the same view.
	again := ForTarget(b, g, []domain.Finding{failing("Pod", "checkout-7d9-a")}, dep.Key(), DefaultWindow)
	if domain.Hash(again) != domain.Hash(view) {
		t.Fatal("view is not deterministic")
	}
}

func TestTruncationKeepsTheClosestChanges(t *testing.T) {
	obs := rollout("2026-12-05T10:00:01Z", at("11:55:00"), "x")
	for i := 0; i < MaxChanges+5; i++ {
		obs = append(obs, event("scaled-"+string(rune('a'+i)), "ScalingReplicaSet", at("11:"+[]string{"30", "31", "32", "33", "34", "35", "36", "37", "38", "39", "40", "41", "42", "43", "44", "45", "46", "47", "48", "49", "50", "51", "52", "53", "54"}[i]+":00"), ref("Deployment", "checkout"), 1))
	}
	b, g := bundle(obs...)
	view := ForTarget(b, g, []domain.Finding{failing("Pod", "checkout-7d9-a")}, ref("Deployment", "checkout").Key(), DefaultWindow)
	if view == nil || len(view.Changes) != MaxChanges || !view.Truncated || view.Changes[len(view.Changes)-1].At != at("11:54:00") || view.Changes[0].At != at("11:35:00") {
		t.Fatalf("unexpected truncation: %+v", view)
	}
}

func TestRootAndWindow(t *testing.T) {
	_, g := bundle(rollout(at("11:50:00"), at("11:55:00"), "x")...)
	if Root(g, ref("Pod", "checkout-7d9-a").Key()) != ref("Deployment", "checkout").Key() {
		t.Fatal("Pod root must be its Deployment")
	}
	if Root(g, ref("Node", "node-a").Key()) != ref("Node", "node-a").Key() {
		t.Fatal("an unowned resource is its own root")
	}
	for _, d := range []time.Duration{0, 59 * time.Second, 25 * time.Hour} {
		if ValidateWindow(d) == nil {
			t.Errorf("window %s accepted", d)
		}
	}
	if ValidateWindow(time.Minute) != nil || ValidateWindow(24*time.Hour) != nil {
		t.Fatal("bounds must be accepted")
	}
}

func TestRecoveryMarksOnlyNodesGettingHealthy(t *testing.T) {
	cases := map[string]bool{
		"condition Ready became True (KubeletReady)":         true,
		"condition DiskPressure became False":                true,
		"reported Ready (event NodeReady)":                   true,
		"uncordoned (event NodeSchedulable)":                 true,
		"condition Ready became False (KubeletNotReady)":     false,
		"condition Ready became Unknown (NodeStatusUnknown)": false,
		"condition MemoryPressure became True":               false,
		"cordoned (event NodeNotSchedulable)":                false,
		"rebooted (event Rebooted)":                          false,
	}
	for summary, want := range cases {
		if got := Recovery(domain.RecentChange{Kind: KindNode, Summary: summary}); got != want {
			t.Errorf("Recovery(%q) = %v, want %v", summary, got, want)
		}
	}
	if Recovery(domain.RecentChange{Kind: KindRollout, Summary: "condition Ready became True"}) {
		t.Error("only Node changes can be recoveries")
	}
	if !Recovery(domain.RecentChange{Kind: KindCreated, Resource: domain.ResourceRef{Kind: "Node"}, Summary: "joined the cluster (created)"}) {
		t.Error("a Node joining adds capacity and is not a suspect")
	}
	if Recovery(domain.RecentChange{Kind: KindCreated, Resource: domain.ResourceRef{Kind: "Deployment"}, Summary: "created"}) {
		t.Error("a created workload is not a recovery")
	}
}

// Timeline lists a resource's changes in a time range without a failure
// signal of its own, oldest first; FirstFailure dates one resource alone.
func TestTimelineAndFirstFailureOfOneResource(t *testing.T) {
	b, g := bundle(rollout(at("11:50:00"), at("11:55:00"), "example.invalid/checkout:v1.5.0")...)
	s := NewSet(b, g, []domain.Finding{failing("Pod", "checkout-7d9-a")})
	dep := ref("Deployment", "checkout").Key()
	from, _ := time.Parse(time.RFC3339, at("11:00:00"))
	to, _ := time.Parse(time.RFC3339, at("12:00:00"))
	tl := s.Timeline(dep, from, to)
	if len(tl) != 1 || tl[0].Resource.Name != "checkout-7d9" || tl[0].Kind != KindRollout || tl[0].BeforeFailureSeconds != 0 {
		t.Fatalf("timeline = %+v", tl)
	}
	if got := s.Timeline(dep, to, to.Add(time.Hour)); len(got) != 0 {
		t.Fatalf("a range after the change lists it: %+v", got)
	}
	// The Node's own condition transition lies outside the range.
	if got := s.Timeline(ref("Node", "node-a").Key(), from, to); len(got) != 0 {
		t.Fatalf("node timeline = %+v", got)
	}
	when, ids, ok := s.FirstFailure(ref("Pod", "checkout-7d9-a").Key())
	if !ok || when.Format(time.RFC3339) != at("11:55:00") || len(ids) != 1 {
		t.Fatalf("first failure = %v %v %v", when, ids, ok)
	}
	// The Deployment has no warning finding of its own: no failure signal.
	if _, _, ok := s.FirstFailure(dep); ok {
		t.Fatal("a resource without a failing finding has a failure signal")
	}
}

// TestFirstFailureUsesTheEventsFirstOccurrence: a repeating Warning Event
// says when the failure was last seen in EventTime and when it began in
// EventFirstTime. Anchoring the window on the latest occurrence makes every
// change since the failure began look like it preceded it.
func TestFirstFailureUsesTheEventsFirstOccurrence(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	ref := func(kind, apiVersion, name string) domain.ResourceRef {
		return domain.ResourceRef{Cluster: "c", APIVersion: apiVersion, Kind: kind, Namespace: "demo", Name: name, UID: "uid-" + name}
	}
	dep, rs, pod := ref("Deployment", "apps/v1", "web"), ref("ReplicaSet", "apps/v1", "web-7d9"), ref("Pod", "v1", "web-7d9-a")
	build := func(first string) *domain.RecentChanges {
		obs := []domain.Observation{
			{Ref: dep, CreatedAt: "2026-11-01T00:00:00Z"},
			{Ref: rs, Owners: []domain.ResourceRef{dep}, CreatedAt: "2026-12-07T11:50:00Z", Revision: "3"},
			{Ref: pod, Owners: []domain.ResourceRef{rs}},
			{Ref: ref("Event", "v1", "backoff"), Regarding: &pod, EventReason: "BackOff", EventCount: 40,
				EventTime: "2026-12-07T11:59:00Z", EventFirstTime: first},
		}
		b := domain.Bundle{CollectedAt: now}
		for _, o := range obs {
			b.Evidence = append(b.Evidence, evidence.New(o, now))
		}
		g := graph.Build(b)
		findings := []domain.Finding{{ID: "f", Analyzer: "pod.crash-loop", Severity: "warning", Resource: pod}}
		return ForTarget(b, g, findings, pod.Key(), DefaultWindow)
	}
	// The failure began an hour before the rollout: the rollout cannot have
	// preceded it, and is reported as a change after the failure.
	view := build("2026-12-07T10:45:00Z")
	if view == nil {
		t.Fatal("expected a view")
	}
	if view.FirstFailureAt != "2026-12-07T10:45:00Z" {
		t.Fatalf("expected the window to be anchored on the first occurrence, got %s", view.FirstFailureAt)
	}
	for _, c := range view.Changes {
		if c.Resource.Kind == "ReplicaSet" {
			t.Fatalf("a rollout after the failure began must not be a change that preceded it: %+v", c)
		}
	}
	found := false
	for _, c := range view.AfterFailure {
		if c.Resource.Kind == "ReplicaSet" {
			found = true
			if c.BeforeFailureSeconds >= 0 {
				t.Errorf("a change after the failure must report a negative distance, got %d", c.BeforeFailureSeconds)
			}
		}
	}
	if !found {
		t.Error("expected the rollout to be listed as a change after the failure")
	}
	// The other side: a first occurrence after the rollout leaves it a
	// change that did precede the failure.
	view = build("2026-12-07T11:55:00Z")
	if view == nil || view.FirstFailureAt != "2026-12-07T11:55:00Z" {
		t.Fatalf("expected the later first occurrence to anchor the window, got %+v", view)
	}
	found = false
	for _, c := range view.Changes {
		if c.Resource.Kind == "ReplicaSet" {
			found = true
		}
	}
	if !found {
		t.Error("expected the rollout to precede a failure that began after it")
	}
}
