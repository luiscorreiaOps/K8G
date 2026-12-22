package v1alpha1

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

func testMeta() metav1.ObjectMeta {
	return metav1.ObjectMeta{
		Name:        "x",
		Namespace:   "demo",
		Generation:  3,
		Labels:      map[string]string{"a": "b"},
		Annotations: map[string]string{"c": "d"},
	}
}

func TestAddToSchemeRegistersBothGroups(t *testing.T) {
	s := runtime.NewScheme()
	if err := AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	for _, gvk := range []schema.GroupVersionKind{
		SchemeGroupVersion.WithKind("GuardianPolicy"),
		SchemeGroupVersion.WithKind("GuardianPolicyList"),
		EngineSchemeGroupVersion.WithKind("Incident"),
		EngineSchemeGroupVersion.WithKind("IncidentList"),
		EngineSchemeGroupVersion.WithKind("Investigation"),
		EngineSchemeGroupVersion.WithKind("InvestigationList"),
		EngineSchemeGroupVersion.WithKind("RemediationPlan"),
		EngineSchemeGroupVersion.WithKind("RemediationPlanList"),
	} {
		if !s.Recognizes(gvk) {
			t.Errorf("scheme does not recognize %s", gvk)
		}
	}
	if SchemeGroupVersion == EngineSchemeGroupVersion {
		t.Fatal("GuardianPolicy and engine types must live in distinct API groups")
	}
}

func TestGuardianPolicyDeepCopyIsIndependent(t *testing.T) {
	in := &GuardianPolicy{
		ObjectMeta: testMeta(),
		Spec: GuardianPolicySpec{Version: "v1", Rules: []RuleSpec{{
			Name: "r", APIGroups: []string{"apps"}, Resources: []string{"deployments"},
			Operations: []string{"DELETE"}, Namespaces: []string{"demo"}, Names: []string{"n"},
			Subresources: []string{"scale"}, Users: []string{"u"}, Groups: []string{"g"},
			DiffPredicates: []string{"p"}, Reason: "why",
		}}},
		Status: GuardianPolicyStatus{ObservedGeneration: 3, Valid: true, RuleCount: 1},
	}
	out := in.DeepCopy()
	if !reflect.DeepEqual(in, out) {
		t.Fatalf("copy differs:\n%#v\n%#v", in, out)
	}
	r := &out.Spec.Rules[0]
	for _, s := range [][]string{r.APIGroups, r.Resources, r.Operations, r.Namespaces, r.Names, r.Subresources, r.Users, r.Groups, r.DiffPredicates} {
		s[0] = "mutated"
	}
	out.Labels["a"] = "mutated"
	out.Spec.Rules = append(out.Spec.Rules, RuleSpec{Name: "extra"})
	ir := in.Spec.Rules[0]
	for name, s := range map[string][]string{"apiGroups": ir.APIGroups, "resources": ir.Resources, "operations": ir.Operations, "namespaces": ir.Namespaces, "names": ir.Names, "subresources": ir.Subresources, "users": ir.Users, "groups": ir.Groups, "diffPredicates": ir.DiffPredicates} {
		if s[0] == "mutated" {
			t.Errorf("%s slice aliased between copy and original", name)
		}
	}
	if in.Labels["a"] != "b" || len(in.Spec.Rules) != 1 {
		t.Fatal("ObjectMeta or Rules aliased between copy and original")
	}

	list := &GuardianPolicyList{Items: []GuardianPolicy{*in}}
	lc := list.DeepCopyObject().(*GuardianPolicyList)
	lc.Items[0].Spec.Rules[0].Resources[0] = "mutated"
	if list.Items[0].Spec.Rules[0].Resources[0] != "deployments" {
		t.Fatal("list items aliased")
	}
}

func TestEngineTypesDeepCopyIsIndependent(t *testing.T) {
	now := metav1.NewTime(time.Unix(1_700_000_000, 0).UTC())
	target := ResourceTarget{Namespace: "demo", Kind: "Deployment", Name: "api", ClusterRef: "c1"}

	inc := &Incident{ObjectMeta: testMeta(), Spec: IncidentSpec{Target: target, Reason: "r"}, Status: IncidentStatus{Phase: IncidentPhaseInvestigating, InvestigationRef: "i"}}
	ic := inc.DeepCopyObject().(*Incident)
	if !reflect.DeepEqual(inc, ic) {
		t.Fatal("Incident copy differs")
	}
	ic.Labels["a"] = "mutated"
	ic.Spec.Target.Name = "other"
	if inc.Labels["a"] != "b" || inc.Spec.Target.Name != "api" {
		t.Fatal("Incident aliased")
	}

	inv := &Investigation{ObjectMeta: testMeta(), Spec: InvestigationSpec{Target: target, MaxSteps: 2}, Status: InvestigationStatus{Phase: InvestigationPhaseCompleted, Summary: InvestigationSummary{TopHypothesis: "h", TopHypothesisConfidence: 0.7}, CompletedAt: &now}}
	vc := inv.DeepCopyObject().(*Investigation)
	if !reflect.DeepEqual(inv, vc) {
		t.Fatal("Investigation copy differs")
	}
	if vc.Status.CompletedAt == inv.Status.CompletedAt {
		t.Fatal("Investigation CompletedAt pointer aliased")
	}
	vc.Status.Summary.TopHypothesis = "other"
	if inv.Status.Summary.TopHypothesis != "h" {
		t.Fatal("Investigation summary aliased")
	}

	rp := &RemediationPlan{ObjectMeta: testMeta(), Spec: RemediationPlanSpec{Target: target, Operation: "scale", Replicas: 2}, Status: RemediationPlanStatus{Phase: RemediationPhaseExecuted, ExecutedAt: &now}}
	rc := rp.DeepCopyObject().(*RemediationPlan)
	if !reflect.DeepEqual(rp, rc) {
		t.Fatal("RemediationPlan copy differs")
	}
	if rc.Status.ExecutedAt == rp.Status.ExecutedAt {
		t.Fatal("RemediationPlan ExecutedAt pointer aliased")
	}

	il := (&IncidentList{Items: []Incident{*inc}}).DeepCopyObject().(*IncidentList)
	vl := (&InvestigationList{Items: []Investigation{*inv}}).DeepCopyObject().(*InvestigationList)
	rl := (&RemediationPlanList{Items: []RemediationPlan{*rp}}).DeepCopyObject().(*RemediationPlanList)
	if len(il.Items) != 1 || len(vl.Items) != 1 || len(rl.Items) != 1 {
		t.Fatal("list copies lost items")
	}
	il.Items[0].Labels["a"] = "mutated"
	if inc.Labels["a"] != "b" {
		t.Fatal("IncidentList items aliased")
	}
}

func TestNilDeepCopies(t *testing.T) {
	if (*GuardianPolicy)(nil).DeepCopy() != nil || (*GuardianPolicyList)(nil).DeepCopy() != nil ||
		(*Incident)(nil).DeepCopy() != nil || (*IncidentList)(nil).DeepCopy() != nil ||
		(*Investigation)(nil).DeepCopy() != nil || (*InvestigationList)(nil).DeepCopy() != nil ||
		(*RemediationPlan)(nil).DeepCopy() != nil || (*RemediationPlanList)(nil).DeepCopy() != nil {
		t.Fatal("nil DeepCopy must return nil")
	}
	// DeepCopyObject on a nil pointer must return an untyped nil so callers
	// comparing against nil do not see a non-nil interface holding nil.
	if (*Incident)(nil).DeepCopyObject() != nil {
		t.Fatal("nil DeepCopyObject must return untyped nil")
	}
}

func TestRemediationPlanJSONFieldNames(t *testing.T) {
	b, err := json.Marshal(RemediationPlan{Spec: RemediationPlanSpec{Target: ResourceTarget{Namespace: "n", Kind: "Deployment", Name: "d", ClusterRef: "c"}, Operation: "bump-memory-limit", ContainerName: "app", IncidentRef: "i"}})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	spec := m["spec"].(map[string]any)
	for _, k := range []string{"target", "operation", "containerName", "incidentRef"} {
		if _, ok := spec[k]; !ok {
			t.Errorf("spec.%s missing from JSON (CRD schema relies on this name)", k)
		}
	}
	if _, ok := spec["replicas"]; ok {
		t.Error("zero replicas must be omitted")
	}
	if spec["target"].(map[string]any)["clusterRef"] != "c" {
		t.Error("target.clusterRef not serialized")
	}
}
