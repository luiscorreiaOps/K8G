// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package ask

import (
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

func whyDownPrompt() Prompt {
	q, _ := Lookup("workload/why-down")
	return Prompt{Question: q, System: "sys", User: "user", Labels: map[string]EvidenceItem{"E1": {Label: "E1", ID: "id1", Summary: "Node node-3"}}, Refs: []domain.ResourceRef{
		{Kind: "Deployment", Namespace: "shop", Name: "checkout"},
		{Kind: "Node", Name: "node-3"},
		{Kind: "ConfigMap", Namespace: "shop", Name: "checkout-config"},
	}}
}

func TestPointersMustBeResourcesThatWereSent(t *testing.T) {
	for _, tc := range []struct {
		name, raw    string
		pointers     []string
		unknown      int
		refused      bool
		lineContains string
	}{
		{"known node", "Memory pressure [E1].\nPoints to: Node/node-3", []string{"Node/node-3"}, 0, false, "Points to: Node/node-3"},
		{"kind alias and case", "Points to: deploy/shop/checkout\nalso configmap/shop/checkout-config", []string{"Deployment/shop/checkout", "ConfigMap/shop/checkout-config"}, 0, false, "Points to: deploy/shop/checkout"},
		{"primary first", "The ConfigMap ConfigMap/shop/checkout-config changed [E1].\nPoints to: Node/node-3", []string{"Node/node-3", "ConfigMap/shop/checkout-config"}, 0, false, ""},
		{"invented resource stripped", "Cause [E1].\nPoints to: Secret/kube-system/admin-token", nil, 1, false, "Points to: " + RemovedResource},
		{"invented node stripped", "Points to: Node/evil-node [E1]\nNode/node-3 is fine", []string{"Node/node-3"}, 1, false, RemovedResource},
		{"mostly invented refused", "Points to: Deployment/prod/payments\nAlso Pod/prod/db-0 and Node/attacker", nil, 3, true, ""},
		{"upper-case namespace still checked", "Points to: Deployment/PROD/payments [E1]\nNode/node-3", []string{"Node/node-3"}, 1, false, RemovedResource},
		{"paths and ratios are not resources", "about 3/4/5 of the pods; see apps/v1/deployments [E1]\nPoints to: Node/node-3", []string{"Node/node-3"}, 0, false, "apps/v1/deployments"},
		{"pseudonym-looking token unknown", "Points to: Deployment/ns-7/name-42 [E1]", nil, 1, false, RemovedResource},
		{"namespace-first spelling stripped", "Cause [E1].\nPoints to: prod/Deployment/payments", nil, 1, false, "Points to: " + RemovedResource},
		{"kind namespace/name spelling stripped", "Cause [E1].\nPoints to: Deployment prod/payments", nil, 1, false, "Points to: " + RemovedResource},
		{"namespace with a dash, namespace first", "Cause [E1].\nPoints to: kube-system/Secret/admin-token", nil, 1, false, "Points to: " + RemovedResource},
		{"namespace-first spelling known", "Cause [E1].\nPoints to: shop/Deployment/checkout", []string{"Deployment/shop/checkout"}, 0, false, "Points to: shop/Deployment/checkout"},
		{"kind namespace/name spelling known", "The ConfigMap changed [E1].\nPoints to: ConfigMap shop/checkout-config", []string{"ConfigMap/shop/checkout-config"}, 0, false, "Points to: ConfigMap shop/checkout-config"},
		{"every spelling of invented resources refused", "Points to: prod/Deployment/payments\nAlso Pod prod/db-0 and Deployment/prod/api", nil, 3, true, ""},
		{"prose with a ratio is not a resource", "Pods 3/5 ready; the Pod restarted 4/5 times [E1]\nPoints to: Node/node-3", []string{"Node/node-3"}, 0, false, "Pods 3/5 ready; the Pod restarted 4/5 times"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := Validate(tc.raw, whyDownPrompt())
			if tc.refused {
				if a.Status != StatusRefused || a.Pointers != nil {
					t.Fatalf("not refused: %+v", a)
				}
				return
			}
			if a.Status != StatusAnswered {
				t.Fatalf("refused: %s", a.Reason)
			}
			var got []string
			for _, p := range a.Pointers {
				got = append(got, resourceName(p))
			}
			if strings.Join(got, ",") != strings.Join(tc.pointers, ",") || a.UnknownResources != tc.unknown {
				t.Fatalf("pointers %v unknown %d, want %v %d (lines %q)", got, a.UnknownResources, tc.pointers, tc.unknown, a.Lines)
			}
			if tc.lineContains != "" && !strings.Contains(strings.Join(a.Lines, "\n"), tc.lineContains) {
				t.Fatalf("lines %q lack %q", a.Lines, tc.lineContains)
			}
		})
	}
	// A resource written as the data writes it ("Kind namespace/name") that
	// is in the data sent, but not among the resources an answer may point
	// to, stays as written and is not a pointer.
	p0 := whyDownPrompt()
	p0.User = "first failure signal of Deployment shop/checkout (on Pod shop/checkout-7d9-00001)"
	a := Validate("The Pod shop/checkout-7d9-00001 failed first [E1].\nPoints to: Deployment shop/checkout", p0)
	if a.Status != StatusAnswered || a.UnknownResources != 0 || len(a.Pointers) != 1 || resourceName(a.Pointers[0]) != "Deployment/shop/checkout" || !strings.Contains(a.Lines[0], "Pod shop/checkout-7d9-00001") {
		t.Fatalf("resource of the data: %+v", a)
	}
	// Questions that do not point keep resource-like text untouched.
	q, _ := Lookup("finding/explain")
	p := whyDownPrompt()
	p.Question = q
	if a := Validate("Points to: Secret/kube-system/admin-token", p); a.Pointers != nil || a.UnknownResources != 0 {
		t.Fatalf("finding/explain was pointer-checked: %+v", a)
	}
}
