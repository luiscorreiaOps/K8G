package operator

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/actionplan"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	engine "github.com/luiscorreiaOps/K8G/internal/operator/v1alpha1"
	"sigs.k8s.io/yaml"
)

// TestEveryPlanOperationReachesTheOperator: an operation added to
// actionplan must be draftable from a RemediationPlan and accepted by the
// CRD's enum and the plan schema. bump-cpu-limit once existed in the CLI
// and the schema while the operator refused it as unsupported and the API
// server refused it at admission.
func TestEveryPlanOperationReachesTheOperator(t *testing.T) {
	want := actionplan.Operations()
	r := &RemediationPlanReconciler{}
	for _, op := range want {
		spec := engine.RemediationPlanSpec{Operation: op, Target: engine.ResourceTarget{Kind: "Deployment", Name: "x"}}
		if op == "raise-hpa-max" {
			spec.Target.Kind = "HorizontalPodAutoscaler"
		}
		if _, err := r.draft(domain.Bundle{}, spec, time.Now()); err != nil && strings.Contains(err.Error(), "unsupported operation") {
			t.Errorf("the operator cannot draft %q", op)
		}
	}

	raw, err := os.ReadFile("../../charts/k8g/crds/remediationplans.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var crd struct {
		Spec struct {
			Versions []struct {
				Schema struct {
					OpenAPIV3Schema struct {
						Properties struct {
							Spec struct {
								Properties struct {
									Operation struct {
										Enum []string `json:"enum"`
									} `json:"operation"`
								} `json:"properties"`
							} `json:"spec"`
						} `json:"properties"`
					} `json:"openAPIV3Schema"`
				} `json:"schema"`
			} `json:"versions"`
		} `json:"spec"`
	}
	if err := yaml.Unmarshal(raw, &crd); err != nil || len(crd.Spec.Versions) == 0 {
		t.Fatalf("read the RemediationPlan CRD: %v", err)
	}
	for _, v := range crd.Spec.Versions {
		if got := v.Schema.OpenAPIV3Schema.Properties.Spec.Properties.Operation.Enum; !sameSet(got, want) {
			t.Errorf("the CRD's operation enum %v is not %v", got, want)
		}
	}

	raw, err = os.ReadFile("../../schemas/plan.v1alpha1.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Properties struct {
			Operation struct {
				Enum []string `json:"enum"`
			} `json:"operation"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	if got := schema.Properties.Operation.Enum; !sameSet(got, want) {
		t.Errorf("the plan schema's operation enum %v is not %v", got, want)
	}
}

func sameSet(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}
