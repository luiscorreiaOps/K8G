package cli

import (
	"io"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/actionplan"
)

// TestEveryPlanOperationHasAPlanCommand: the CLI drafts every operation a
// plan may carry, so the console, the operator and the CLI stay in step
// (see the operator's TestEveryPlanOperationReachesTheOperator).
func TestEveryPlanOperationHasAPlanCommand(t *testing.T) {
	plan, _, err := New(io.Discard, io.Discard).Find([]string{"plan"})
	if err != nil {
		t.Fatal(err)
	}
	commands := map[string]bool{}
	for _, c := range plan.Commands() {
		commands[c.Name()] = true
	}
	for _, op := range actionplan.Operations() {
		name := op
		if op == "scale-up" {
			name = "scale"
		}
		if !commands[name] {
			t.Errorf("no 'k8g plan %s' drafts the %q operation", name, op)
		}
	}
}
