package remediation

import (
	"encoding/json"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// TestExecutionRecordMatchesItsSchema keeps schemas/lab-execution in step
// with Result: the schema refuses unknown fields, so a field added to the
// record without the schema breaks every consumer that validates it.
func TestExecutionRecordMatchesItsSchema(t *testing.T) {
	raw, err := os.ReadFile("../../schemas/lab-execution.v1alpha1.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	var missing []string
	rt := reflect.TypeFor[Result]()
	for i := range rt.NumField() {
		name, _, _ := strings.Cut(rt.Field(i).Tag.Get("json"), ",")
		if name == "" || name == "-" {
			continue
		}
		if _, ok := schema.Properties[name]; !ok {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Fatalf("schemas/lab-execution.v1alpha1.json lacks fields the execution record writes: %v", missing)
	}
}
