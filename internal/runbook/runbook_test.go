package runbook

import (
	"strings"
	"testing"
)

func TestBuiltins(t *testing.T) {
	list, err := Decode(builtins)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, p := range list {
		for _, trigger := range p.Triggers {
			got, ok := Lookup(trigger)
			if !ok || got.ID != p.ID {
				t.Fatal(trigger)
			}
			count++
		}
	}
	if count != 8 {
		t.Fatal(count)
	}
	if _, ok := Lookup("delete-everything"); ok {
		t.Fatal("unknown trigger accepted")
	}
}
func TestRejectUnsafeProcedures(t *testing.T) {
	valid := `[{"id":"safe","version":"1","triggers":["pod.image-pull"],"steps":["inspect-related-events","inspect-workload-status"]}]`
	cases := []string{
		`null`, `[]`, valid + `{}`, strings.Repeat(" ", 65537),
		strings.Replace(valid, `"version":"1"`, `"version":"2"`, 1),
		strings.Replace(valid, `"id":"safe"`, `"id":"safe","id":"evil"`, 1),
		strings.Replace(valid, `"id":"safe"`, `"id":"../escape"`, 1),
		strings.Replace(valid, `"id":"safe"`, `"id":"safe","shell":"rm"`, 1),
		strings.Replace(valid, `pod.image-pull`, `unknown`, 1),
		strings.Replace(valid, `inspect-workload-status`, `delete-pod`, 1),
		strings.Replace(valid, `inspect-workload-status`, `inspect-related-events`, 1),
		valid[:len(valid)-1] + `,` + strings.Replace(valid[1:], `"safe"`, `"other"`, 1),
	}
	for i, raw := range cases {
		if _, err := Decode([]byte(raw)); err == nil {
			t.Fatalf("unsafe case %d accepted", i)
		}
	}
}
