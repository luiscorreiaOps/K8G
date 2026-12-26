//go:build unix

package extanalyzer

import (
	"context"
	"testing"
)

// Probe describes each analyzer without sending evidence, reports why one
// fails, and flags capabilities only the learned analyzer may use.
func TestProbe(t *testing.T) {
	ok := script(t, "exit 1")
	routines := writeScript(t, "#!/bin/sh\necho '{\"protocolVersions\":[\"v1alpha1\"],\"name\":\"t\",\"version\":\"2.0.0\",\"kinds\":[{\"group\":\"\",\"kind\":\"Pod\"}],\"capabilities\":[\"routines\"]}'\n")
	broken := writeScript(t, "#!/bin/sh\necho not-json\n")
	r, err := New([]Spec{execSpec("good", ok), execSpec("other", routines), execSpec("broken", broken)}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	got := r.Probe(context.Background())
	if len(got) != 3 || got[0].Name != "good" || got[1].Name != "other" || got[2].Name != "broken" {
		t.Fatalf("order: %+v", got)
	}
	if got[0].Err != nil || got[0].Version != "0.0.1" || got[0].Kinds != 1 {
		t.Fatalf("good: %+v", got[0])
	}
	if got[1].Err != nil || len(got[1].Ignored) != 1 || got[1].Ignored[0] != CapabilityRoutines || len(got[1].Capabilities) != 0 {
		t.Fatalf("routines from a non-learned analyzer must be ignored: %+v", got[1])
	}
	if got[2].Err == nil || got[2].Reason == "" {
		t.Fatalf("broken: %+v", got[2])
	}
	var nilRunner *Runner
	if nilRunner.Probe(context.Background()) != nil {
		t.Fatal("a nil runner probes nothing")
	}
}
