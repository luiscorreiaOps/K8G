package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestPlanSuggestAndNewOperationArguments(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := Execute(context.Background(), []string{"plan", "suggest", "--file", "../../testdata/replay.json", "-o", "json"}, &out, &errOut); code != 0 {
		t.Fatal(code, errOut.String())
	}
	var suggestions []map[string]any
	if err := json.Unmarshal(out.Bytes(), &suggestions); err != nil || suggestions == nil {
		t.Fatal("suggest must print a JSON array", err, out.String())
	}
	out.Reset()
	if code := Execute(context.Background(), []string{"plan", "suggest", "--file", "../../testdata/replay.json"}, &out, &errOut); code != 0 || out.Len() == 0 {
		t.Fatal(code, errOut.String())
	}
	for _, args := range [][]string{
		{"plan", "raise-hpa-max", "deployment/checkout", "--file", "../../testdata/replay.json"},
		{"plan", "bump-memory-request", "deployment/checkout", "--file", "../../testdata/replay.json"},
	} {
		if code := Execute(context.Background(), args, &out, &errOut); code != 2 {
			t.Fatalf("%s: code=%d, want 2", strings.Join(args, " "), code)
		}
	}
	// The replay fixture is older than a plan's five-minute source window.
	if code := Execute(context.Background(), []string{"plan", "raise-hpa-max", "hpa/web", "--file", "../../testdata/replay.json"}, &out, &errOut); code != 3 {
		t.Fatalf("stale source: code=%d, want 3", code)
	}
}
