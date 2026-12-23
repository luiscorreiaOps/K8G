package cli

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

var updateRecentChangesGolden = flag.Bool("update-recent-changes-golden", false, "Rewrite testdata/recent-changes goldens")

const recentChangesFixture = "../../testdata/bundle-recent-changes.json"

// TestInvestigateRecentChangesGolden replays a rollout that preceded a
// crash loop and compares investigate's text and JSON output with goldens.
func TestInvestigateRecentChangesGolden(t *testing.T) {
	for _, tc := range []struct {
		golden string
		args   []string
	}{
		{"investigate.json", []string{"investigate", "deployment/checkout", "--file", recentChangesFixture, "--max-steps", "2", "-o", "json"}},
		{"investigate.txt", []string{"investigate", "pod/checkout-7d9-new", "--file", recentChangesFixture}},
	} {
		t.Run(tc.golden, func(t *testing.T) {
			got, stderr, code := runCLI(t, tc.args...)
			if code != 0 {
				t.Fatalf("exit %d: %s", code, stderr)
			}
			path := filepath.Join("testdata", "recent-changes", tc.golden)
			if *updateRecentChangesGolden {
				if err := os.WriteFile(path, []byte(got), 0644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Fatalf("output differs from %s; review and use -update-recent-changes-golden", tc.golden)
			}
		})
	}
}

func TestInvestigateChangesWindow(t *testing.T) {
	out, stderr, code := runCLI(t, "investigate", "deployment/checkout", "--file", recentChangesFixture, "--changes-window", "1m", "-o", "json")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	var r domain.Report
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatal(err)
	}
	rc := r.Investigation.RecentChanges
	if rc == nil || rc.Window != "1m0s" || len(rc.Changes) != 2 {
		t.Fatalf("a 1m window keeps only the rollout 20s before the failure, got %+v", rc)
	}
	for _, c := range rc.Changes {
		if c.Resource.Kind == "HorizontalPodAutoscaler" {
			t.Fatal("the rescale 12m20s before the failure is outside a 1m window")
		}
	}
	for _, window := range []string{"30s", "25h"} {
		_, stderr, code := runCLI(t, "investigate", "deployment/checkout", "--file", recentChangesFixture, "--changes-window", window)
		if code != 2 || !strings.Contains(stderr, "--changes-window") {
			t.Fatalf("window %s: exit %d: %s", window, code, stderr)
		}
	}
	// Without timestamped failure signals the view is omitted.
	out, _, code = runCLI(t, "investigate", "deployment/checkout", "--file", replayFixture, "-o", "json")
	if code != 0 || strings.Contains(out, "recentChanges") {
		t.Fatalf("replay fixture has no timestamps; exit %d", code)
	}
}
