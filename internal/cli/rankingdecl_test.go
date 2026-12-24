package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/config"
)

// The flag and the config file declare the same key file whatever the
// spelling of its path; different files, or a file and off, conflict.
func TestResolveRankingDeclComparesCleanPaths(t *testing.T) {
	abs, err := filepath.Abs("k8g.key")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, flag, file string
		wantPath         string
		wantOff          bool
		conflict         bool
	}{
		{name: "same path", flag: "/etc/k8g.key", file: "/etc/k8g.key", wantPath: "/etc/k8g.key"},
		{name: "doubled slash in the flag", flag: "/etc//k8g.key", file: "/etc/k8g.key", wantPath: "/etc/k8g.key"},
		{name: "doubled slash in the file", flag: "/etc/k8g.key", file: "/etc//k8g.key", wantPath: "/etc/k8g.key"},
		{name: "dot segments in the file", flag: "/etc/k8g.key", file: "/etc/./x/../k8g.key", wantPath: "/etc/k8g.key"},
		{name: "relative flag", flag: "k8g.key", file: abs, wantPath: abs},
		{name: "file only", file: "/etc//k8g.key", wantPath: "/etc/k8g.key"},
		{name: "flag only", flag: "/etc/k8g.key", wantPath: "/etc/k8g.key"},
		{name: "off in both", flag: "off", file: "off", wantOff: true},
		{name: "different files", flag: "/etc/k8g.key", file: "/etc/other.key", conflict: true},
		{name: "file and off", flag: "off", file: "/etc/k8g.key", conflict: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{Source: "k8g.json"}
			if tc.file != "" {
				cfg.Ranking = &config.Ranking{EventKey: tc.file}
			}
			d, err := resolveRankingDecl(tc.flag, tc.flag != "", cfg)
			if tc.conflict {
				if err == nil || !strings.Contains(err.Error(), "conflicts with ranking.eventKey") {
					t.Fatalf("want a conflict, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if d.keyPath != tc.wantPath || d.keyOff != tc.wantOff {
				t.Fatalf("got path %q off %v, want %q %v", d.keyPath, d.keyOff, tc.wantPath, tc.wantOff)
			}
		})
	}
}
