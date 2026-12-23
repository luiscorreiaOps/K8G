package metrics

import (
	"encoding/json"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// TestDashboardUsesOnlyServedMetrics fails when the shipped Grafana
// dashboard queries a k8g_ metric that Render does not serve, so the
// dashboard and the exporter cannot drift apart.
func TestDashboardUsesOnlyServedMetrics(t *testing.T) {
	raw, err := os.ReadFile("../../charts/k8g/dashboards/k8g-overview.json")
	if err != nil {
		t.Fatal(err)
	}
	var dash struct {
		UID           string `json:"uid"`
		SchemaVersion int    `json:"schemaVersion"`
		Panels        []struct {
			Type        string `json:"type"`
			Title       string `json:"title"`
			Description string `json:"description"`
			Targets     []struct {
				Expr string `json:"expr"`
			} `json:"targets"`
			Options struct {
				Content string `json:"content"`
			} `json:"options"`
		} `json:"panels"`
	}
	if err := json.Unmarshal(raw, &dash); err != nil {
		t.Fatal(err)
	}
	r := domain.Report{Status: "complete", Findings: []domain.Finding{{Severity: "warning", Analyzer: "pod.crash-loop"}}}
	served := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^# TYPE (k8g_\w+) `).FindAllStringSubmatch(Render(r, Scan{At: time.Now(), Version: "x"}), -1) {
		served[m[1]] = true
	}
	used := map[string]bool{}
	about := false
	for _, p := range dash.Panels {
		if p.Type == "text" && strings.Contains(p.Options.Content, "github.com/luiscorreiaOps/K8G") {
			about = true
		}
		if len(p.Targets) > 0 && p.Description == "" {
			t.Errorf("panel %q has no description", p.Title)
		}
		for _, tg := range p.Targets {
			for _, name := range regexp.MustCompile(`k8g_\w+`).FindAllString(tg.Expr, -1) {
				used[name] = true
			}
		}
	}
	var missing []string
	for name := range used {
		if !served[name] {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Fatalf("dashboard queries metrics the exporter does not serve: %v", missing)
	}
	if len(used) < 8 {
		t.Fatalf("dashboard uses only %d K8G metrics", len(used))
	}
	if dash.UID != "sre-k8g" || dash.SchemaVersion < 39 {
		t.Fatalf("uid %q schemaVersion %d", dash.UID, dash.SchemaVersion)
	}
	if !about {
		t.Fatal("dashboard lacks an About panel linking the repository")
	}
}
