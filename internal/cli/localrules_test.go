package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/localrules"
	"github.com/luiscorreiaOps/K8G/internal/tui"
	"sigs.k8s.io/yaml"
)

// rulesGateFixture writes a rules file with a precise rule and a loose one
// that fires on a healthy cluster, and saved positive and healthy bundles.
func rulesGateFixture(t *testing.T) (file string, positive, healthy []string) {
	t.Helper()
	dir := t.TempDir()
	now := time.Now().UTC()
	rule := func(id, phase, waiting string) localrules.Rule {
		when := []localrules.Condition{{Field: "phase", Op: localrules.OpEq, Value: &phase}}
		if waiting != "" {
			when = append(when, localrules.Condition{Field: "containers[].waiting", Op: localrules.OpIn, Values: []string{waiting}})
		}
		return localrules.Rule{
			ID: id, Description: "Pods waiting on configuration", Severity: "warning",
			Created: now.Add(-time.Hour).Format(time.RFC3339), Expires: now.Add(30 * 24 * time.Hour).Format(time.RFC3339),
			Match: localrules.Match{Kind: "Pod"}, When: when, Explanation: "The release job did not render the configuration.",
		}
	}
	raw, err := json.Marshal(localrules.File{SchemaVersion: localrules.SchemaVersion, Rules: []localrules.Rule{
		rule("local.config-pending", "Pending", "CreateContainerConfigError"),
		rule("local.any-pending", "Pending", ""),
	}})
	if err != nil {
		t.Fatal(err)
	}
	file = filepath.Join(dir, "rules.json")
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	save := func(name string, pods ...domain.Observation) string {
		b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "c", ClusterIdentity: "endpoint-and-CA-sha256", Namespace: "*", CollectedAt: now,
			Coverage: []domain.Coverage{{Resource: "pods", Namespace: "*", Status: "complete"}}}
		for _, o := range pods {
			o.Ref = domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Pod", Namespace: "shop", Name: o.Ref.Name, UID: "uid-" + o.Ref.Name}
			b.Evidence = append(b.Evidence, evidence.New(o, now))
		}
		path := filepath.Join(dir, name)
		if err := evidence.Save(path, b); err != nil {
			t.Fatal(err)
		}
		return path
	}
	broken := func(name string) domain.Observation {
		return domain.Observation{Ref: domain.ResourceRef{Name: name}, Phase: "Pending", Containers: []domain.Container{{Name: "app", Waiting: "CreateContainerConfigError"}}}
	}
	positive = []string{save("broken-1.json", broken("a")), save("broken-2.json", broken("b"))}
	// A healthy cluster where a Pod is briefly Pending while it schedules.
	healthy = []string{save("ok-1.json", domain.Observation{Ref: domain.ResourceRef{Name: "web"}, Phase: "Running"}, domain.Observation{Ref: domain.ResourceRef{Name: "new"}, Phase: "Pending"})}
	return file, positive, healthy
}

func runRulesCheck(t *testing.T, output string, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	cmd := rulesCommand(&out, &output)
	cmd.SetArgs(append([]string{"check"}, args...))
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	err := cmd.Execute()
	return out.String(), err
}

func exitCode(err error) int {
	var e *ExitError
	if errors.As(err, &e) {
		return e.Code
	}
	if err != nil {
		return -1
	}
	return 0
}

// TestRulesCheckTableIsTintedAndFailsWithExit3: the STATUS cells are single
// tokens the terminal tint colors, the reason has its own column, and a
// gate that ran and found failing rules exits 3 like doctor and compare.
func TestRulesCheckTableIsTintedAndFailsWithExit3(t *testing.T) {
	file, positive, healthy := rulesGateFixture(t)
	args := []string{"--file", file, "--positive", positive[0], "--positive", positive[1], "--healthy", healthy[0]}
	out, err := runRulesCheck(t, "table", args...)
	if code := exitCode(err); code != 3 {
		t.Fatalf("exit %d (%v), want 3\n%s", code, err, out)
	}
	if !strings.Contains(err.Error(), "1 of 2 rule(s) did not pass the replay gate") {
		t.Fatalf("error %q", err)
	}
	lines := strings.Split(out, "\n")
	if fields := strings.Fields(lines[0]); strings.Join(fields, " ") != "RULE POSITIVE HEALTHY FINDINGS STATUS REASON" {
		t.Fatalf("header %q", lines[0])
	}
	// Passing rules are listed first, as doctor lists working checks.
	if f := strings.Fields(lines[2]); f[0] != "local.any-pending" || f[2] != "1/1" || f[4] != "fail" || !strings.Contains(lines[2], "fires in a healthy bundle (false alarm)") {
		t.Fatalf("failing row %q", lines[2])
	}
	if f := strings.Fields(lines[1]); len(f) != 6 || f[0] != "local.config-pending" || f[4] != "ok" || f[5] != "-" {
		t.Fatalf("passing row %q", lines[1])
	}
	if !strings.Contains(out, "\nRules ") || !strings.Contains(out, "1 of 2 rule(s) passed; each must fire in at least 2 of 2 positive bundle(s) and in none of 1 healthy bundle(s)") {
		t.Fatalf("summary:\n%s", out)
	}
	c := tui.Caps{Color: true}
	tinted := tui.Tint(out, c)
	if !strings.Contains(tinted, c.Paint(tui.OK, "ok")) || !strings.Contains(tinted, c.Paint(tui.Critical, "fail")) {
		t.Fatalf("STATUS cells are not colored:\n%q", tinted)
	}
}

func TestRulesCheckStructuredOutput(t *testing.T) {
	file, positive, healthy := rulesGateFixture(t)
	args := []string{"--file", file, "--positive", positive[0], "--positive", positive[1], "--healthy", healthy[0]}
	for _, format := range []string{"json", "yaml"} {
		out, err := runRulesCheck(t, format, args...)
		if code := exitCode(err); code != 3 {
			t.Fatalf("%s: exit %d (%v)", format, code, err)
		}
		raw := []byte(out)
		if format == "yaml" {
			if raw, err = yaml.YAMLToJSON(raw); err != nil {
				t.Fatalf("yaml: %v\n%s", err, out)
			}
		}
		var g localrules.Gate
		if err := json.Unmarshal(raw, &g); err != nil {
			t.Fatalf("%s: %v\n%s", format, err, out)
		}
		if g.Passed || len(g.Rules) != 2 || !g.Rules[0].Passed || g.Rules[1].Passed || g.Rules[1].HealthyBundles != 1 {
			t.Fatalf("%s: %+v", format, g)
		}
	}
}

// TestRulesCheckNeedsHealthyEvidence: without a healthy bundle nothing shows
// the rules raise no false alarm, so the gate fails.
func TestRulesCheckNeedsHealthyEvidence(t *testing.T) {
	file, positive, _ := rulesGateFixture(t)
	out, err := runRulesCheck(t, "table", "--file", file, "--positive", positive[0], "--positive", positive[1])
	if code := exitCode(err); code != 3 || !strings.Contains(out, "no healthy bundle") {
		t.Fatalf("exit %d (%v)\n%s", code, err, out)
	}
}
