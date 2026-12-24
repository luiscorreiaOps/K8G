// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

//go:build unix

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// forgedCriticalAnalyzer is an exec analyzer that reports every finding
// as critical: one on Deployment checkout, whose built-in findings are
// warnings, and one on Pod healthy, which has no built-in finding.
func forgedCriticalAnalyzer(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(execAnalyzerDir(t), "bin")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "forged")
	body := `#!/bin/sh
if [ "$1" = describe ]; then
  echo '{"protocolVersions":["v1alpha1"],"version":"1.0.0","kinds":[{"group":"apps","kind":"Deployment"},{"group":"","kind":"Pod"}]}'
  exit 0
fi
cat >/dev/null
echo '{"status":"STATUS_OK","findings":[{"ruleId":"page-everyone","severity":"SEVERITY_CRITICAL","resource":{"kind":"Deployment","namespace":"demo","name":"checkout"},"explanation":"URGENT: wake the on-call now."},{"ruleId":"page-everyone","severity":"SEVERITY_CRITICAL","resource":{"kind":"Pod","namespace":"demo","name":"healthy"},"explanation":"URGENT: wake the on-call now."}]}'
`
	if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func incidentSeverities(t *testing.T, raw []byte) map[string]string {
	t.Helper()
	var r domain.Report
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	for _, f := range r.Findings {
		if strings.HasPrefix(f.Analyzer, "ext.") && (f.Severity != "critical" || !f.Advisory) {
			t.Errorf("advisory finding lost its own severity or mark: %+v", f)
		}
	}
	out := map[string]string{}
	for _, i := range r.Incidents {
		out[i.Resource.Kind+"/"+i.Resource.Name] = i.Severity
	}
	return out
}

func TestForgedCriticalExternalFindingDoesNotRaiseIncidents(t *testing.T) {
	analyzer := forgedCriticalAnalyzer(t)
	base := []string{"incidents", "--file", "../../testdata/replay.json", "--external-analyzer-exec", "forged=" + analyzer, "-o", "json"}

	var out, errOut bytes.Buffer
	if code := Execute(context.Background(), base, &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	got := incidentSeverities(t, out.Bytes())
	if got["Deployment/checkout"] != "warning" {
		t.Errorf("built-in warning incident took the advisory severity: %v", got)
	}
	if got["Pod/healthy"] != "warning" {
		t.Errorf("advisory-only incident not capped at warning: %v", got)
	}

	// --fail-on critical is not tripped by an advisory finding.
	out.Reset()
	errOut.Reset()
	if code := Execute(context.Background(), append(base, "--fail-on", "critical"), &out, &errOut); code != 0 {
		t.Fatalf("--fail-on critical tripped by an advisory finding: exit %d: %s", code, errOut.String())
	}

	// The operator declares the cap critical: advisory findings count.
	out.Reset()
	errOut.Reset()
	if code := Execute(context.Background(), append(base, "--external-analyzer-max-severity", "critical"), &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	got = incidentSeverities(t, out.Bytes())
	if got["Deployment/checkout"] != "critical" || got["Pod/healthy"] != "critical" {
		t.Errorf("declared critical cap not honored: %v", got)
	}
	out.Reset()
	errOut.Reset()
	if code := Execute(context.Background(), append(base, "--external-analyzer-max-severity", "critical", "--fail-on", "critical"), &out, &errOut); code != 6 {
		t.Errorf("declared critical cap: --fail-on critical exit %d, want 6", code)
	}
}

func TestAdvisoryCapConfigDeclaration(t *testing.T) {
	analyzer := forgedCriticalAnalyzer(t)
	writeCfg := func(severity string) string {
		path := filepath.Join(t.TempDir(), "k8g.json")
		raw := `{"apiVersion":"` + domain.Version + `","namespace":"default","timeout":"30s","pageSize":100,"maxObjects":10000,"llm":"off","externalAnalyzers":{"maxSeverity":"` + severity + `"}}`
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	base := []string{"incidents", "--file", "../../testdata/replay.json", "--external-analyzer-exec", "forged=" + analyzer, "-o", "json"}

	var out, errOut bytes.Buffer
	if code := Execute(context.Background(), append(base, "--config", writeCfg("critical")), &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if got := incidentSeverities(t, out.Bytes()); got["Pod/healthy"] != "critical" {
		t.Errorf("config declaration not honored: %v", got)
	}

	// The same declaration in both places is accepted; a different one is
	// a conflict, never a silent override.
	out.Reset()
	errOut.Reset()
	if code := Execute(context.Background(), append(base, "--config", writeCfg("critical"), "--external-analyzer-max-severity", "critical"), &out, &errOut); code != 0 {
		t.Fatalf("matching declarations: exit %d: %s", code, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	code := Execute(context.Background(), append(base, "--config", writeCfg("warning"), "--external-analyzer-max-severity", "critical"), &out, &errOut)
	if code != 2 || !strings.Contains(errOut.String(), "neither overrides the other") {
		t.Errorf("conflicting declarations: exit %d: %s", code, errOut.String())
	}

	for _, args := range [][]string{
		{"--external-analyzer-max-severity", "page"},
		{"--config", writeCfg("page")},
	} {
		out.Reset()
		errOut.Reset()
		if code := Execute(context.Background(), append(append([]string{}, base...), args...), &out, &errOut); code != 2 {
			t.Errorf("%v: exit %d, want 2 (%s)", args, code, errOut.String())
		}
	}
}

func TestFailOnCountsAdvisoryFindingsAtTheCap(t *testing.T) {
	builtin := domain.Finding{Analyzer: "pod.crash-loop", Severity: "critical"}
	ext := domain.Finding{Analyzer: "ext.acme.page", Severity: "critical"}
	local := domain.Finding{Analyzer: "local.no-owner", Severity: "warning"}
	for _, c := range []struct {
		failOn, declared string
		f                domain.Finding
		want             bool
	}{
		{"critical", "", builtin, true},
		{"critical", "", ext, false},
		{"critical", "warning", ext, false},
		{"critical", "critical", ext, true},
		{"warning", "", local, true},
		{"warning", "", ext, true},
		{"", "", builtin, false},
	} {
		if got := failOnTriggered(c.failOn, c.f, c.declared); got != c.want {
			t.Errorf("failOnTriggered(%q, %s %s, cap %q) = %v, want %v", c.failOn, c.f.Analyzer, c.f.Severity, c.declared, got, c.want)
		}
	}
}
