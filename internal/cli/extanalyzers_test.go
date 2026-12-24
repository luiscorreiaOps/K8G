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
	"time"

	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/extanalyzer"
	"k8s.io/client-go/dynamic"
)

// execAnalyzerDir returns a fresh 0700 directory where exec analyzers may
// live (it passes extanalyzer.CheckExecDir): t.TempDir when it does, else
// one under the runtime, cache or home directory. It skips the test when
// there is no such place.
func execAnalyzerDir(t *testing.T) string {
	t.Helper()
	bases := []string{t.TempDir()}
	if d := os.Getenv("XDG_RUNTIME_DIR"); d != "" {
		bases = append(bases, d)
	}
	if d, err := os.UserCacheDir(); err == nil {
		bases = append(bases, d)
	}
	if d, err := os.UserHomeDir(); err == nil {
		bases = append(bases, d)
	}
	for _, base := range bases {
		base, err := filepath.EvalSymlinks(base)
		if err != nil || extanalyzer.CheckExecDir(base) != nil {
			continue
		}
		dir, err := os.MkdirTemp(base, "k8g-cli-test-")
		if err != nil {
			continue
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		return dir
	}
	t.Skip("no directory whose ancestors are all owned by this user or root and not group- or world-writable")
	return ""
}

// ownerAnalyzer is an exec analyzer that flags the replay fixture's
// Deployment "checkout".
func ownerAnalyzer(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(execAnalyzerDir(t), "bin")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "owner")
	body := `#!/bin/sh
if [ "$1" = describe ]; then
  echo '{"protocolVersions":["v1alpha1"],"version":"2.0.0","kinds":[{"group":"apps","kind":"Deployment"}],"labelKeys":["owner"]}'
  exit 0
fi
cat >/dev/null
echo '{"status":"STATUS_OK","findings":[{"ruleId":"deployment-missing-owner","severity":"SEVERITY_WARNING","resource":{"kind":"Deployment","namespace":"demo","name":"checkout"},"explanation":"Deployment has no owner label."},{"ruleId":"ghost","severity":"SEVERITY_CRITICAL","resource":{"kind":"Deployment","namespace":"demo","name":"ghost"},"explanation":"fabricated"}]}'
`
	if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func extFindingsOf(r domain.Report) []domain.Finding {
	var out []domain.Finding
	for _, f := range r.Findings {
		if strings.HasPrefix(f.Analyzer, "ext.") {
			out = append(out, f)
		}
	}
	return out
}

func TestReplayWithExternalAnalyzer(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"replay", "--file", "../../testdata/replay.json", "--external-analyzer-exec", "acme=" + ownerAnalyzer(t), "-o", "json"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	var r domain.Report
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	got := extFindingsOf(r)
	if len(got) != 1 || got[0].Analyzer != "ext.acme.deployment-missing-owner" || got[0].AnalyzerVersion != "2.0.0" || got[0].Resource.Name != "checkout" || r.Status != "complete" {
		t.Fatalf("findings %+v status %s", got, r.Status)
	}
	if !strings.Contains(strings.Join(r.Limitations, " "), "1 resource not in the request") {
		t.Fatalf("fabricated finding not reported: %v", r.Limitations)
	}

	// investigate keeps the external finding in the report but never
	// lets it drive the runbook.
	out.Reset()
	code = Execute(context.Background(), []string{"investigate", "deployment/checkout", "--file", "../../testdata/replay.json", "--external-analyzer-exec", "acme=" + ownerAnalyzer(t), "--max-steps", "2", "-o", "json"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	r = domain.Report{}
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if len(extFindingsOf(r)) != 1 || r.Investigation == nil || strings.HasPrefix(r.Investigation.RunbookMatchTrigger, "ext.") {
		t.Fatalf("investigate: %+v", r.Investigation)
	}
}

func TestExternalAnalyzerFlagErrors(t *testing.T) {
	for _, args := range [][]string{
		{"--external-analyzer-exec", "acme=relative/path"},
		{"--external-analyzer", "acme=analyzer.example.com:443"},
		{"--external-analyzer", "Bad Name=unix:///a.sock"},
		{"--external-analyzer-concurrency", "0"},
		{"--external-analyzer", "a=unix:///a.sock", "--external-analyzer-timeout", "0s"},
		{"--external-analyzer-ca", "ca.pem"},
		{"--external-analyzer", "a=unix:///a.sock", "--external-analyzer-uid", "b=65540"},
		{"--external-analyzer", "a=unix:///a.sock", "--external-analyzer-uid", "a=65540", "--external-analyzer-uid", "a=65541"},
		{"--external-analyzer", "a=unix:///a.sock", "--external-analyzer-uid", "a=-1"},
		{"--external-analyzer", "a=unix:///a.sock", "--external-analyzer-uid", "a"},
		{"--external-analyzer", "a=127.0.0.1:9000", "--external-analyzer-uid", "a=65540"},
		{"--external-analyzer-exec", "a=/bin/true", "--external-analyzer-uid", "a=0"},
	} {
		var out, errOut bytes.Buffer
		code := Execute(context.Background(), append([]string{"replay", "--file", "../../testdata/replay.json"}, args...), &out, &errOut)
		if code != 2 {
			t.Errorf("%v: exit %d, want 2 (%s)", args, code, errOut.String())
		}
	}
}

func TestWatchRunsExternalAnalyzers(t *testing.T) {
	b, err := evidence.Load("../../testdata/replay.json")
	if err != nil {
		t.Fatal(err)
	}
	collect := func(context.Context) (domain.Bundle, error) { return b, nil }
	connect := func() (dynamic.Interface, error) { return nil, nil }
	cfg := config.Default()
	output, failOn := "json", "none"
	requireComplete, allNamespaces := false, false
	var out bytes.Buffer
	cmd := watchCommand(&out, &cfg, &output, &requireComplete, &failOn, &allNamespaces, collect, connect)
	cmd.SetArgs([]string{"--samples", "2", "--interval", "1s", "--external-analyzer-exec", "acme=" + ownerAnalyzer(t)})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd.SetContext(ctx)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(&out)
	samples := 0
	for dec.More() {
		var s struct {
			Report domain.Report `json:"report"`
		}
		if err := dec.Decode(&s); err != nil {
			t.Fatal(err)
		}
		samples++
		if len(extFindingsOf(s.Report)) != 1 {
			t.Fatalf("sample %d lacks the external finding", samples)
		}
		found := false
		for _, inc := range s.Report.Incidents {
			for _, rule := range inc.Rules {
				found = found || rule == "ext.acme.deployment-missing-owner"
			}
		}
		if !found {
			t.Fatalf("external finding not grouped into an incident: %+v", s.Report.Incidents)
		}
	}
	if samples != 2 {
		t.Fatalf("got %d samples", samples)
	}
}
