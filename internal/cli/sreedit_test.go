package cli

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/consolecfg"
	"github.com/luiscorreiaOps/K8G/internal/sre"
)

const sreEditable = `# Kept by hand: this comment stays.
apiVersion: k8g.sre/v1alpha1
slos:
  - name: api
    objective: 99.9
    window: 30d
    sli:
      ratio:
        good: sum(increase(ok[$window]))
        total: sum(increase(all[$window]))
slas:
  - name: gold
    party: customer-a
    service: shop
    owner: team-shop
    period: month
    timezone: UTC
    availability:
      - slos: [api]
        target: 99.5
`

// auditEntries reads the sre-audit.log next to file.
func auditEntries(t *testing.T, file string) []consolecfg.Entry {
	t.Helper()
	f, err := os.Open(filepath.Join(filepath.Dir(file), sreAuditLog))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []consolecfg.Entry
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e consolecfg.Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("audit line %q: %v", sc.Text(), err)
		}
		out = append(out, e)
	}
	return out
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestSLOSetUpdatesOneFieldAndLogsIt(t *testing.T) {
	file := writeSRE(t, sreEditable)
	out, stderr, code := runCLI(t, "slo", "set", "api", "--objective", "99.5", "--sre-file", file)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if !strings.Contains(out, "updated") || !strings.Contains(out, "objective") || !strings.Contains(out, sreAuditLog) {
		t.Fatalf("output:\n%s", out)
	}
	text := readFile(t, file)
	if !strings.Contains(text, "objective: 99.5\n") || !strings.Contains(text, "# Kept by hand: this comment stays.") {
		t.Fatalf("file:\n%s", text)
	}
	es := auditEntries(t, file)
	if len(es) != 1 || es[0].Event != "slo-update" || es[0].Target != "slo/api" || es[0].Via != "cli" || strings.Join(es[0].Changes, ",") != "objective" || es[0].Actor == "" || es[0].File != file {
		t.Fatalf("audit %+v", es)
	}
	if st, err := os.Stat(file); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", st.Mode(), err)
	}
}

func TestSLOSetDryRunWritesNothing(t *testing.T) {
	file := writeSRE(t, sreEditable)
	out, stderr, code := runCLI(t, "slo", "set", "api", "--window", "7d", "--dry-run", "--sre-file", file)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if !strings.Contains(out, "dry run") || !strings.Contains(out, "window: 7d") {
		t.Fatalf("output:\n%s", out)
	}
	if readFile(t, file) != sreEditable || len(auditEntries(t, file)) != 0 {
		t.Fatal("a dry run changed the file or the log")
	}
}

func TestSLOSetUnchangedLogsNothing(t *testing.T) {
	file := writeSRE(t, sreEditable)
	out, _, code := runCLI(t, "slo", "set", "api", "--objective", "99.9", "--sre-file", file)
	if code != 0 || !strings.Contains(out, "unchanged") || len(auditEntries(t, file)) != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

func TestSLOSetNewFromTemplate(t *testing.T) {
	file := filepath.Join(t.TempDir(), "new", "sre.yaml")
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	_, stderr, code := runCLI(t, "slo", "set", "web-availability", "--for", "shop/deployment/web", "--sli", "availability", "--objective", "99.5", "--sre-file", file)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	d, err := sre.ParseDeclarations([]byte(readFile(t, file)), file)
	if err != nil {
		t.Fatal(err)
	}
	s, ok := d.FindSLO("web-availability")
	if !ok || s.Subject == nil || s.Subject.String() != "shop/Deployment/web" || s.SLI.Ratio == nil || !strings.Contains(s.SLI.Ratio.Total, `deployment="web"`) {
		t.Fatalf("slo %+v", s)
	}
	if es := auditEntries(t, file); len(es) != 1 || es[0].Event != "slo-add" {
		t.Fatalf("audit %+v", es)
	}
}

func TestSLOSetNewNeedsAnObjective(t *testing.T) {
	file := writeSRE(t, sreEditable)
	_, stderr, code := runCLI(t, "slo", "set", "fresh", "--sli", "availability", "--for", "shop/deployment/web", "--sre-file", file)
	if code == 0 || !strings.Contains(stderr, "objective") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}

func TestSLORenameUpdatesSLAAndLogsBoth(t *testing.T) {
	file := writeSRE(t, sreEditable)
	out, stderr, code := runCLI(t, "slo", "set", "api", "--rename", "api-v2", "--sre-file", file)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if !strings.Contains(out, "gold") {
		t.Fatalf("output does not name the SLA renamed in:\n%s", out)
	}
	if text := readFile(t, file); !strings.Contains(text, "slos: [api-v2]") {
		t.Fatalf("file:\n%s", text)
	}
}

func TestSLORemoveOfAUsedSLOIsRefused(t *testing.T) {
	file := writeSRE(t, sreEditable)
	_, stderr, code := runCLI(t, "slo", "remove", "api", "--sre-file", file)
	if code == 0 || !strings.Contains(stderr, "gold") || readFile(t, file) != sreEditable {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if es := auditEntries(t, file); len(es) != 0 {
		t.Fatalf("a refused edit was logged: %+v", es)
	}
}

func TestSLARemoveThenSLORemove(t *testing.T) {
	file := writeSRE(t, sreEditable)
	for _, args := range [][]string{{"sla", "remove", "gold"}, {"slo", "remove", "api"}} {
		if _, stderr, code := runCLI(t, append(args, "--sre-file", file)...); code != 0 {
			t.Fatalf("%v: exit %d: %s", args, code, stderr)
		}
	}
	es := auditEntries(t, file)
	if len(es) != 2 || es[0].Event != "sla-remove" || es[1].Event != "slo-remove" {
		t.Fatalf("audit %+v", es)
	}
}

func TestSLASetBuildsAnAgreement(t *testing.T) {
	file := writeSRE(t, sreEditable)
	_, stderr, code := runCLI(t, "sla", "set", "silver", "--party", "customer-b", "--service", "shop", "--owner", "team-shop",
		"--availability", "api=99", "--timezone", "America/Sao_Paulo", "--sre-file", file)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	out, _, code := runCLI(t, "sla", "show", "silver", "--sre-file", file)
	if code != 0 || !strings.Contains(out, "name: silver") || !strings.Contains(out, "target: 99") || strings.Index(out, "name:") > strings.Index(out, "party:") {
		t.Fatalf("show:\n%s", out)
	}
	_, stderr, code = runCLI(t, "sla", "set", "silver", "--availability", "api=99.95", "--sre-file", file)
	if code == 0 || !strings.Contains(stderr, "stricter") {
		t.Fatalf("a target stricter than the SLO: exit %d %s", code, stderr)
	}
	_, stderr, code = runCLI(t, "sla", "set", "bronze", "--party", "x", "--service", "shop", "--owner", "y", "--availability", "ghost=99", "--sre-file", file)
	if code == 0 {
		t.Fatalf("an SLA over an undeclared SLO: %s", stderr)
	}
}

func TestSREEditRefusesASymlink(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.yaml")
	if err := os.WriteFile(real, []byte(sreEditable), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "sre.yaml")
	if err := os.Symlink(real, link); err != nil {
		t.Skip(err)
	}
	_, stderr, code := runCLI(t, "slo", "set", "api", "--objective", "99", "--sre-file", link)
	if code == 0 || readFile(t, real) != sreEditable {
		t.Fatalf("a symlinked --sre-file was edited: %s", stderr)
	}
}

func TestSREEditRefusesADeclarationInConfig(t *testing.T) {
	file := writeSRE(t, "apiVersion: k8g.sre/v1alpha1\n")
	cfg := filepath.Join(t.TempDir(), "config.json")
	body := `{"apiVersion":"k8g.io/v1alpha1","sre":{"slos":[{"name":"api","objective":99,"window":"7d","sli":{"incidents":{"namespace":"a","watchedSince":"2026-01-01T00:00:00Z"}}}]}}`
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, stderr, code := runCLI(t, "slo", "set", "api", "--objective", "99.5", "--config", cfg, "--sre-file", file)
	if code == 0 || !strings.Contains(stderr, "--config") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}

func TestSREEditRefusesAnInvalidFile(t *testing.T) {
	bad := "apiVersion: k8g.sre/v1alpha1\nslos:\n  - name: api\n    objective: 300\n"
	file := writeSRE(t, bad)
	_, _, code := runCLI(t, "slo", "set", "api", "--objective", "99", "--sre-file", file)
	if code == 0 || readFile(t, file) != bad {
		t.Fatal("an invalid file was rewritten")
	}
}

func TestSREEditNeedsAFile(t *testing.T) {
	_, stderr, code := runCLI(t, "slo", "set", "api", "--objective", "99")
	if code == 0 || !strings.Contains(stderr, "--sre-file") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}

func TestSLOSetFromFileIsStrict(t *testing.T) {
	file := writeSRE(t, sreEditable)
	dir := t.TempDir()
	for name, body := range map[string]string{
		"unknown field": "name: api\nobjective: 99\nwindow: 7d\nsurprise: 1\nsli:\n  ratio: {good: 'a[$window]', total: 'b[$window]'}\n",
		"repeated key":  "name: api\nobjective: 99\nobjective: 98\nwindow: 7d\nsli:\n  ratio: {good: 'a[$window]', total: 'b[$window]'}\n",
		"not yaml":      "name: [api\n",
	} {
		p := filepath.Join(dir, strings.ReplaceAll(name, " ", "-")+".yaml")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, code := runCLI(t, "slo", "set", "api", "--from-file", p, "--sre-file", file); code == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
	if readFile(t, file) != sreEditable {
		t.Fatal("a refused --from-file changed the file")
	}
}

func TestSLOShowRoundTripsThroughSet(t *testing.T) {
	file := writeSRE(t, sreEditable)
	out, _, code := runCLI(t, "slo", "show", "api", "--sre-file", file)
	if code != 0 {
		t.Fatal(out)
	}
	p := filepath.Join(t.TempDir(), "api.yaml")
	if err := os.WriteFile(p, []byte(strings.Replace(out, "objective: 99.9", "objective: 99.8", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, stderr, code := runCLI(t, "slo", "set", "api", "--from-file", p, "--sre-file", file); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if !strings.Contains(readFile(t, file), "objective: 99.8") {
		t.Fatal("from-file not applied")
	}
}

func TestSLOSetJSONOutput(t *testing.T) {
	file := writeSRE(t, sreEditable)
	out, _, code := runCLI(t, "slo", "set", "api", "--window", "28d", "--sre-file", file, "-o", "json")
	var res struct {
		Kind, Name, Action, File string
		Changed                  []string
		DryRun                   bool
	}
	if code != 0 || json.Unmarshal([]byte(out), &res) != nil || res.Action != sre.EditUpdated || res.File != file || strings.Join(res.Changed, ",") != "window" {
		t.Fatalf("exit %d: %s", code, out)
	}
}

func TestSREConcurrentEditsAllLand(t *testing.T) {
	file := writeSRE(t, sreEditable)
	cfg := config.Default()
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			s := sre.SLO{Name: fmt.Sprintf("c%d", i), Objective: 99, Window: "7d", SLI: sre.SLI{Ratio: &sre.RatioSLI{Good: "sum(increase(ok[$window]))", Total: "sum(increase(all[$window]))"}}}
			_, _, err := editSREFile(&cfg, file, sre.Edit{SLO: &s}, false, "cli")
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	d, err := sre.ParseDeclarations([]byte(readFile(t, file)), file)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.SLOs) != 17 || len(auditEntries(t, file)) != 16 {
		t.Fatalf("%d SLOs, %d audit entries", len(d.SLOs), len(auditEntries(t, file)))
	}
}
