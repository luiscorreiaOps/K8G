//go:build unix

package extanalyzer

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const describePods = `{"protocolVersions":["v1alpha1"],"name":"t","version":"0.0.1","kinds":[{"group":"","kind":"Pod"}]}`

func execSpec(name, path string) Spec {
	return Spec{Name: name, Transport: TransportExec, Target: path}
}

// script returns a /bin/sh analyzer that answers describe with
// describePods and runs analyzeBody for analyze.
func script(t *testing.T, analyzeBody string) string {
	t.Helper()
	return writeScript(t, "#!/bin/sh\nif [ \"$1\" = describe ]; then echo '"+describePods+"'; exit 0; fi\n"+analyzeBody+"\n")
}

func TestExecAnalyzer(t *testing.T) {
	// The finding reports what the program saw: its environment, working
	// directory and the request on stdin.
	path := script(t, `req=$(cat)
case "$req" in *'"checkout-1"'*) seen=yes;; *) seen=no;; esac
env_count=$(env | grep -v '^PWD=' | grep -v '^SHLVL=' | grep -v '^_=' | wc -l | tr -d ' ')
echo "{\"status\":\"STATUS_OK\",\"findings\":[{\"ruleId\":\"env\",\"severity\":\"SEVERITY_INFO\",\"resource\":{\"kind\":\"Pod\",\"namespace\":\"demo\",\"name\":\"checkout-1\"},\"explanation\":\"seen=$seen protocol=$K8G_ANALYZER_PROTOCOL home=${HOME:-unset} vars=$env_count dir=$(basename "$PWD")\"}]}"
echo diagnostics >&2`)
	r := newRunner(t, Options{}, execSpec("probe", path))
	rep := analyze(t, r, testBundle())
	got := extFindings(rep)
	if len(got) != 1 {
		t.Fatalf("findings %+v limitations %v", got, rep.Limitations)
	}
	exp := got[0].Explanation
	if !strings.Contains(exp, "seen=yes protocol=v1alpha1 home=unset vars=3 dir=k8g-analyzer-") {
		t.Fatalf("unexpected execution context: %q", exp)
	}
	if got[0].Analyzer != "ext.probe.env" || got[0].AnalyzerVersion != "0.0.1" {
		t.Fatalf("attribution %+v", got[0])
	}
}

func TestExecFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		body, reason string
	}{
		"invalid json":   {`echo 'not json'`, "invalid-response"},
		"two documents":  {`echo '{"status":"STATUS_OK"}{"status":"STATUS_OK"}'`, "invalid-response"},
		"unknown field":  {`echo '{"status":"STATUS_OK","extra":1}'`, "invalid-response"},
		"no status":      {`echo '{"findings":[]}'`, "invalid-response"},
		"exit status":    {`echo '{"status":"STATUS_OK"}'; exit 3`, "error"},
		"oversized":      {`head -c 2000000 /dev/zero | tr '\0' x`, "output-too-large"},
		"analyzer error": {`echo '{"status":"STATUS_ERROR","error":"backend unreachable"}'`, "analyzer-error"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRunner(t, Options{}, execSpec("bad", script(t, "cat >/dev/null\n"+tc.body)))
			rep := analyze(t, r, testBundle())
			c := coverageFor(rep, "bad")
			if c == nil || c.Reason != "external-analyzer-"+tc.reason || len(extFindings(rep)) != 0 || rep.Status != "partial" {
				t.Fatalf("coverage %+v status %s limitations %v", rep.Coverage, rep.Status, rep.Limitations)
			}
		})
	}
}

func TestExecOKWithoutFindings(t *testing.T) {
	r := newRunner(t, Options{}, execSpec("quiet", script(t, `cat >/dev/null; echo '{"status":"STATUS_OK"}'`)))
	rep := analyze(t, r, testBundle())
	if rep.Status != "complete" || coverageFor(rep, "quiet") != nil || len(extFindings(rep)) != 0 {
		t.Fatalf("status %s coverage %+v", rep.Status, rep.Coverage)
	}
}

func TestExecTimeoutKillsProcessGroup(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "survivor")
	// A background child keeps stdout open and would write the marker after
	// the timeout if it survived.
	path := script(t, "(sleep 3; touch "+marker+") &\nsleep 30")
	r := newRunner(t, Options{Timeout: time.Second}, execSpec("slow", path))
	started := time.Now()
	rep := analyze(t, r, testBundle())
	if elapsed := time.Since(started); elapsed > 4*time.Second {
		t.Fatalf("timeout not enforced: %s", elapsed)
	}
	if c := coverageFor(rep, "slow"); c == nil || c.Reason != "external-analyzer-timeout" {
		t.Fatalf("coverage %+v", rep.Coverage)
	}
	time.Sleep(3 * time.Second)
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a child of the analyzer outlived the timeout")
	}
}

func TestExecPermissionChecks(t *testing.T) {
	good := script(t, `echo '{"status":"STATUS_OK"}'`)
	if _, err := New([]Spec{execSpec("ok", good)}, Options{}); err != nil {
		t.Fatalf("valid program refused: %v", err)
	}
	cases := map[string]func(t *testing.T) string{
		"group-writable file": func(t *testing.T) string {
			p := script(t, "")
			chmod(t, p, 0o770)
			return p
		},
		"world-writable directory": func(t *testing.T) string {
			p := script(t, "")
			chmod(t, filepath.Dir(p), 0o777)
			return p
		},
		"not executable": func(t *testing.T) string {
			p := script(t, "")
			chmod(t, p, 0o600)
			return p
		},
		"directory": func(t *testing.T) string { return filepath.Dir(script(t, "")) },
		"missing":   func(t *testing.T) string { return filepath.Join(t.TempDir(), "missing") },
		"symlink to writable": func(t *testing.T) string {
			p := script(t, "")
			chmod(t, p, 0o777)
			link := filepath.Join(filepath.Dir(good), "link")
			if err := os.Symlink(p, link); err != nil {
				t.Fatal(err)
			}
			return link
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := New([]Spec{execSpec("x", setup(t))}, Options{}); err == nil {
				t.Fatal("unsafe program accepted")
			}
		})
	}
	// A program that becomes unsafe after startup is refused at call time.
	p := script(t, `echo '{"status":"STATUS_OK"}'`)
	r := newRunner(t, Options{}, execSpec("late", p))
	chmod(t, p, 0o777)
	rep := analyze(t, r, testBundle())
	if c := coverageFor(rep, "late"); c == nil || c.Status != "unavailable" {
		t.Fatalf("coverage %+v", rep.Coverage)
	}
}

func chmod(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func TestExecNeverWritesToStdout(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	// K8G's own stdout carries reports and the MCP stdio protocol; analyzer
	// output must only ever reach the response decoder or debug logs.
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stdout
	os.Stdout = write
	r := newRunner(t, Options{}, execSpec("noisy", script(t, `cat >/dev/null; echo noise >&2; echo '{"status":"STATUS_OK"}'`)))
	analyze(t, r, testBundle())
	os.Stdout = saved
	_ = write.Close()
	leaked, _ := io.ReadAll(read)
	if len(leaked) != 0 {
		t.Fatalf("analyzer output reached stdout: %q", leaked)
	}
}
