//go:build unix

package extanalyzer

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	pb "github.com/luiscorreiaOps/K8G/internal/extanalyzer/analyzerpb"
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
		"group-writable directory": func(t *testing.T) string {
			p := script(t, "")
			chmod(t, filepath.Dir(p), 0o770)
			return p
		},
		"group-writable ancestor": func(t *testing.T) string {
			p := script(t, "")
			chmod(t, filepath.Dir(filepath.Dir(p)), 0o770)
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

// A sticky directory above the program, like /tmp or /nix/store, is
// accepted when the entry below it belongs to the user or root: others
// cannot rename it. The program's own directory may not be writable by
// others even when sticky, and a writable ancestor without the sticky bit
// is refused.
func TestExecStickyAncestors(t *testing.T) {
	base := trustedDir(t)
	write := func(dir string) string {
		t.Helper()
		path := filepath.Join(dir, "analyzer")
		if err := os.WriteFile(path, []byte("#!/bin/sh\necho '"+describePods+"'\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		return path
	}
	mkdir := func(dir string, mode os.FileMode) string {
		t.Helper()
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		chmod(t, dir, mode)
		return dir
	}
	sticky := mkdir(filepath.Join(base, "sticky"), 0o777|os.ModeSticky)
	if _, err := New([]Spec{execSpec("ok", write(mkdir(filepath.Join(sticky, "bin"), 0o700)))}, Options{}); err != nil {
		t.Fatalf("program below a sticky directory refused: %v", err)
	}
	if _, err := New([]Spec{execSpec("own", write(sticky))}, Options{}); err == nil {
		t.Fatal("program directly in a sticky world-writable directory accepted")
	}
	open := mkdir(filepath.Join(base, "open"), 0o777)
	if _, err := New([]Spec{execSpec("open", write(mkdir(filepath.Join(open, "bin"), 0o700)))}, Options{}); err == nil || !strings.Contains(err.Error(), "group- or world-writable") {
		t.Fatalf("program below a non-sticky world-writable directory accepted: %v", err)
	}
}

// A symlink that flips between a trusted program and an attacker's script
// in a world-writable directory never runs the attacker's script: K8G
// refuses the attacker's file and, for the trusted one, runs the file it
// opened and checked rather than whatever the path names a moment later.
func TestExecSymlinkRaceNeverRunsAttackerScript(t *testing.T) {
	good := script(t, `cat >/dev/null; echo '{"status":"STATUS_OK"}'`)
	attacker := filepath.Join(t.TempDir(), "attacker")
	if err := os.Mkdir(attacker, 0o700); err != nil {
		t.Fatal(err)
	}
	chmod(t, attacker, 0o777)
	marker := filepath.Join(t.TempDir(), "pwned")
	evil := filepath.Join(attacker, "evil")
	if err := os.WriteFile(evil, []byte("#!/bin/sh\ntouch "+marker+"\necho '"+describePods+"'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(attacker, "analyzer")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	e, err := newExecTransport(execSpec("race", link))
	if err != nil {
		t.Fatalf("trusted target refused: %v", err)
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		tmp := filepath.Join(attacker, "next")
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			target := good
			if i%2 == 1 {
				target = evil
			}
			_ = os.Remove(tmp)
			if os.Symlink(target, tmp) == nil {
				_ = os.Rename(tmp, link)
			}
		}
	}()
	ran := 0
	for i := 0; i < 200; i++ {
		if _, err := e.Describe(t.Context(), &pb.DescribeRequest{ProtocolVersion: ProtocolVersion}); err == nil {
			ran++
		}
	}
	close(stop)
	<-done
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the attacker's script ran")
	}
	if ran == 0 {
		t.Fatal("the trusted program never ran")
	}
}

// A child the program leaves running in the background is killed when the
// call returns, whether the program succeeded or failed, and a child that
// holds stdout open does not turn a successful run into an error.
func TestExecBackgroundChildDoesNotOutliveTheCall(t *testing.T) {
	for name, tc := range map[string]struct {
		tail    string
		failing bool
	}{
		"success":        {tail: `echo '{"status":"STATUS_OK"}'; exit 0`},
		"holding stdout": {tail: `echo '{"status":"STATUS_OK"}'; exit 0`},
		"failure":        {tail: `exit 3`, failing: true},
	} {
		t.Run(name, func(t *testing.T) {
			pidFile := filepath.Join(t.TempDir(), "child.pid")
			redirect := " >/dev/null 2>&1"
			if name == "holding stdout" {
				redirect = ""
			}
			path := script(t, "cat >/dev/null\n(exec sleep 600)"+redirect+" &\necho $! > "+pidFile+"\n"+tc.tail)
			r := newRunner(t, Options{Timeout: 5 * time.Second}, execSpec("bg", path))
			rep := analyze(t, r, testBundle())
			if failed := coverageFor(rep, "bg") != nil; failed != tc.failing {
				t.Fatalf("coverage %+v limitations %v", rep.Coverage, rep.Limitations)
			}
			raw, err := os.ReadFile(pidFile)
			if err != nil {
				t.Fatal(err)
			}
			pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
			if err != nil {
				t.Fatal(err)
			}
			for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(20 * time.Millisecond) {
				if !alive(pid) {
					return
				}
				if time.Now().After(deadline) {
					_ = syscall.Kill(pid, syscall.SIGKILL)
					t.Fatalf("background child %d outlived the call", pid)
				}
			}
		})
	}
}

// alive reports whether pid exists and is not a zombie: the killed child
// is reparented and may wait a moment to be reaped.
func alive(pid int) bool {
	if syscall.Kill(pid, 0) != nil {
		return false
	}
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return true
	}
	fields := strings.Fields(string(raw))
	return len(fields) < 3 || fields[2] != "Z"
}

// A script sees its resolved path as $0, so it can find files next to it.
func TestExecScriptSeesItsResolvedPath(t *testing.T) {
	path := script(t, `cat >/dev/null
echo "{\"status\":\"STATUS_OK\",\"findings\":[{\"ruleId\":\"self\",\"severity\":\"SEVERITY_INFO\",\"resource\":{\"kind\":\"Pod\",\"namespace\":\"demo\",\"name\":\"checkout-1\"},\"explanation\":\"$0\"}]}"`)
	link := filepath.Join(filepath.Dir(path), "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	want, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	got := extFindings(analyze(t, newRunner(t, Options{}, execSpec("self", link)), testBundle()))
	if len(got) != 1 || got[0].Explanation != want {
		t.Fatalf("findings %+v, want $0 %s", got, want)
	}
}
