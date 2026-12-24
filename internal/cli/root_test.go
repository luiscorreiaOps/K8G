package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestCLI(t *testing.T) {
	for _, tt := range []struct {
		args []string
		code int
		want string
	}{{[]string{"incidents", "--file", "../../testdata/replay.json", "-o", "json"}, 0, `"incidents":`}, {[]string{"version"}, 0, "K8G Version:"}, {[]string{"--help"}, 0, "scan"}, {[]string{"completion", "zsh"}, 0, "compdef"}, {[]string{"replay", "--file", "../../testdata/replay.json", "-o", "json"}, 0, `"calls": 0`}, {[]string{"replay", "--file", "../../testdata/replay.json", "--fail-on", "warning"}, 6, "pod.crash-loop"}, {[]string{"scan", "--llm", "choice"}, 2, ""}, {[]string{"scan", "--timeout", "0s"}, 2, ""}, {[]string{"scan", "-A", "-n", "demo"}, 2, ""}, {[]string{"replay"}, 2, ""}, {[]string{"apply"}, 2, ""}} {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			var out, err bytes.Buffer
			code := Execute(context.Background(), tt.args, &out, &err)
			if code != tt.code {
				t.Fatalf("code=%d want %d stderr=%s", code, tt.code, err.String())
			}
			if !strings.Contains(out.String(), tt.want) {
				t.Fatal(out.String())
			}
		})
	}
}

func TestCancelledOfflineInvestigation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out, err bytes.Buffer
	code := Execute(ctx, []string{"investigate", "deployment/checkout", "--file", "../../testdata/replay.json", "-o", "json"}, &out, &err)
	if code != 3 || !strings.Contains(out.String(), `"stopReason": "cancelled"`) {
		t.Fatal(code, out.String(), err.String())
	}
	code = Execute(context.Background(), []string{"investigate", "deployment/checkout", "--file", "../../testdata/replay.json", "--refresh-target"}, &out, &err)
	if code != 2 {
		t.Fatal("offline live probe allowed", code)
	}
}

// TestUnreachablePrometheusDegradesToLimitation: a Prometheus error must not
// fail the command once the Kubernetes API analysis succeeded; the gap is
// reported as a limitation.
func TestUnreachablePrometheusDegradesToLimitation(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"replay", "--file", "../../testdata/replay.json", "--prometheus-endpoint", "http://127.0.0.1:1", "-o", "json"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("exit %d, stderr %s", code, errOut.String())
	}
	var report struct {
		Findings    []json.RawMessage `json:"findings"`
		Limitations []string          `json:"limitations"`
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) == 0 {
		t.Fatal("Kubernetes-API findings must survive a metrics-probe failure")
	}
	found := false
	for _, l := range report.Limitations {
		if strings.HasPrefix(l, "Prometheus metrics probe unavailable") {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing metrics-probe limitation in %v", report.Limitations)
	}
}

// 'version' prints one labelled fact per line, like kubectl version.
func TestVersionOutput(t *testing.T) {
	out, stderr, code := runCLI(t, "version")
	want := "K8G Version: " + Version + "\n"
	if c := buildCommit(); c != "" {
		want += "Commit:      " + c + "\n"
	}
	if code != 0 || !strings.HasPrefix(out, want) || strings.Contains(out, "unknown") {
		t.Fatalf("exit %d %q %s", code, out, stderr)
	}
}
