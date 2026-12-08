package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestCLI(t *testing.T) {
	for _, tt := range []struct {
		args []string
		code int
		want string
	}{{[]string{"incidents", "--file", "../../testdata/replay.json", "-o", "json"}, 0, `"incidents":`}, {[]string{"version"}, 0, "k8g"}, {[]string{"--help"}, 0, "scan"}, {[]string{"completion", "zsh"}, 0, "compdef"}, {[]string{"replay", "--file", "../../testdata/replay.json", "-o", "json"}, 0, `"calls": 0`}, {[]string{"replay", "--file", "../../testdata/replay.json", "--fail-on", "warning"}, 6, "pod.crash-loop"}, {[]string{"scan", "--llm", "choice"}, 2, ""}, {[]string{"scan", "--timeout", "0s"}, 2, ""}, {[]string{"scan", "-A", "-n", "demo"}, 2, ""}, {[]string{"replay"}, 2, ""}, {[]string{"apply"}, 2, ""}} {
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
