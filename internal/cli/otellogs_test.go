package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// TestOtelLogsNeedsAnEndpoint keeps --otel-logs from being a flag that
// lies: without --otel-endpoint there is nowhere to send log events, and
// accepting it silently would report success while exporting nothing.
func TestOtelLogsNeedsAnEndpoint(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{
		"replay", "--file", "../../testdata/replay.json", "--otel-logs", "-o", "json",
	}, &out, &errOut)
	if code != 2 {
		t.Fatalf("expected exit 2, got %d: out=%s err=%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(errOut.String(), "--otel-logs needs --otel-endpoint") {
		t.Fatalf("expected the flag-gating error, got %s", errOut.String())
	}
}
