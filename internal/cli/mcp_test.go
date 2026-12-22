package cli

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/localapi"
)

// TestMCPRejectsAModelEndpointWithoutAModelBeforeTouchingStdin: an
// incomplete --model-endpoint/--model pair must fail before the stdio
// JSON-RPC loop starts, which would otherwise block on stdin.
func TestMCPRejectsAModelEndpointWithoutAModelBeforeTouchingStdin(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"mcp", "--model-endpoint", "http://127.0.0.1:1"}, &out, &errOut)
	if code != 2 {
		t.Fatalf("expected exit 2, got %d: out=%s err=%s", code, out.String(), errOut.String())
	}
}

// TestMCPRejectsAnUnreachableIncidentsDBBeforeTouchingStdin: an unopenable
// --incidents-db must fail before mcp.Serve reads stdin.
func TestMCPRejectsAnUnreachableIncidentsDBBeforeTouchingStdin(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"mcp", "--incidents-db", "/nonexistent-dir/does-not-exist/incidents.db"}, &out, &errOut)
	if code != 2 {
		t.Fatalf("expected exit 2, got %d: out=%s err=%s", code, out.String(), errOut.String())
	}
}

// TestA2AServeRejectsAModelEndpointWithoutAModel: a2a-serve shares the
// mcpOptionsFlags validation and fails before needing --public-url or
// --token-file.
func TestA2AServeRejectsAModelEndpointWithoutAModel(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "token.json")
	if err := localapi.GenerateToken(tokenFile); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"a2a-serve", "--token-file", tokenFile, "--public-url", "http://127.0.0.1:0/a2a", "--model-endpoint", "http://127.0.0.1:1"}, &out, &errOut)
	if code != 2 {
		t.Fatalf("expected exit 2, got %d: out=%s err=%s", code, out.String(), errOut.String())
	}
}
