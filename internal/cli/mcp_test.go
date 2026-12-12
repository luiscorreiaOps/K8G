package cli

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/localapi"
)

// TestMCPRejectsAModelEndpointWithoutAModelBeforeTouchingStdin covers the
// mcpOptionsFlags.build validation added alongside the Advisor/probes/
// IncidentStore wiring: an incomplete --model-endpoint/--model pair must be
// rejected before `mcp` ever starts reading its stdio JSON-RPC loop (which
// would otherwise block this test waiting on stdin).
func TestMCPRejectsAModelEndpointWithoutAModelBeforeTouchingStdin(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"mcp", "--model-endpoint", "http://127.0.0.1:1"}, &out, &errOut)
	if code != 2 {
		t.Fatalf("expected exit 2, got %d: out=%s err=%s", code, out.String(), errOut.String())
	}
}

// TestMCPRejectsAnUnreachableIncidentsDBBeforeTouchingStdin covers the same
// validation for --incidents-db: an unopenable store must fail fast rather
// than falling through to mcp.Serve's stdin loop.
func TestMCPRejectsAnUnreachableIncidentsDBBeforeTouchingStdin(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"mcp", "--incidents-db", "/nonexistent-dir/does-not-exist/incidents.db"}, &out, &errOut)
	if code != 2 {
		t.Fatalf("expected exit 2, got %d: out=%s err=%s", code, out.String(), errOut.String())
	}
}

// TestA2AServeRejectsAModelEndpointWithoutAModel confirms a2a-serve shares
// the exact same mcpOptionsFlags validation as mcp/mcp serve-http, failing
// before it ever requires a reachable --public-url/--token-file dependent
// resource.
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
