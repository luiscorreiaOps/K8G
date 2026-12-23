package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// mainUnderTest makes the test binary run main() instead of the tests, so a
// test can run the real k8g entry point (welcome, logging setup and all) as
// a child process and see exactly what it writes to stdout.
const mainUnderTest = "K8G_MAIN_UNDER_TEST"

func TestMain(m *testing.M) {
	if os.Getenv(mainUnderTest) == "1" {
		main()
		return
	}
	os.Exit(m.Run())
}

// TestMCPStdioWritesOnlyJSONRPCToStdout runs "k8g mcp" through a
// request/response exchange with debug logging on and a scan that fails
// (its kubeconfig points at a closed loopback port, never a real cluster),
// and checks that stdout carries nothing but one JSON-RPC 2.0 response per
// request: logs, warnings and errors must all go to stderr, or an MCP
// client would read them as protocol frames.
func TestMCPStdioWritesOnlyJSONRPCToStdout(t *testing.T) {
	dir := t.TempDir()
	kubeconfig := filepath.Join(dir, "kubeconfig")
	const cfg = `apiVersion: v1
kind: Config
clusters:
- name: closed
  cluster:
    server: https://127.0.0.1:1
contexts:
- name: closed
  context:
    cluster: closed
    user: nobody
current-context: closed
users:
- name: nobody
  user:
    token: not-a-real-token
`
	if err := os.WriteFile(kubeconfig, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	requests := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"scan","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"execute","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"no/such/method"}`,
		`not json at all`,
	}
	const wantResponses = 6 // every request with an id, plus the parse error

	cmd := exec.Command(os.Args[0], "mcp", "--debug", "--kubeconfig", kubeconfig, "--timeout", "10s")
	cmd.Env = append(os.Environ(),
		mainUnderTest+"=1",
		"K8G_NO_WELCOME=1",
		"K8G_STATE_DIR="+dir,
		"HOME="+dir,
		"XDG_CONFIG_HOME="+dir,
		"KUBECONFIG="+kubeconfig,
	)
	cmd.Stdin = strings.NewReader(strings.Join(requests, "\n") + "\n")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.WaitDelay = 5 * time.Second
	done := make(chan error, 1)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("k8g mcp exited with %v; stderr:\n%s", err, stderr.String())
		}
	case <-time.After(60 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatalf("k8g mcp did not exit after stdin closed; stderr:\n%s", stderr.String())
	}

	responses := 0
	sc := bufio.NewScanner(&stdout)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		line := sc.Bytes()
		var frame struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Result  json.RawMessage `json:"result"`
			Error   json.RawMessage `json:"error"`
		}
		if err := json.Unmarshal(line, &frame); err != nil || frame.JSONRPC != "2.0" || (len(frame.Result) == 0) == (len(frame.Error) == 0) {
			t.Fatalf("stdout line is not a JSON-RPC 2.0 response: %q", line)
		}
		responses++
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if responses != wantResponses {
		t.Fatalf("expected %d responses on stdout, got %d; stdout:\n%s", wantResponses, responses, stdout.String())
	}
}
