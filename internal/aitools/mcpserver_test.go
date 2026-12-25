// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package aitools

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/llm/local"
	askq "github.com/luiscorreiaOps/K8G/internal/sre/ask"
)

type mcpClient struct {
	t       *testing.T
	url     string
	token   string
	session string
	host    string
	origin  string
}

func (c *mcpClient) post(method string, params any, id int) (int, map[string]any) {
	c.t.Helper()
	body := map[string]any{"jsonrpc": "2.0", "method": method}
	if id > 0 {
		body["id"] = id
	}
	if params != nil {
		body["params"] = params
	}
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, c.url, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if c.session != "" {
		req.Header.Set("Mcp-Session-Id", c.session)
	}
	if c.host != "" {
		req.Host = c.host
	}
	if c.origin != "" {
		req.Header.Set("Origin", c.origin)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return -1, nil
	}
	defer resp.Body.Close()
	if s := resp.Header.Get("Mcp-Session-Id"); s != "" {
		c.session = s
	}
	out := map[string]any{}
	data, _ := io.ReadAll(resp.Body)
	_ = json.Unmarshal(data, &out)
	return resp.StatusCode, out
}

func TestServeMCPServesOnlyTheBrokerOnLoopbackWithItsToken(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b, logs := newBroker(t, snapshot(t), 3)
	m, err := ServeMCP(ctx, b, nil)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(m.URL)
	if host, _, _ := net.SplitHostPort(u.Host); host != "127.0.0.1" || u.Path != "/mcp" || len(m.Token) != 64 {
		t.Fatalf("url %s token %d", m.URL, len(m.Token))
	}
	for name, c := range map[string]*mcpClient{
		"no token":     {url: m.URL},
		"other token":  {url: m.URL, token: strings.Repeat("a", 64)},
		"token prefix": {url: m.URL, token: m.Token[:63]},
	} {
		c.t = t
		if code, _ := c.post("initialize", nil, 1); code != http.StatusUnauthorized {
			t.Fatalf("%s: HTTP %d", name, code)
		}
	}
	for name, c := range map[string]*mcpClient{
		"browser origin": {url: m.URL, token: m.Token, origin: "https://evil.example"},
		"rebound host":   {url: m.URL, token: m.Token, host: "evil.example:" + u.Port()},
	} {
		c.t = t
		if code, _ := c.post("initialize", nil, 1); code != http.StatusForbidden {
			t.Fatalf("%s: HTTP %d", name, code)
		}
	}
	c := &mcpClient{t: t, url: m.URL, token: m.Token}
	if code, _ := c.post("tools/list", nil, 1); code != http.StatusNotFound {
		t.Fatalf("a call before initialize: HTTP %d", code)
	}
	code, init := c.post("initialize", map[string]any{"protocolVersion": "2025-03-26"}, 1)
	if code != 200 || init["result"].(map[string]any)["protocolVersion"] != "2025-03-26" || c.session == "" {
		t.Fatalf("initialize: %d %v", code, init)
	}
	if code, _ := c.post("notifications/initialized", nil, 0); code != http.StatusAccepted {
		t.Fatalf("notification: HTTP %d", code)
	}
	_, list := c.post("tools/list", nil, 2)
	var names []string
	for _, tool := range list["result"].(map[string]any)["tools"].([]any) {
		names = append(names, tool.(map[string]any)["name"].(string))
	}
	want := []string{}
	for _, s := range b.Specs() {
		want = append(want, s.Name)
	}
	if strings.Join(names, ",") != strings.Join(want, ",") || strings.Contains(strings.Join(names, ","), "scan") || strings.Contains(strings.Join(names, ","), "plan") {
		t.Fatalf("tools %v, want the broker's %v", names, want)
	}
	_, res := c.post("tools/call", map[string]any{"name": "k8g_findings", "arguments": map[string]any{"rule": "pod.crash-loop"}}, 3)
	r := res["result"].(map[string]any)
	if r["isError"] == true || !strings.Contains(r["content"].([]any)[0].(map[string]any)["text"].(string), "K8G-TOOL-DATA") {
		t.Fatalf("call: %v", res)
	}
	_, res = c.post("tools/call", map[string]any{"name": "plan", "arguments": map[string]any{"target": "deployment/x", "replicas": 3}}, 4)
	if res["result"].(map[string]any)["isError"] != true {
		t.Fatalf("an MCP server tool that is not the broker's ran: %v", res)
	}
	if calls := b.Calls(); len(calls) != 2 || calls[0].Outcome != askq.OutcomeOK || calls[1].Outcome != askq.OutcomeRefused {
		t.Fatalf("calls %+v", calls)
	}
	if !strings.Contains(logs.String(), "AI tool call 2") {
		t.Fatalf("MCP calls are logged like provider calls:\n%s", logs)
	}
	path, err := m.WriteConfig(privateDir(t))
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Fatalf("config mode %v", st.Mode())
	}
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), m.Token) || !strings.Contains(string(raw), m.URL) {
		t.Fatalf("config %s", raw)
	}
	if _, err := m.WriteConfig(t.TempDir() + "/missing"); err == nil {
		t.Fatal("a missing directory")
	}
	open := t.TempDir()
	_ = os.Chmod(open, 0o755)
	if _, err := m.WriteConfig(open); err == nil {
		t.Fatal("a directory others can read must be refused")
	}
	m.Stop()
	m.Stop()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if code, _ := c.post("ping", nil, 9); code == -1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the server still answers after Stop")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func privateDir(t *testing.T) string {
	d := filepath.Join(t.TempDir(), "p")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestServeMCPStopsWithTheQuestionAndPseudonymizes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	g, err := local.NewEgressGuard(local.DefaultEgressPolicy(), true)
	if err != nil {
		t.Fatal(err)
	}
	g.RegisterNamespaces("demo")
	g.RegisterNames("crash")
	b, _ := newBroker(t, snapshot(t), 3)
	m, err := ServeMCP(ctx, b, g.ToolEgress("ask"))
	if err != nil {
		t.Fatal(err)
	}
	c := &mcpClient{t: t, url: m.URL, token: m.Token}
	c.post("initialize", nil, 1)
	_, res := c.post("tools/call", map[string]any{"name": "k8g_findings", "arguments": map[string]any{"target": g.ToolEgress("ask").Pseudonymize("demo/pod/crash")}}, 2)
	text := res["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if strings.Contains(text, "demo/crash") || !strings.Contains(text, "CrashLoopBackOff") {
		t.Fatalf("an agent with an external model gets pseudonyms: %q", text)
	}
	if b.Calls()[0].Args != `{"limit":20,"target":"demo/pod/crash"}` {
		t.Fatalf("%+v", b.Calls()[0])
	}
	cancel()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if code, _ := c.post("ping", nil, 3); code == -1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the server outlived the question")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := ServeMCP(context.Background(), nil, nil); err == nil {
		t.Fatal("no broker")
	}
}
