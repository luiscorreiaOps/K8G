package cli

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

const queryToken = "glsa_s3cr3t-token-never-shown"

func writeSecret(t *testing.T, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

// grafanaEcho answers every request with 401 and a body that reflects the
// Authorization header and carries a terminal escape sequence.
func grafanaEcho(t *testing.T, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"message":"invalid API key \u001b]8;;http://evil\u0007` + r.Header.Get("Authorization") + `","traceID":"` + strings.Repeat("x", 400) + `"}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestQueryGrafanaNeverEchoesTheUpstreamBody(t *testing.T) {
	var hits atomic.Int32
	srv := grafanaEcho(t, &hits)
	t.Setenv("K8G_TEST_GRAFANA_TOKEN", queryToken)
	stdout, stderr, code := runCLI(t, "query", "grafana", "datasources", "--url", srv.URL, "--token-env", "K8G_TEST_GRAFANA_TOKEN")
	if code == 0 || hits.Load() != 1 {
		t.Fatalf("expected a failed request, code=%d hits=%d", code, hits.Load())
	}
	all := stdout + stderr
	if strings.Contains(all, "s3cr3t") || strings.Contains(all, "\x1b") || strings.Contains(all, "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") {
		t.Fatalf("upstream body echoed: %q", all)
	}
	if !strings.Contains(all, "HTTP 401") {
		t.Fatalf("the error must keep the status: %q", all)
	}
}

func TestQueryGrafanaRefusesTokenOverPlainHTTPToARemoteHost(t *testing.T) {
	t.Setenv("K8G_TEST_GRAFANA_TOKEN", queryToken)
	for _, args := range [][]string{
		{"--token-env", "K8G_TEST_GRAFANA_TOKEN"},
		{"--token-file", writeSecret(t, queryToken, 0o600)},
		{"--header-file", writeSecret(t, "Authorization: Bearer "+queryToken+"\n", 0o600)},
	} {
		_, stderr, code := runCLI(t, append([]string{"query", "grafana", "datasources", "--url", "http://grafana.example.invalid:3000"}, args...)...)
		if code != 2 || !strings.Contains(stderr, "plain http") || strings.Contains(stderr, "s3cr3t") {
			t.Fatalf("%v: expected refusal before any request, code=%d stderr=%q", args, code, stderr)
		}
	}
	// Loopback keeps working over http (a port-forward, say).
	var hits atomic.Int32
	srv := grafanaEcho(t, &hits)
	if _, _, _ = runCLI(t, "query", "grafana", "datasources", "--url", srv.URL, "--token-env", "K8G_TEST_GRAFANA_TOKEN"); hits.Load() != 1 {
		t.Fatal("a loopback http URL must still be queried")
	}
}

func TestQueryGrafanaTokenSourcesAreExclusiveAndChecked(t *testing.T) {
	url := "https://grafana.example.invalid"
	file := writeSecret(t, queryToken, 0o600)
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"--token", queryToken, "--token-file", file}, "mutually exclusive"},
		{[]string{"--token-file", file, "--token-env", "X"}, "mutually exclusive"},
		{[]string{"--token-file", writeSecret(t, queryToken, 0o644)}, "chmod 600"},
		{[]string{"--token-env", "K8G_TEST_UNSET_VARIABLE"}, "empty or not set"},
		{[]string{"--token-env", queryToken}, "name of an environment variable"},
	}
	for _, tc := range cases {
		_, stderr, code := runCLI(t, append([]string{"query", "grafana", "datasources", "--url", url}, tc.args...)...)
		if code != 2 || !strings.Contains(stderr, tc.want) {
			t.Fatalf("%v: code=%d stderr=%q, want %q", tc.args, code, stderr, tc.want)
		}
		if strings.Contains(stderr, "s3cr3t") {
			t.Fatalf("%v: error shows the token: %q", tc.args, stderr)
		}
	}
}

func TestQueryGrafanaInlineTokenWarns(t *testing.T) {
	var hits atomic.Int32
	srv := grafanaEcho(t, &hits)
	_, stderr, _ := runCLI(t, "query", "grafana", "datasources", "--url", srv.URL, "--token", queryToken)
	if !strings.Contains(stderr, "--token-file") || !strings.Contains(stderr, "WARN") {
		t.Fatalf("inline --token must warn and suggest --token-file: %q", stderr)
	}
}

func TestQueryRefusesInlineCredentialHeaders(t *testing.T) {
	for _, sub := range [][]string{
		{"prometheus", "--url", "https://prom.example.invalid", "--query", "up"},
		{"loki", "--url", "https://loki.example.invalid", "--query", "{a=\"b\"}"},
		{"tempo", "search", "--url", "https://tempo.example.invalid"},
		{"grafana", "datasources", "--url", "https://grafana.example.invalid"},
	} {
		for _, h := range []string{"Authorization: Bearer " + queryToken, "X-API-Key: " + queryToken, "Cookie: session=" + queryToken} {
			_, stderr, code := runCLI(t, append(append([]string{"query"}, sub...), "--header", h)...)
			if code != 2 || !strings.Contains(stderr, "--header-file") || strings.Contains(stderr, "s3cr3t") {
				t.Fatalf("%v --header %q: code=%d stderr=%q", sub, strings.SplitN(h, ":", 2)[0], code, stderr)
			}
		}
	}
}
