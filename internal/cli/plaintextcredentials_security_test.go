package cli

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/spf13/cobra"
)

// queryBackends are the query subcommands that take --url and
// --header-file, with the arguments each needs besides those.
var queryBackends = [][]string{
	{"prometheus", "--query", "up"},
	{"loki", "--query", `{a="b"}`},
	{"tempo", "search"},
	{"tempo", "trace", "--id", "4bf92f3577b34da6a3ce929d0e0e4736"},
	{"grafana", "datasources"},
}

func queryArgs(backend []string, url string, extra ...string) []string {
	args := append([]string{"query"}, backend...)
	args = append(args, "--url", url)
	return append(args, extra...)
}

func writeQueryConfig(t *testing.T, decl string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "k8g.json")
	raw := `{"apiVersion":"` + domain.Version + `","namespace":"default","timeout":"30s","pageSize":100,"maxObjects":10000,"llm":"off","query":{"plaintextCredentials":"` + decl + `"}}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestQueryRefusesCredentialHeadersOverPlainHTTPOnEveryBackend(t *testing.T) {
	headers := writeSecret(t, "Authorization: Bearer "+queryToken+"\n", 0o600)
	for _, backend := range queryBackends {
		for _, extra := range [][]string{nil, {"--allow-plaintext-credentials=false"}, {"--config", writeQueryConfig(t, "off")}} {
			args := queryArgs(backend, "http://backend.example.invalid:3100", append([]string{"--header-file", headers}, extra...)...)
			_, stderr, code := runCLI(t, args...)
			if code != 2 || !strings.Contains(stderr, "plain http") || !strings.Contains(stderr, "--allow-plaintext-credentials") || strings.Contains(stderr, "s3cr3t") {
				t.Fatalf("%v: expected a refusal before any request, code=%d stderr=%q", args, code, stderr)
			}
		}
	}
}

func TestQuerySendsCredentialHeadersOverPlainHTTPToLoopback(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)
	headers := writeSecret(t, "Authorization: Bearer "+queryToken+"\n", 0o600)
	for _, backend := range queryBackends {
		before := hits.Load()
		_, stderr, _ := runCLI(t, queryArgs(backend, srv.URL, "--header-file", headers)...)
		if hits.Load() == before || strings.Contains(stderr, "s3cr3t") {
			t.Fatalf("%v: a loopback http URL must still be queried, stderr=%q", backend, stderr)
		}
	}
}

func TestQueryPlaintextCredentialsFlagAndConfigMustAgree(t *testing.T) {
	for _, tc := range []struct {
		decl, flag string
	}{
		{"off", "--allow-plaintext-credentials"},
		{"allowed", "--allow-plaintext-credentials=false"},
	} {
		// The conflict stops the run even with an https URL and no
		// credential: neither declaration silently wins.
		args := queryArgs(queryBackends[0], "https://prometheus.example.invalid", "--config", writeQueryConfig(t, tc.decl), tc.flag)
		_, stderr, code := runCLI(t, args...)
		if code != 2 || !strings.Contains(stderr, "conflicts with query.plaintextCredentials") {
			t.Fatalf("%s with %q: code=%d stderr=%q", tc.flag, tc.decl, code, stderr)
		}
	}
	_, stderr, code := runCLI(t, queryArgs(queryBackends[0], "https://prometheus.example.invalid", "--config", writeQueryConfig(t, "yes"))...)
	if code != 2 || !strings.Contains(stderr, `query.plaintextCredentials must be "allowed" or "off"`) {
		t.Fatalf("an invalid declaration must be refused: code=%d stderr=%q", code, stderr)
	}
}

func plaintextCredentialsCheck(t *testing.T, args []string, cfg *config.Config, url string, credential bool) (string, error) {
	t.Helper()
	var p plaintextCredentials
	cmd := &cobra.Command{Use: "prometheus", RunE: func(*cobra.Command, []string) error { return nil }}
	p.register(cmd.Flags())
	if err := cmd.ParseFlags(args); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	err := p.check(cmd, cfg, logx.New(&logs, logx.Options{Level: logx.Info}), url, "a credential header", credential)
	return logs.String(), err
}

func TestQueryPlaintextCredentialsDeclarationIsLoggedAsAWarning(t *testing.T) {
	allowed := &config.Config{Query: &config.Query{PlaintextCredentials: "allowed"}, Source: "c.json"}
	for _, tc := range []struct {
		name string
		args []string
		cfg  *config.Config
	}{
		{"flag", []string{"--allow-plaintext-credentials"}, nil},
		{"config", nil, allowed},
		{"flag and config agree", []string{"--allow-plaintext-credentials"}, allowed},
	} {
		logs, err := plaintextCredentialsCheck(t, tc.args, tc.cfg, "http://loki.logging.svc:3100", true)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if !strings.Contains(logs, "WARN") || !strings.Contains(logs, "plain http to loki.logging.svc") {
			t.Fatalf("%s: the declared plain http must be logged as a warning: %q", tc.name, logs)
		}
	}
	for _, tc := range []struct {
		name       string
		url        string
		credential bool
	}{
		{"https", "https://loki.logging.svc:3100", true},
		{"loopback", "http://127.0.0.1:3100", true},
		{"localhost", "http://localhost:3100", true},
		{"tenant header only", "http://loki.logging.svc:3100", false},
	} {
		logs, err := plaintextCredentialsCheck(t, nil, nil, tc.url, tc.credential)
		if err != nil || logs != "" {
			t.Fatalf("%s: needs no declaration, got %v %q", tc.name, err, logs)
		}
	}
}
