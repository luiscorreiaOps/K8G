package cli

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/localapi"
	"github.com/luiscorreiaOps/K8G/internal/observability/elasticsearch"
	"github.com/luiscorreiaOps/K8G/internal/observability/jaeger"
	"github.com/luiscorreiaOps/K8G/internal/observability/loki"
	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
	"github.com/luiscorreiaOps/K8G/internal/observability/tempo"
)

// probeSecret is the credential that must reach the backend and nothing
// else: not the report, not the logs, not an error.
const probeSecret = "Bearer probe-s3cr3t-0f-the-gateway"

// headerBackend is an httptest observability backend that records the
// tenant and Authorization headers of every request.
type headerBackend struct {
	*httptest.Server
	mu       sync.Mutex
	requests int
	tenants  []string
	auths    []string
}

func newHeaderBackend(t *testing.T) *headerBackend {
	t.Helper()
	b := &headerBackend{}
	b.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		b.requests++
		b.tenants = append(b.tenants, r.Header.Get("X-Scope-OrgID"))
		b.auths = append(b.auths, r.Header.Get("Authorization"))
		b.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch p := r.URL.Path; {
		case strings.HasSuffix(p, "/labels"):
			fmt.Fprint(w, `{"status":"success","data":["namespace"]}`)
		case strings.Contains(p, "/api/v1/query"):
			fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
		case p == "/api/search":
			fmt.Fprint(w, `{"traces":[]}`)
		case strings.HasSuffix(p, "/_search"):
			fmt.Fprint(w, `{"hits":{"hits":[]}}`)
		default:
			fmt.Fprint(w, `{"data":[]}`)
		}
	}))
	t.Cleanup(b.Close)
	return b
}

// assertHeaders requires at least one request, every one of them carrying
// exactly tenant and auth ("" for absent).
func (b *headerBackend) assertHeaders(t *testing.T, name, tenant, auth string) {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.requests == 0 {
		t.Fatalf("%s: no request arrived", name)
	}
	for i := range b.tenants {
		if b.tenants[i] != tenant || b.auths[i] != auth {
			t.Fatalf("%s request %d: tenant %q, auth present %v; want tenant %q, auth present %v", name, i, b.tenants[i], b.auths[i] != "", tenant, auth != "")
		}
	}
}

func headerFile(t *testing.T, mode os.FileMode, lines ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "headers")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func assertNoSecret(t *testing.T, where, text string) {
	t.Helper()
	if strings.Contains(text, "s3cr3t") {
		t.Fatalf("%s contains the header value:\n%s", where, text)
	}
}

// TestInvestigateProbesSendConfiguredHeadersToTheirOwnBackendOnly runs
// 'investigate --adaptive' against five backends: each receives its own
// tenant and credential headers, no backend receives another's, and the
// value never reaches the report or the debug log.
func TestInvestigateProbesSendConfiguredHeadersToTheirOwnBackendOnly(t *testing.T) {
	lokiSrv, promSrv, tempoSrv, esSrv, jaegerSrv := newHeaderBackend(t), newHeaderBackend(t), newHeaderBackend(t), newHeaderBackend(t), newHeaderBackend(t)
	auth := headerFile(t, 0o600, "# gateway credential", "Authorization: "+probeSecret)
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{
		"investigate", "deployment/checkout", "--file", "../../testdata/replay.json", "--adaptive", "--max-steps", "3", "-o", "json", "--debug",
		"--loki-endpoint", lokiSrv.URL, "--loki-header", "X-Scope-OrgID: logs-tenant", "--loki-header-file", auth,
		"--prometheus-endpoint", promSrv.URL, "--prometheus-header", "X-Scope-OrgID=metrics-tenant",
		"--tempo-endpoint", tempoSrv.URL, "--tempo-header-file", auth,
		"--elasticsearch-endpoint", esSrv.URL, "--elasticsearch-index", "logs-*", "--elasticsearch-header-file", auth,
		"--jaeger-endpoint", jaegerSrv.URL, "--jaeger-header", "X-Scope-OrgID: traces-tenant",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	lokiSrv.assertHeaders(t, "loki", "logs-tenant", probeSecret)
	promSrv.assertHeaders(t, "prometheus", "metrics-tenant", "")
	tempoSrv.assertHeaders(t, "tempo", "", probeSecret)
	esSrv.assertHeaders(t, "elasticsearch", "", probeSecret)
	jaegerSrv.assertHeaders(t, "jaeger", "traces-tenant", "")
	assertNoSecret(t, "report", out.String())
	assertNoSecret(t, "log", errOut.String())
	if !strings.Contains(errOut.String(), "loki probe sends request headers: Authorization, X-Scope-Orgid") {
		t.Fatalf("debug log does not name the loki headers:\n%s", errOut.String())
	}
}

// TestScanSaturationProbeSendsHeadersAndLogsNamesOnlyAtDebug covers the
// --prometheus-endpoint saturation probe of scan/replay.
func TestScanSaturationProbeSendsHeadersAndLogsNamesOnlyAtDebug(t *testing.T) {
	srv := newHeaderBackend(t)
	file := headerFile(t, 0o400, "X-Scope-OrgID: metrics-tenant", "Authorization: "+probeSecret)
	for _, debug := range []bool{false, true} {
		args := []string{"replay", "--file", "../../testdata/replay.json", "-o", "json", "--prometheus-endpoint", srv.URL, "--prometheus-header-file", file}
		if debug {
			args = append(args, "--debug")
		}
		var out, errOut bytes.Buffer
		if code := Execute(context.Background(), args, &out, &errOut); code != 0 {
			t.Fatalf("exit %d: %s", code, errOut.String())
		}
		srv.assertHeaders(t, "prometheus", "metrics-tenant", probeSecret)
		assertNoSecret(t, "report", out.String())
		assertNoSecret(t, "log", errOut.String())
		if named := strings.Contains(errOut.String(), "prometheus probe sends request headers: Authorization, X-Scope-Orgid"); named != debug {
			t.Fatalf("debug=%v: header names logged=%v:\n%s", debug, named, errOut.String())
		}
	}
}

// TestProbeHeaderFlagsAreValidatedBeforeAnyRequest: unsafe names, CR/LF,
// a readable-by-others file and headers without an endpoint all exit 2
// without echoing the value and without contacting the backend.
func TestProbeHeaderFlagsAreValidatedBeforeAnyRequest(t *testing.T) {
	srv := newHeaderBackend(t)
	base := []string{"replay", "--file", "../../testdata/replay.json", "-o", "json"}
	cases := map[string][]string{
		"host":                {"--prometheus-endpoint", srv.URL, "--prometheus-header", "Host: s3cr3t.example"},
		"content-length":      {"--prometheus-endpoint", srv.URL, "--prometheus-header", "Content-Length: 5"},
		"transfer-encoding":   {"--prometheus-endpoint", srv.URL, "--prometheus-header", "Transfer-Encoding: chunked"},
		"connection":          {"--prometheus-endpoint", srv.URL, "--prometheus-header", "Connection: close"},
		"CRLF injection":      {"--prometheus-endpoint", srv.URL, "--prometheus-header", "X-Scope-OrgID: s3cr3t\r\nX-Admin: 1"},
		"LF injection":        {"--prometheus-endpoint", srv.URL, "--prometheus-header", "X-Scope-OrgID: s3cr3t\nX-Admin: 1"},
		"bad name":            {"--prometheus-endpoint", srv.URL, "--prometheus-header", "X Scope: s3cr3t"},
		"world-readable file": {"--prometheus-endpoint", srv.URL, "--prometheus-header-file", headerFile(t, 0o644, "Authorization: "+probeSecret)},
		"group-writable file": {"--prometheus-endpoint", srv.URL, "--prometheus-header-file", headerFile(t, 0o660, "Authorization: "+probeSecret)},
		"missing file":        {"--prometheus-endpoint", srv.URL, "--prometheus-header-file", filepath.Join(t.TempDir(), "absent")},
		"no endpoint":         {"--prometheus-header", "X-Scope-OrgID: s3cr3t"},
		"investigate no loki": {"--loki-header", "X-Scope-OrgID: s3cr3t"},
	}
	for name, extra := range cases {
		t.Run(name, func(t *testing.T) {
			args := append(append([]string{}, base...), extra...)
			if name == "investigate no loki" {
				args = append([]string{"investigate", "deployment/checkout"}, args[1:]...)
			}
			var out, errOut bytes.Buffer
			if code := Execute(context.Background(), args, &out, &errOut); code != 2 {
				t.Fatalf("exit %d, want 2: %s", code, errOut.String())
			}
			assertNoSecret(t, "error", errOut.String()+out.String())
		})
	}
	if srv.requests != 0 {
		t.Fatalf("an invalid header configuration reached the backend %d time(s)", srv.requests)
	}
}

// TestServerProbeOptionsCarryHeaders covers the shared mcp, mcp serve-http
// and a2a-serve flag set, and serve's validation.
func TestServerProbeOptionsCarryHeaders(t *testing.T) {
	lokiSrv, promSrv, tempoSrv := newHeaderBackend(t), newHeaderBackend(t), newHeaderBackend(t)
	auth := headerFile(t, 0o440, "Authorization: "+probeSecret)
	var stderr bytes.Buffer
	opts, err := buildToolOptions(t, &stderr,
		"--loki-endpoint", lokiSrv.URL, "--loki-header", "X-Scope-OrgID: logs-tenant",
		"--prometheus-endpoint", promSrv.URL, "--prometheus-header-file", auth,
		"--tempo-endpoint", tempoSrv.URL, "--tempo-header", "X-Scope-OrgID: traces-tenant", "--tempo-header-file", auth,
		"--elasticsearch-endpoint", "http://127.0.0.1:1", "--elasticsearch-index", "logs", "--elasticsearch-header", "X-Scope-OrgID: es",
		"--jaeger-endpoint", "http://127.0.0.1:1", "--jaeger-header", "X-Scope-OrgID: j",
	)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := opts.LokiClient.Labels(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := opts.PrometheusClient.Query(ctx, "1", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := opts.TempoClient.Search(ctx, "{}", time.Time{}, time.Time{}, 1); err != nil {
		t.Fatal(err)
	}
	lokiSrv.assertHeaders(t, "loki", "logs-tenant", "")
	promSrv.assertHeaders(t, "prometheus", "", probeSecret)
	tempoSrv.assertHeaders(t, "tempo", "traces-tenant", probeSecret)
	if opts.ElasticsearchClient.Headers["X-Scope-Orgid"] != "es" || opts.JaegerClient.Headers["X-Scope-Orgid"] != "j" {
		t.Fatalf("elasticsearch/jaeger headers not set: %v %v", opts.ElasticsearchClient.Headers, opts.JaegerClient.Headers)
	}
	assertNoSecret(t, "stderr", stderr.String())

	tokenFile := filepath.Join(t.TempDir(), "token.json")
	if err := localapi.GenerateToken(tokenFile); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"serve", "--token-file", tokenFile, "--listen", "127.0.0.1:0", "--tempo-endpoint", tempoSrv.URL, "--tempo-header", "Host: s3cr3t"},
		{"serve", "--token-file", tokenFile, "--listen", "127.0.0.1:0", "--jaeger-header", "X-Scope-OrgID: s3cr3t"},
		{"mcp", "--loki-endpoint", lokiSrv.URL, "--loki-header", "X-Scope-OrgID: s3cr3t\r\nX: y"},
		{"a2a-serve", "--token-file", tokenFile, "--public-url", "http://127.0.0.1:0/a2a", "--prometheus-endpoint", promSrv.URL, "--prometheus-header-file", headerFile(t, 0o604, "Authorization: "+probeSecret)},
	} {
		var out, errOut bytes.Buffer
		if code := Execute(context.Background(), args, &out, &errOut); code != 2 {
			t.Fatalf("%v: exit %d, want 2: %s", args[0], code, errOut.String())
		}
		assertNoSecret(t, args[0]+" error", errOut.String()+out.String())
	}
}

// TestDoctorChecksSendHeaders: doctor's telemetry checks use the same
// headers, and an invalid header is a failing check that names no value.
func TestDoctorChecksSendHeaders(t *testing.T) {
	ctx := context.Background()
	auth := headerFile(t, 0o600, "Authorization: "+probeSecret)
	flags := func(backend string, inline ...string) *probeHeaderFlags {
		return &probeHeaderFlags{backend: backend, inline: inline, file: auth}
	}
	lokiSrv, promSrv, tempoSrv, esSrv, jaegerSrv := newHeaderBackend(t), newHeaderBackend(t), newHeaderBackend(t), newHeaderBackend(t), newHeaderBackend(t)
	for _, c := range []doctorCheck{
		checkLoki(ctx, lokiSrv.URL, flags("loki", "X-Scope-OrgID: t")),
		checkPrometheus(ctx, promSrv.URL, flags("prometheus", "X-Scope-OrgID: t")),
		checkTempo(ctx, tempoSrv.URL, flags("tempo", "X-Scope-OrgID: t")),
		checkElasticsearch(ctx, esSrv.URL, "logs", flags("elasticsearch", "X-Scope-OrgID: t")),
		checkJaeger(ctx, jaegerSrv.URL, flags("jaeger", "X-Scope-OrgID: t")),
	} {
		if c.Status != doctorOK {
			t.Fatalf("%s: %s %s", c.Name, c.Status, c.Detail)
		}
	}
	for name, b := range map[string]*headerBackend{"loki": lokiSrv, "prometheus": promSrv, "tempo": tempoSrv, "elasticsearch": esSrv, "jaeger": jaegerSrv} {
		b.assertHeaders(t, name, "t", probeSecret)
	}
	bad := checkLoki(ctx, lokiSrv.URL, &probeHeaderFlags{backend: "loki", inline: []string{"X-Scope-OrgID: s3cr3t\nX: y"}})
	if bad.Status != doctorFail || !strings.Contains(bad.Detail, "--loki-header") {
		t.Fatalf("invalid header: %s %s", bad.Status, bad.Detail)
	}
	assertNoSecret(t, "doctor detail", bad.Detail)
	if fixed := withFixes([]doctorCheck{bad}, nil)[0]; !strings.Contains(fixed.Fix, "--loki-header") {
		t.Fatalf("fix does not point at the header flags: %q", fixed.Fix)
	}
	if orphan := checkTempo(ctx, "", &probeHeaderFlags{backend: "tempo", inline: []string{"X-Scope-OrgID: t"}}); orphan.Status != doctorFail {
		t.Fatalf("headers without endpoint: %s %s", orphan.Status, orphan.Detail)
	}
}

// TestProbeClientsDoNotFollowRedirectsWithHeaders: a backend redirecting
// to another host never receives the configured headers, because every
// probe client refuses redirects.
func TestProbeClientsDoNotFollowRedirectsWithHeaders(t *testing.T) {
	other := newHeaderBackend(t)
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.RequestURI(), http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redirect.Close)
	headers := map[string]string{"Authorization": probeSecret, "X-Scope-Orgid": "t"}
	ctx := context.Background()
	calls := map[string]func() error{}
	if c, err := loki.New(redirect.URL, 5*time.Second); err == nil {
		c.Headers = headers
		calls["loki"] = func() error { _, err := c.Labels(ctx); return err }
	}
	if c, err := prometheus.New(redirect.URL, 5*time.Second); err == nil {
		c.Headers = headers
		calls["prometheus"] = func() error { _, err := c.Query(ctx, "1", time.Time{}); return err }
	}
	if c, err := tempo.New(redirect.URL, 5*time.Second); err == nil {
		c.Headers = headers
		calls["tempo"] = func() error { _, err := c.Search(ctx, "{}", time.Time{}, time.Time{}, 1); return err }
	}
	if c, err := elasticsearch.New(redirect.URL, "logs", 5*time.Second); err == nil {
		c.Headers = headers
		calls["elasticsearch"] = func() error { _, err := c.Search(ctx, "*", time.Time{}, time.Time{}, 1); return err }
	}
	if c, err := jaeger.New(redirect.URL, 5*time.Second); err == nil {
		c.Headers = headers
		calls["jaeger"] = func() error { _, err := c.Services(ctx); return err }
	}
	if len(calls) != 5 {
		t.Fatalf("built %d clients", len(calls))
	}
	for name, call := range calls {
		err := call()
		if err == nil {
			t.Fatalf("%s followed a cross-host redirect", name)
		}
		assertNoSecret(t, name+" error", err.Error())
	}
	if other.requests != 0 {
		t.Fatalf("the redirect target received %d request(s)", other.requests)
	}
}
