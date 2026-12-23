package telemetryprobes

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

const secret = "Bearer operator-s3cr3t"

// recorder is an httptest backend recording the tenant and Authorization
// header of every request.
func recorder(t *testing.T) (*httptest.Server, func() (int, []string)) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Header.Get("X-Scope-OrgID")+"|"+r.Header.Get("Authorization"))
		mu.Unlock()
		switch p := r.URL.Path; {
		case strings.HasSuffix(p, "/labels"):
			fmt.Fprint(w, `{"status":"success","data":["namespace"]}`)
		case strings.Contains(p, "/api/v1/query"):
			fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
		default:
			fmt.Fprint(w, `{"traces":[]}`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() (int, []string) {
		mu.Lock()
		defer mu.Unlock()
		return len(seen), append([]string(nil), seen...)
	}
}

func privateFile(t *testing.T, mode os.FileMode, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "headers")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestBuildSendsEachBackendItsOwnHeaders is the operator's Investigation
// probe path: every probe carries its backend's headers and only those.
func TestBuildSendsEachBackendItsOwnHeaders(t *testing.T) {
	lokiSrv, lokiSeen := recorder(t)
	promSrv, promSeen := recorder(t)
	tempoSrv, tempoSeen := recorder(t)
	file := privateFile(t, 0o440, "Authorization: "+secret+"\n")
	set, err := Build(Config{
		Loki:       Endpoint{URL: lokiSrv.URL, Header: []string{"X-Scope-OrgID: logs"}, HeaderFile: file},
		Prometheus: Endpoint{URL: promSrv.URL, Header: []string{"X-Scope-OrgID: metrics"}},
		Tempo:      Endpoint{URL: tempoSrv.URL, HeaderFile: file},
		LogLimit:   10, TraceLimit: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	probes := set.For(ctx, domain.ResourceRef{Kind: "Deployment", Namespace: "demo", Name: "checkout"})
	if len(probes) != 3 {
		t.Fatalf("%d probes", len(probes))
	}
	for _, p := range probes {
		if _, err := p.Probe.Query(ctx, p.Query, p.Limit); err != nil {
			t.Fatalf("%s: %v", p.Name, err)
		}
	}
	for name, c := range map[string]struct {
		seen func() (int, []string)
		want string
	}{"loki": {lokiSeen, "logs|" + secret}, "prometheus": {promSeen, "metrics|"}, "tempo": {tempoSeen, "|" + secret}} {
		n, seen := c.seen()
		if n == 0 {
			t.Fatalf("%s: no request", name)
		}
		for _, s := range seen {
			if s != c.want {
				t.Fatalf("%s: got headers %q", name, s)
			}
		}
	}
	names := set.HeaderNames()
	if strings.Join(names["loki"], ",") != "Authorization,X-Scope-Orgid" || strings.Join(names["prometheus"], ",") != "X-Scope-Orgid" {
		t.Fatalf("names %v", names)
	}
	if strings.Contains(fmt.Sprint(names), "s3cr3t") {
		t.Fatal("HeaderNames exposes a value")
	}
}

func TestBuildRejectsUnsafeHeaderConfiguration(t *testing.T) {
	cases := map[string]Config{
		"no endpoint":     {Tempo: Endpoint{Header: []string{"X-Scope-OrgID: s3cr3t"}}},
		"forbidden name":  {Loki: Endpoint{URL: "http://127.0.0.1:1", Header: []string{"Transfer-Encoding: s3cr3t"}}},
		"CRLF":            {Loki: Endpoint{URL: "http://127.0.0.1:1", Header: []string{"X-Scope-OrgID: s3cr3t\r\nX: y"}}},
		"world-readable":  {Prometheus: Endpoint{URL: "http://127.0.0.1:1", HeaderFile: privateFile(t, 0o644, "Authorization: "+secret+"\n")}},
		"bad endpoint":    {Prometheus: Endpoint{URL: "ftp://x", Header: []string{"X-Scope-OrgID: s3cr3t"}}},
		"flag and file":   {Prometheus: Endpoint{URL: "http://127.0.0.1:1", Header: []string{"authorization: s3cr3t"}, HeaderFile: privateFile(t, 0o600, "Authorization: "+secret+"\n")}},
		"host from file":  {Tempo: Endpoint{URL: "http://127.0.0.1:1", HeaderFile: privateFile(t, 0o600, "Host: s3cr3t\n")}},
		"empty from file": {Tempo: Endpoint{URL: "http://127.0.0.1:1", HeaderFile: privateFile(t, 0o600, "\n# nothing\n")}},
	}
	for name, c := range cases {
		_, err := Build(c)
		if err == nil {
			t.Fatalf("%s: accepted", name)
		}
		if strings.Contains(err.Error(), "s3cr3t") {
			t.Fatalf("%s: error echoes the value: %v", name, err)
		}
	}
	if set, err := Build(Config{}); err != nil || !set.Empty() {
		t.Fatalf("empty config: %v", err)
	}
}
