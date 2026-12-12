package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestQueryGrafanaDatasourcesListsUIDNameAndType proves 'query grafana
// datasources' reaches grafana.Client.ListDatasources and renders its
// result, the same way the pre-existing alert-rules/dashboards
// subcommands already do.
func TestQueryGrafanaDatasourcesListsUIDNameAndType(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/datasources" {
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer sa-token" {
			t.Fatalf("expected bearer token forwarded, got %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"uid":"loki-uid","name":"Loki","type":"loki"}]`))
	}))
	defer srv.Close()
	out := &bytes.Buffer{}
	output := "json"
	cmd := queryCommand(out, &output)
	cmd.SetArgs([]string{"grafana", "datasources", "--url", srv.URL, "--token", "sa-token"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"uid": "loki-uid"`) || !strings.Contains(out.String(), `"type": "loki"`) {
		t.Fatalf("unexpected output: %s", out.String())
	}
}

// TestQueryGrafanaQueryDatasourceLokiProxiesThroughGrafana proves
// 'query grafana query-datasource --type loki' builds Grafana's own
// datasource-proxy URL (/api/datasources/proxy/uid/<uid>/...), reuses
// internal/observability/loki's own already-tested decoder against it,
// and forwards the Grafana bearer token -- never a second, approximate
// decoder for Loki's wire format.
func TestQueryGrafanaQueryDatasourceLokiProxiesThroughGrafana(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/datasources/proxy/uid/loki-uid/loki/api/v1/query" {
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer sa-token" {
			t.Fatalf("expected bearer token forwarded through the proxy, got %q", got)
		}
		if got := r.URL.Query().Get("query"); got != `{app="checkout"}` {
			t.Fatalf("unexpected query %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"streams","result":[
			{"stream":{"app":"checkout"},"values":[["1","OOMKilled"]]}
		]}}`))
	}))
	defer srv.Close()
	out := &bytes.Buffer{}
	output := "json"
	cmd := queryCommand(out, &output)
	cmd.SetArgs([]string{"grafana", "query-datasource", "--url", srv.URL, "--token", "sa-token", "--uid", "loki-uid", "--type", "loki", "--query", `{app="checkout"}`})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Streams []struct {
			Entries []struct{ Line string } `json:"entries"`
		} `json:"streams"`
	}
	if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid output: %v: %s", err, out.String())
	}
	if len(decoded.Streams) != 1 || len(decoded.Streams[0].Entries) != 1 || decoded.Streams[0].Entries[0].Line != "OOMKilled" {
		t.Fatalf("unexpected decoded result: %+v", decoded)
	}
}

// TestQueryGrafanaQueryDatasourceRejectsUnsupportedType proves this
// never guesses at a wire format it has no decoder for.
func TestQueryGrafanaQueryDatasourceRejectsUnsupportedType(t *testing.T) {
	out := &bytes.Buffer{}
	output := "json"
	cmd := queryCommand(out, &output)
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	cmd.SetArgs([]string{"grafana", "query-datasource", "--url", "http://127.0.0.1:1", "--uid", "x", "--type", "elasticsearch", "--query", "x"})
	if err := cmd.Execute(); err == nil {
		t.Fatal("expected an unsupported --type to be rejected")
	}
}
