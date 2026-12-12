package grafana

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestNewRejectsInvalidBaseURL(t *testing.T) {
	for _, bad := range []string{"", "not-a-url", "ftp://example.com", "http://user:pass@example.com"} {
		if _, err := New(bad, "token", 0); err == nil {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}
	if _, err := New("http://grafana.monitoring.svc:3000", "token", 0); err != nil {
		t.Fatalf("expected a plain in-cluster http URL to be accepted: %v", err)
	}
}

func TestListAlertRulesSendsBearerTokenAndDecodesGroups(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/prometheus/grafana/api/v1/rules" {
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer sa-token-123" {
			t.Fatalf("expected bearer token forwarded, got %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"success","data":{"groups":[
			{"name":"g1","file":"folder-a","rules":[
				{"name":"HighMemory","state":"firing","health":"ok","activeAt":"2026-01-01T00:00:00Z","labels":{"namespace":"demo"},"lastEvaluation":"2026-01-01T00:05:00Z"},
				{"name":"LowDisk","state":"inactive","health":"ok"}
			]}
		]}}`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, "sa-token-123", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	rules, err := c.ListAlertRules(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 2 {
		t.Fatalf("expected 2 rules, got %d: %+v", len(rules), rules)
	}
	if rules[0].Name != "HighMemory" || rules[0].State != "firing" || rules[0].Folder != "folder-a" || rules[0].Labels["namespace"] != "demo" {
		t.Fatalf("unexpected first rule: %+v", rules[0])
	}
	if rules[1].State != "inactive" {
		t.Fatalf("unexpected second rule: %+v", rules[1])
	}
}

func TestListAlertRulesPropagatesServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("forbidden"))
	}))
	defer srv.Close()
	c, err := New(srv.URL, "bad-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ListAlertRules(context.Background()); err == nil {
		t.Fatal("expected a non-200 response to surface as an error")
	}
}

func TestSearchDashboardsDecodesHitsAndBoundsLimit(t *testing.T) {
	var gotLimit, gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/search" {
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		gotLimit = r.URL.Query().Get("limit")
		gotQuery = r.URL.Query().Get("query")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"uid":"abc123","title":"Checkout overview","url":"/d/abc123/checkout-overview","folderTitle":"Team A","tags":["checkout"]}]`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, "sa-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	hits, err := c.SearchDashboards(context.Background(), "checkout", 500)
	if err != nil {
		t.Fatal(err)
	}
	if gotLimit != "100" {
		t.Fatalf("expected limit to be capped at 100, got %q", gotLimit)
	}
	if gotQuery != "checkout" {
		t.Fatalf("expected query to be forwarded, got %q", gotQuery)
	}
	if len(hits) != 1 || hits[0].UID != "abc123" || hits[0].Title != "Checkout overview" {
		t.Fatalf("unexpected hits: %+v", hits)
	}
}

func TestDashboardLinkJoinsBaseURLAndPathCorrectly(t *testing.T) {
	hit := DashboardHit{UID: "abc123", URL: "/d/abc123/checkout-overview"}
	cases := []struct{ base, want string }{
		{"http://grafana.monitoring.svc:3000", "http://grafana.monitoring.svc:3000/d/abc123/checkout-overview"},
		{"http://grafana.monitoring.svc:3000/", "http://grafana.monitoring.svc:3000/d/abc123/checkout-overview"},
	}
	for _, c := range cases {
		if got := DashboardLink(c.base, hit); got != c.want {
			t.Fatalf("base=%q: got %q, want %q", c.base, got, c.want)
		}
	}
}

func TestListDatasourcesDecodesUIDNameAndType(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/datasources" {
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{"id":1,"uid":"loki-uid","name":"Loki","type":"loki"},
			{"id":2,"uid":"prom-uid","name":"Prometheus","type":"prometheus"}
		]`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, "sa-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ds, err := c.ListDatasources(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(ds) != 2 || ds[0] != (Datasource{UID: "loki-uid", Name: "Loki", Type: "loki"}) || ds[1] != (Datasource{UID: "prom-uid", Name: "Prometheus", Type: "prometheus"}) {
		t.Fatalf("unexpected datasources: %+v", ds)
	}
}

func TestListDatasourcesPropagatesServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("forbidden"))
	}))
	defer srv.Close()
	c, err := New(srv.URL, "bad-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ListDatasources(context.Background()); err == nil {
		t.Fatal("expected a non-200 response to surface as an error")
	}
}

func TestProxyURLJoinsBaseURLAndUIDCorrectly(t *testing.T) {
	cases := []struct{ base, want string }{
		{"http://grafana.monitoring.svc:3000", "http://grafana.monitoring.svc:3000/api/datasources/proxy/uid/loki-uid"},
		{"http://grafana.monitoring.svc:3000/", "http://grafana.monitoring.svc:3000/api/datasources/proxy/uid/loki-uid"},
	}
	for _, c := range cases {
		client, err := New(c.base, "", time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if got := client.ProxyURL("loki-uid"); got != c.want {
			t.Fatalf("base=%q: got %q, want %q", c.base, got, c.want)
		}
	}
}

func TestSearchDashboardsSendsCustomHeadersAndTokenTakesPrecedence(t *testing.T) {
	var gotCustom, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCustom = r.Header.Get("X-Extra-Header")
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, "sa-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.Headers = map[string]string{"X-Extra-Header": "value", "Authorization": "Bearer should-be-overridden"}
	if _, err := c.SearchDashboards(context.Background(), "", 10); err != nil {
		t.Fatal(err)
	}
	if gotCustom != "value" {
		t.Fatalf("expected custom header forwarded, got %q", gotCustom)
	}
	if gotAuth != "Bearer sa-token" {
		t.Fatalf("expected Token to take precedence over a conflicting custom header, got %q", gotAuth)
	}
}
