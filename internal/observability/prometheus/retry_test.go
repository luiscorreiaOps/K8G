package prometheus

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// dropFirst closes the first n connections without an HTTP response, the
// way a load balancer or tunnel drops a connection.
func dropFirst(t *testing.T, n int32, calls *int32) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(calls, 1) <= n {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				conn.Close()
			}
			return
		}
		w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestQueryRetriesOneDroppedConnection(t *testing.T) {
	var calls int32
	c, err := New(dropFirst(t, 1, &calls), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Query(context.Background(), "up", time.Time{}); err != nil {
		t.Fatalf("one dropped connection must be retried: %v", err)
	}
	if n := atomic.LoadInt32(&calls); n != 2 {
		t.Fatalf("calls = %d, want 2", n)
	}
}

func TestQueryReportsPersistentFailureWithoutURL(t *testing.T) {
	var calls int32
	c, err := New(dropFirst(t, 10, &calls), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Query(context.Background(), `sum(rate(container_cpu_usage_seconds_total[5m]))`, time.Time{})
	if err == nil {
		t.Fatal("expected an error after the single retry")
	}
	if n := atomic.LoadInt32(&calls); n != 2 {
		t.Fatalf("calls = %d, want exactly one retry", n)
	}
	if strings.Contains(err.Error(), "container_cpu_usage") || strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("error must not embed the request URL: %v", err)
	}
}

func TestQueryDoesNotRetryHTTPErrors(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(`{"status":"error","error":"bad query"}`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Query(context.Background(), "up{", time.Time{}); err == nil {
		t.Fatal("expected the HTTP error to surface")
	}
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Fatalf("an HTTP response must never be retried; calls = %d", n)
	}
}
