package telemetry

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/logx"
	collectorlogs "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/proto"
)

// TestLogWriterExportsTheLocalLineWithoutColors checks the tee end to end:
// the local sink gets the line byte for byte, colors included, and the
// collector gets the same text and severity without the terminal colors.
func TestLogWriterExportsTheLocalLineWithoutColors(t *testing.T) {
	var mu sync.Mutex
	var got []*collectorlogs.ExportLogsServiceRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var reader io.Reader = r.Body
		if r.Header.Get("Content-Encoding") == "gzip" {
			gz, err := gzip.NewReader(r.Body)
			if err != nil {
				t.Error(err)
				return
			}
			reader = gz
		}
		raw, _ := io.ReadAll(reader)
		req := &collectorlogs.ExportLogsServiceRequest{}
		if err := proto.Unmarshal(raw, req); err != nil {
			t.Error(err)
		}
		mu.Lock()
		got = append(got, req)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/x-protobuf")
	}))
	defer server.Close()

	var local bytes.Buffer
	writer, err := NewLogWriter(context.Background(), server.URL, "test", &local)
	if err != nil {
		t.Fatal(err)
	}
	colored := "2026-12-27T03:05:42.306Z  \x1b[33mWARN\x1b[0m  [scan]  a \\x1b[31m escaped message\n"
	if _, err := writer.WriteLevel(logx.Warn, []byte(colored)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if local.String() != colored {
		t.Fatalf("the local sink must get the line unchanged, got %q", local.String())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) == 0 || len(got[0].GetResourceLogs()) == 0 {
		t.Fatal("nothing was exported")
	}
	record := got[0].GetResourceLogs()[0].GetScopeLogs()[0].GetLogRecords()[0]
	want := "2026-12-27T03:05:42.306Z  WARN  [scan]  a \\x1b[31m escaped message\n"
	if body := record.GetBody().GetStringValue(); body != want {
		t.Fatalf("expected the exported body without terminal colors and with the escaped text intact:\n got %q\nwant %q", body, want)
	}
	if record.GetSeverityText() != "warn" && record.GetSeverityText() != "WARN" {
		t.Fatalf("unexpected severity text %q", record.GetSeverityText())
	}
	if record.GetSeverityNumber() < 13 || record.GetSeverityNumber() > 16 {
		t.Fatalf("expected a WARN severity number, got %d", record.GetSeverityNumber())
	}
}
