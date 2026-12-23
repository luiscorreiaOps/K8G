package logx

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func fixed(l *Logger, at time.Time) { l.core.now = func() time.Time { return at } }

func TestPrettyLinesCarryTimeLevelComponentAndMarker(t *testing.T) {
	var out bytes.Buffer
	l := New(&out, Options{Level: Debug}).Named("mcp-http")
	fixed(l, time.Date(2026, 12, 21, 10, 0, 5, 456e6, time.UTC))
	l.Debugf("GET /mcp -> %d", 200)
	l.Infof("listening on %s", "127.0.0.1:8110")
	l.Warnf("slow")
	l.Errorf("boom\nforged line")
	want := "" +
		"2026-12-21T10:00:05.456Z  DEBUG  [mcp-http]         .. GET /mcp -> 200\n" +
		"2026-12-21T10:00:05.456Z  INFO   [mcp-http]         :: listening on 127.0.0.1:8110\n" +
		"2026-12-21T10:00:05.456Z  WARN   [mcp-http]         !! slow\n" +
		"2026-12-21T10:00:05.456Z  ERROR  [mcp-http]         XX boom | forged line\n"
	if out.String() != want {
		t.Fatalf("got:\n%s\nwant:\n%s", out.String(), want)
	}
}

func TestLevelFiltersAndNilLoggerDiscards(t *testing.T) {
	var out bytes.Buffer
	l := New(&out, Options{Level: Warn})
	l.Debugf("x")
	l.Infof("x")
	l.Banner("x")
	l.Section("x")
	if out.Len() != 0 {
		t.Fatalf("below-level events written: %q", out.String())
	}
	var none *Logger
	none.Infof("x")
	none.Named("y").WarnEvery("c", "x")
	none.Banner("x", F("k", "v"))
	if New(nil, Options{}) != nil {
		t.Fatal("a nil writer must give the discarding nil logger")
	}
}

func TestWarnEveryIsRateLimitedPerComponentAndCondition(t *testing.T) {
	var out bytes.Buffer
	root := New(&out, Options{Interval: time.Minute})
	clock := time.Unix(1000, 0)
	root.core.now = func() time.Time { return clock }
	mcp, api := root.Named("mcp-http"), root.Named("local-api")
	for i := 0; i < 5; i++ {
		mcp.WarnEvery("rate", "request rate limit reached")
	}
	api.WarnEvery("rate", "request rate limit reached")
	mcp.WarnEvery("sessions", "session limit reached")
	clock = clock.Add(time.Minute)
	mcp.WarnEvery("rate", "request rate limit reached")
	got := out.String()
	for _, want := range []string{"[mcp-http]         !! request rate limit reached\n", "[local-api]        !! request rate limit reached\n", "!! session limit reached\n", "!! request rate limit reached (4 more in the last 1m0s)\n"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in:\n%s", want, got)
		}
	}
	if n := strings.Count(got, "\n"); n != 4 {
		t.Fatalf("want 4 lines, got %d:\n%s", n, got)
	}
}

func TestBannerSectionAndClosingFrameARun(t *testing.T) {
	var out bytes.Buffer
	l := New(&out, Options{})
	fixed(l, time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC))
	l.Banner("K8G mcp serve-http", F("version", "dev"), F("listen", "127.0.0.1:8110"))
	l.Section("shutdown requested")
	l.Closing("mcp serve-http stopped after 1m0s")
	lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
	if !strings.HasPrefix(lines[0], "=== K8G mcp serve-http ===") || len(lines[0]) != width {
		t.Fatalf("banner title: %q", lines[0])
	}
	if lines[1] != "  version  dev" || lines[2] != "  listen   127.0.0.1:8110" {
		t.Fatalf("aligned fields: %q %q", lines[1], lines[2])
	}
	if lines[3] != strings.Repeat("=", width) {
		t.Fatalf("banner rule: %q", lines[3])
	}
	if !strings.HasPrefix(lines[4], "--- 2026-12-21T10:00:00Z  shutdown requested ---") || !strings.HasPrefix(lines[5], "=== mcp serve-http stopped after 1m0s ===") {
		t.Fatalf("section/closing: %q %q", lines[4], lines[5])
	}
}

func TestJSONEventsAreOneObjectPerLine(t *testing.T) {
	var out bytes.Buffer
	l := New(&out, Options{Format: JSON}).Named("a2a")
	l.Banner("K8G a2a-serve", F("listen", "127.0.0.1:8097"), F("public url", "https://x/a2a"))
	l.WarnEvery("push", "push failed: %s", "boom\nx")
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var event map[string]string
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatalf("not JSON: %q", line)
		}
		if event["component"] != "a2a" || event["time"] == "" || event["level"] == "" {
			t.Fatalf("missing fields: %v", event)
		}
	}
	if !strings.Contains(out.String(), `"listen":"127.0.0.1:8097"`) || !strings.Contains(out.String(), `"public_url":"https://x/a2a"`) {
		t.Fatalf("banner fields must be JSON fields: %s", out.String())
	}
}

func TestColorOnlyColorsTheLevel(t *testing.T) {
	var out bytes.Buffer
	l := New(&out, Options{Color: true})
	l.Warnf("x")
	if !strings.Contains(out.String(), "\x1b[33mWARN \x1b[0m") {
		t.Fatalf("got %q", out.String())
	}
	out.Reset()
	New(&out, Options{Color: true, Format: JSON}).Warnf("x")
	if strings.Contains(out.String(), "\x1b[") {
		t.Fatal("JSON must never carry color codes")
	}
}

func TestAccessLogDebugLinesAndWarnings(t *testing.T) {
	status := http.StatusTeapot
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) })
	var out bytes.Buffer
	serve := func(l *Logger) {
		AccessLog(l, next).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/v1/scan?token=secret", nil))
	}
	serve(New(&out, Options{}))
	if out.Len() != 0 {
		t.Fatalf("info level must not log ordinary requests: %q", out.String())
	}
	serve(New(&out, Options{Level: Debug}).Named("local-api"))
	if !strings.Contains(out.String(), "GET /v1/scan -> 418 in ") || !strings.Contains(out.String(), "(from 192.0.2.1)") || strings.Contains(out.String(), "secret") {
		t.Fatalf("got %q", out.String())
	}
	out.Reset()
	info := New(&out, Options{}).Named("local-api")
	status = http.StatusUnauthorized
	serve(info)
	serve(info)
	status = http.StatusServiceUnavailable
	serve(info)
	got := out.String()
	if strings.Count(got, "\n") != 2 || !strings.Contains(got, "!! GET /v1/scan rejected with 401") || !strings.Contains(got, "from 192.0.2.1") || !strings.Contains(got, "!! GET /v1/scan answered 503") {
		t.Fatalf("got %q", got)
	}
	if AccessLog(nil, next) == nil {
		t.Fatal("nil logger must return next")
	}
}

func TestDuration(t *testing.T) {
	for d, want := range map[time.Duration]string{1234 * time.Nanosecond: "1µs", 1500 * time.Microsecond: "2ms", 90 * time.Second: "1m30s"} {
		if got := Duration(d).String(); got != want {
			t.Errorf("Duration(%s) = %s, want %s", d, got, want)
		}
	}
}

func TestParse(t *testing.T) {
	if l, err := ParseLevel("WARNING"); err != nil || l != Warn {
		t.Fatal(l, err)
	}
	if _, err := ParseLevel("loud"); err == nil {
		t.Fatal("unknown level accepted")
	}
	if f, err := ParseFormat("json"); err != nil || f != JSON {
		t.Fatal(f, err)
	}
	if _, err := ParseFormat("xml"); err == nil {
		t.Fatal("unknown format accepted")
	}
}

func TestServerErrorLogLevels(t *testing.T) {
	var out bytes.Buffer
	sl := ServerErrorLog(New(&out, Options{}).Named("a2a"))
	sl.Printf("http: TLS handshake error from 10.0.0.1:5000: EOF")
	sl.Printf("http: panic serving 10.0.0.1:5000: boom")
	if strings.Contains(out.String(), "TLS handshake") || !strings.Contains(out.String(), "WARN   [a2a]              !! http: panic serving") {
		t.Fatalf("got %q", out.String())
	}
}

func TestLogWritesStructuredFields(t *testing.T) {
	var pretty, js bytes.Buffer
	New(&pretty, Options{}).Named("op").Log(Info, "reconciled", F("name", "inv-1"), F("reason", "two words"))
	if got := pretty.String(); !strings.Contains(got, `reconciled  name=inv-1  reason="two words"`) {
		t.Fatalf("pretty fields: %q", got)
	}
	New(&js, Options{Format: JSON}).Named("op").Log(Warn, "slow", F("took", "3s"))
	var event map[string]any
	if err := json.Unmarshal(js.Bytes(), &event); err != nil || event["took"] != "3s" || event["level"] != "warn" {
		t.Fatalf("json fields: %s %v", js.String(), err)
	}
}

func TestLogrAdapterMapsLevelsNamesAndValues(t *testing.T) {
	var buf bytes.Buffer
	log := Logr(New(&buf, Options{}).Named("operator")).WithName("controller").WithValues("kind", "Investigation")
	log.V(1).Info("hidden at info level")
	log.Info("reconcile done", "name", "inv-1")
	log.Error(errors.New("boom"), "reconcile failed", "odd")
	got := buf.String()
	if strings.Contains(got, "hidden") {
		t.Fatalf("V(1) must be debug: %s", got)
	}
	for _, want := range []string{"[operator/controller]", "reconcile done  kind=Investigation  name=inv-1", "ERROR", "reconcile failed", `odd="(missing value)"`, "error=boom"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in:\n%s", want, got)
		}
	}
	var debug bytes.Buffer
	Logr(New(&debug, Options{Level: Debug})).V(2).Info("verbose detail")
	if !strings.Contains(debug.String(), "DEBUG") {
		t.Fatalf("V(2) at debug level must log: %s", debug.String())
	}
	debug.Reset()
	verbose := Logr(New(&debug, Options{Level: Debug}))
	if verbose.V(MaxLogrVerbosity + 3).Enabled() {
		t.Fatal("client-go body verbosity must be disabled even at debug")
	}
	verbose.V(8).Info("Response Body", "body", `{"kind":"Secret","data":{"token":"c2VjcmV0"}}`)
	if debug.Len() != 0 {
		t.Fatalf("V(8) must never be written: %s", debug.String())
	}
}

func TestReportedMarksAnErrorWithoutHidingIt(t *testing.T) {
	base := errors.New("refused")
	if Reported(nil) != nil || IsReported(nil) || IsReported(base) {
		t.Fatal("nil and unmarked errors must not count as reported")
	}
	marked := Reported(base)
	if !IsReported(marked) || !errors.Is(marked, base) || marked.Error() != "refused" {
		t.Fatalf("marked error lost its identity or text: %v", marked)
	}
	wrapped := fmt.Errorf("model call: %w", marked)
	if !IsReported(wrapped) || Reported(marked) != marked {
		t.Fatal("the mark must survive wrapping and not be applied twice")
	}
}

func TestInfoEveryIsRateLimitedAtInfoLevel(t *testing.T) {
	var out bytes.Buffer
	l := New(&out, Options{Interval: time.Minute}).Named("advisor")
	clock := time.Unix(1000, 0)
	l.core.now = func() time.Time { return clock }
	l.InfoEvery("trimmed", "context trimmed")
	l.InfoEvery("trimmed", "context trimmed")
	clock = clock.Add(time.Minute)
	l.InfoEvery("trimmed", "context trimmed")
	got := out.String()
	if strings.Count(got, "INFO") != 2 || strings.Contains(got, "WARN") || !strings.Contains(got, "(1 more in the last 1m0s)") {
		t.Fatalf("got:\n%s", got)
	}
	var quiet bytes.Buffer
	New(&quiet, Options{Level: Warn}).InfoEvery("x", "hidden")
	if quiet.Len() != 0 {
		t.Fatal("InfoEvery must respect the level")
	}
}
