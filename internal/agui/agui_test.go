package agui

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/graph"
	"github.com/luiscorreiaOps/K8G/internal/incidents"
	"github.com/luiscorreiaOps/K8G/internal/servetls"
)

func testToken() string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i)
	}
	return hex.EncodeToString(raw)
}

func testReport() domain.Report {
	ref := domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Pod", Namespace: "demo", Name: "checkout", UID: "u1"}
	return domain.Report{SchemaVersion: domain.Version, Cluster: "c", Namespace: "demo", Status: "complete",
		Findings: []domain.Finding{{ID: "f1", Analyzer: "pod.crash-loop", AnalyzerVersion: "1", Severity: "critical",
			Resource: ref, EvidenceRefs: []string{"e1"}, Confidence: "high",
			Explanation: "container app keeps restarting", NextSteps: []string{"read its logs"}, Completeness: "complete"}}}
}

func newHandler(t *testing.T, collectErr error) *Handler {
	t.Helper()
	h, err := New(Options{
		Token: testToken(), Namespace: "demo", Timeout: 10 * time.Second,
		Collect: func(context.Context) (domain.Bundle, error) {
			if collectErr != nil {
				return domain.Bundle{}, collectErr
			}
			return domain.Bundle{SchemaVersion: domain.Version, Cluster: "c", Namespace: "demo"}, nil
		},
		Analyze: func(domain.Bundle) domain.Report { return testReport() },
		Group:   func(r domain.Report) []domain.Incident { return incidents.Group(r) },
	})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// post runs one request and returns the decoded event stream.
func post(t *testing.T, h *Handler, body string, token string, method, path string) (int, []map[string]any) {
	t.Helper()
	if method == "" {
		method = http.MethodPost
	}
	if path == "" {
		path = Path
	}
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "text/event-stream")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var events []map[string]any
	scanner := bufio.NewScanner(strings.NewReader(w.Body.String()))
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		var e map[string]any
		if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &e); err != nil {
			t.Fatalf("an event is not JSON: %q (%v)", line, err)
		}
		events = append(events, e)
	}
	return w.Code, events
}

func input(content string) string {
	return `{"threadId":"t1","runId":"r1","messages":[{"id":"m1","role":"user","content":"` + content + `"}],"tools":[],"context":[],"forwardedProps":null}`
}

func types(events []map[string]any) []string {
	out := make([]string, 0, len(events))
	for _, e := range events {
		out = append(out, e["type"].(string))
	}
	return out
}

func TestRunStreamsTheDeterministicPipeline(t *testing.T) {
	code, events := post(t, newHandler(t, nil), input("scan"), testToken(), "", "")
	if code != http.StatusOK {
		t.Fatalf("expected 200, got %d", code)
	}
	want := []string{"RunStarted", "StepStarted", "StepFinished", "StepStarted", "StepFinished",
		"TextMessageStart", "TextMessageContent", "TextMessageContent", "TextMessageEnd", "RunFinished"}
	got := types(events)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("unexpected event sequence:\n got %v\nwant %v", got, want)
	}
	for _, e := range events {
		if e["threadId"] != "t1" || e["runId"] != "r1" {
			t.Fatalf("every event must carry the run's identity: %+v", e)
		}
	}
	var text strings.Builder
	for _, e := range events {
		if e["type"] == "TextMessageContent" {
			text.WriteString(e["delta"].(string))
		}
	}
	if !strings.Contains(text.String(), "pod.crash-loop") || !strings.Contains(text.String(), "critical") {
		t.Fatalf("the answer must carry the finding's rule and severity: %q", text.String())
	}
}

func TestIncidentsRequestGroupsTheSameReport(t *testing.T) {
	_, events := post(t, newHandler(t, nil), input("incidents"), testToken(), "", "")
	var text strings.Builder
	for _, e := range events {
		if e["type"] == "TextMessageContent" {
			text.WriteString(e["delta"].(string) + "\n")
		}
	}
	if !strings.Contains(text.String(), "incident(s)") {
		t.Fatalf("expected the incidents answer, got %q", text.String())
	}
	if types(events)[len(events)-1] != "RunFinished" {
		t.Fatalf("a successful run must end with RunFinished: %v", types(events))
	}
}

// TestAnythingOutsideTheClosedSetIsRefused is the contract that keeps this
// from being a chat endpoint: the server interprets nothing.
func TestAnythingOutsideTheClosedSetIsRefused(t *testing.T) {
	for name, content := range map[string]string{
		"a sentence":         "please scan the cluster and fix it",
		"an unknown request": "delete",
		"an empty message":   "",
		"a near miss":        "scan all",
	} {
		t.Run(name, func(t *testing.T) {
			code, events := post(t, newHandler(t, nil), input(content), testToken(), "", "")
			if code != http.StatusOK {
				t.Fatalf("a refusal is still a run: expected 200, got %d", code)
			}
			got := types(events)
			if len(got) != 2 || got[0] != "RunStarted" || got[1] != "RunError" {
				t.Fatalf("expected RunStarted then RunError, got %v", got)
			}
			message, ok := events[1]["message"].(string)
			if !ok {
				t.Fatalf("RunError must say why: %+v", events[1])
			}
			// It names the closed set as a client reads it, each request
			// quoted once, never with escaped quotes from nested quoting.
			if !strings.Contains(message, `"scan", "incidents", "coverage", "changes"`) || strings.Contains(message, `\"`) {
				t.Fatalf("the refusal must name the requests plainly, got %q", message)
			}
		})
	}
}

func TestCollectionFailureEndsTheRunWithAnError(t *testing.T) {
	_, events := post(t, newHandler(t, errors.New("the API server refused")), input("scan"), testToken(), "", "")
	got := types(events)
	if got[len(got)-1] != "RunError" {
		t.Fatalf("a failed collection must end the run with RunError, got %v", got)
	}
}

func TestRejectsUnauthenticatedWrongPathMethodAndInput(t *testing.T) {
	h := newHandler(t, nil)
	if code, _ := post(t, h, input("scan"), "", "", ""); code != http.StatusUnauthorized {
		t.Errorf("expected 401 without a token, got %d", code)
	}
	if code, _ := post(t, h, input("scan"), testToken()[:62]+"ff", "", ""); code != http.StatusUnauthorized {
		t.Errorf("expected 401 for a wrong token, got %d", code)
	}
	if code, _ := post(t, h, input("scan"), testToken(), "", "/other"); code != http.StatusNotFound {
		t.Errorf("expected 404 on another path, got %d", code)
	}
	if code, _ := post(t, h, input("scan"), testToken(), http.MethodGet, ""); code != http.StatusMethodNotAllowed {
		t.Errorf("expected 405 for GET, got %d", code)
	}
	for name, body := range map[string]string{
		"no threadId":      `{"runId":"r1","messages":[],"tools":[],"context":[],"forwardedProps":null}`,
		"an unknown field": `{"threadId":"t","runId":"r","messages":[],"tools":[],"context":[],"forwardedProps":null,"surprise":1}`,
		"not JSON":         `{`,
	} {
		if code, _ := post(t, h, body, testToken(), "", ""); code != http.StatusBadRequest {
			t.Errorf("%s: expected 400, got %d", name, code)
		}
	}
}

func TestNewRejectsInvalidOptions(t *testing.T) {
	valid := Options{Token: testToken(), Namespace: "demo", Timeout: time.Second,
		Collect: func(context.Context) (domain.Bundle, error) { return domain.Bundle{}, nil },
		Analyze: func(domain.Bundle) domain.Report { return domain.Report{} },
		Group:   func(domain.Report) []domain.Incident { return nil }}
	for name, mutate := range map[string]func(*Options){
		"short token":  func(o *Options) { o.Token = "abc" },
		"no namespace": func(o *Options) { o.Namespace = "" },
		"no timeout":   func(o *Options) { o.Timeout = 0 },
		"long timeout": func(o *Options) { o.Timeout = time.Hour },
		"no collector": func(o *Options) { o.Collect = nil },
		"no analyzer":  func(o *Options) { o.Analyze = nil },
		"no grouping":  func(o *Options) { o.Group = nil },
	} {
		o := valid
		mutate(&o)
		if _, err := New(o); err == nil {
			t.Errorf("%s: expected New to refuse the configuration", name)
		}
	}
}

// TestConcurrentRunsAreBoundedBeforeAnyStream covers the same class the
// OTLP receiver bounds: every run reads the cluster, so parallel requests
// would multiply API traffic. The refusal must come as a status, before a
// stream exists, so a client can retry it.
func TestConcurrentRunsAreBoundedBeforeAnyStream(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	h, err := New(Options{
		Token: testToken(), Namespace: "demo", Timeout: 10 * time.Second,
		Collect: func(ctx context.Context) (domain.Bundle, error) {
			select {
			case started <- struct{}{}:
			default:
			}
			<-release
			return domain.Bundle{SchemaVersion: domain.Version, Cluster: "c", Namespace: "demo"}, nil
		},
		Analyze: func(domain.Bundle) domain.Report { return testReport() },
		Group:   func(r domain.Report) []domain.Incident { return incidents.Group(r) },
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { post(t, h, input("scan"), testToken(), "", "") }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the first run never reached the collection")
	}

	r := httptest.NewRequest(http.MethodPost, Path, strings.NewReader(input("scan")))
	r.Header.Set("Authorization", "Bearer "+testToken())
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r.WithContext(ctx))
	if w.Body.Len() != 0 {
		t.Fatalf("a refused run must not have started a stream: %q", w.Body.String())
	}
	close(release)
}

// TestInputIsReadWholeBeforeASlotIsTaken: an ambiguous or oversized input
// is refused before any stream, and a client still sending its body does
// not hold the only run slot.
func TestInputIsReadWholeBeforeASlotIsTaken(t *testing.T) {
	h := newHandler(t, nil)
	long := strings.Repeat("i", maxIDBytes+1)
	for name, body := range map[string]string{
		"a repeated key":        `{"threadId":"t","threadId":"u","runId":"r","messages":[],"tools":[],"context":[],"forwardedProps":null}`,
		"a second value":        input("scan") + `{"threadId":"t"}`,
		"a stray bracket":       input("scan") + `]`,
		"an oversized threadId": `{"threadId":"` + long + `","runId":"r","messages":[],"tools":[],"context":[],"forwardedProps":null}`,
		"an oversized runId":    `{"threadId":"t","runId":"` + long + `","messages":[],"tools":[],"context":[],"forwardedProps":null}`,
	} {
		if code, events := post(t, h, body, testToken(), "", ""); code != http.StatusBadRequest || len(events) != 0 {
			t.Errorf("%s: expected 400 before any stream, got %d with %d events", name, code, len(events))
		}
	}

	// A body that never completes must not keep a valid run waiting.
	stalled, writer := io.Pipe()
	defer writer.Close()
	r := httptest.NewRequest(http.MethodPost, Path, stalled)
	r.Header.Set("Authorization", "Bearer "+testToken())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.ServeHTTP(httptest.NewRecorder(), r.WithContext(ctx))
	_, _ = writer.Write([]byte(`{"threadId":`))
	done := make(chan []string, 1)
	go func() { _, events := post(t, h, input("scan"), testToken(), "", ""); done <- types(events) }()
	select {
	case kinds := <-done:
		if len(kinds) == 0 || kinds[len(kinds)-1] != "RunFinished" {
			t.Fatalf("the run beside a stalled body did not finish: %v", kinds)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a stalled body held the run slot")
	}
}

// TestAClientThatStopsReadingFreesTheRunSlot: there is one run slot, and
// a client that requests a large report and never reads it must not hold
// that slot past the run's timeout.
func TestAClientThatStopsReadingFreesTheRunSlot(t *testing.T) {
	big := testReport()
	f := big.Findings[0]
	f.Explanation = strings.Repeat("x", 1000)
	big.Findings = make([]domain.Finding, 40000)
	for i := range big.Findings {
		big.Findings[i] = f
	}
	h, err := New(Options{
		Token: testToken(), Namespace: "demo", Timeout: time.Second,
		Collect: func(context.Context) (domain.Bundle, error) {
			return domain.Bundle{SchemaVersion: domain.Version, Cluster: "c", Namespace: "demo"}, nil
		},
		Analyze: func(domain.Bundle) domain.Report { return big },
		Group:   func(r domain.Report) []domain.Incident { return incidents.Group(r) },
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := make(chan string, 1)
	go func() { _ = Serve(ctx, "127.0.0.1:0", h, false, servetls.Config{}, func(a string) { addr <- a }) }()
	address := <-addr
	request := func(conn net.Conn) {
		body := input("scan")
		fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", Path, testToken(), len(body), body)
	}
	stalled, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer stalled.Close()
	_ = stalled.(*net.TCPConn).SetReadBuffer(4096)
	request(stalled)
	time.Sleep(500 * time.Millisecond)

	// Each refused attempt waits runWait for the slot; the stalled run's
	// write deadline is Timeout+streamGrace, so a later attempt must get it.
	var status string
	for attempt := 0; attempt < 4 && !strings.Contains(status, " 200 "); attempt++ {
		reader, err := net.Dial("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		request(reader)
		_ = reader.SetReadDeadline(time.Now().Add(20 * time.Second))
		status, _ = bufio.NewReader(reader).ReadString('\n')
		reader.Close()
	}
	if !strings.Contains(status, " 200 ") {
		t.Fatalf("a client that stopped reading kept the run slot: %q", status)
	}
}

// TestCoverageRequestReportsWhatWasCollected: a UI needs to know whether a
// clean scan means a healthy namespace or an incomplete collection.
func TestCoverageRequestReportsWhatWasCollected(t *testing.T) {
	h, err := New(Options{
		Token: testToken(), Namespace: "demo", Timeout: 10 * time.Second,
		Collect: func(context.Context) (domain.Bundle, error) {
			return domain.Bundle{SchemaVersion: domain.Version, Cluster: "c", Namespace: "demo"}, nil
		},
		Analyze: func(domain.Bundle) domain.Report {
			r := testReport()
			r.Status = "partial"
			r.Coverage = []domain.Coverage{
				{Resource: "pods", Namespace: "demo", Status: "complete", Objects: 12},
				{Resource: "events", Namespace: "demo", Status: "partial", Reason: "forbidden", Objects: 0},
			}
			return r
		},
		Group: func(r domain.Report) []domain.Incident { return incidents.Group(r) },
	})
	if err != nil {
		t.Fatal(err)
	}
	code, events := post(t, h, input("coverage"), testToken(), "", "")
	if code != http.StatusOK {
		t.Fatalf("expected 200, got %d", code)
	}
	var text string
	for _, e := range events {
		if e["type"] == "TextMessageContent" {
			text += e["delta"].(string) + "\n"
		}
		if e["type"] == "RunError" {
			t.Fatalf("coverage must be an accepted request: %v", e["message"])
		}
	}
	for _, want := range []string{"is partial", "pods: complete", "events: partial", "forbidden"} {
		if !strings.Contains(text, want) {
			t.Errorf("the coverage answer must contain %q, got:\n%s", want, text)
		}
	}
}

// TestChangesRequestSeparatesBeforeFromAfterTheFailure: a change after the
// failure was already observed cannot explain it, and the answer has to say
// so rather than list both together.
func TestChangesRequestSeparatesBeforeFromAfterTheFailure(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	ref := func(kind, apiVersion, name string) domain.ResourceRef {
		return domain.ResourceRef{Cluster: "c", APIVersion: apiVersion, Kind: kind, Namespace: "demo", Name: name, UID: "uid-" + name}
	}
	dep, rs, pod := ref("Deployment", "apps/v1", "web"), ref("ReplicaSet", "apps/v1", "web-7d9"), ref("Pod", "v1", "web-7d9-a")
	build := func(rsAt string) (domain.Bundle, domain.Report) {
		obs := []domain.Observation{
			{Ref: dep, CreatedAt: "2026-11-01T00:00:00Z"},
			{Ref: rs, Owners: []domain.ResourceRef{dep}, CreatedAt: rsAt, Revision: "3"},
			{Ref: pod, Owners: []domain.ResourceRef{rs}, Conditions: []domain.Condition{{Type: "Ready", Status: "False", LastTransitionTime: "2026-12-07T11:55:00Z"}}},
		}
		b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "c", Namespace: "demo", CollectedAt: now}
		for _, o := range obs {
			b.Evidence = append(b.Evidence, evidence.New(o, now))
		}
		r := domain.Report{SchemaVersion: domain.Version, Cluster: "c", Namespace: "demo", Status: "complete",
			Topology: graph.Build(b),
			Findings: []domain.Finding{{ID: "f1", Analyzer: "pod.crash-loop", Severity: "critical", Resource: pod}}}
		return b, r
	}
	ask := func(rsAt string) string {
		b, r := build(rsAt)
		h, err := New(Options{
			Token: testToken(), Namespace: "demo", Timeout: 10 * time.Second,
			Collect: func(context.Context) (domain.Bundle, error) { return b, nil },
			Analyze: func(domain.Bundle) domain.Report { return r },
			Group:   func(r domain.Report) []domain.Incident { return incidents.Group(r) },
		})
		if err != nil {
			t.Fatal(err)
		}
		code, events := post(t, h, input("changes"), testToken(), "", "")
		if code != http.StatusOK {
			t.Fatalf("expected 200, got %d", code)
		}
		var text string
		for _, e := range events {
			if e["type"] == "TextMessageContent" {
				text += e["delta"].(string) + "\n"
			}
			if e["type"] == "RunError" {
				t.Fatalf("changes must be an accepted request: %v", e["message"])
			}
		}
		return text
	}
	before := ask("2026-12-07T11:50:00Z")
	if !strings.Contains(before, "1 change(s) before it, 0 after it") {
		t.Errorf("a rollout before the failure must be counted before it, got:\n%s", before)
	}
	after := ask("2026-12-07T11:58:00Z")
	if !strings.Contains(after, "0 change(s) before it, 1 after it") || !strings.Contains(after, "cannot explain a failure that preceded it") {
		t.Errorf("a rollout after the failure must be reported as unable to explain it, got:\n%s", after)
	}
}
