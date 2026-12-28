package a2a

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"golang.org/x/time/rate"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/guardianwebhook"
	"github.com/luiscorreiaOps/K8G/internal/notify"
	"github.com/luiscorreiaOps/K8G/internal/servetls"
)

func freshBundle(t *testing.T) domain.Bundle {
	t.Helper()
	b, err := evidence.Load("../../testdata/replay.json")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	b.CollectedAt = now
	for i := range b.Evidence {
		b.Evidence[i].ObservedAt = now
		b.Evidence[i].IngestedAt = now
		b.Evidence[i].ID = evidence.Digest(b.Evidence[i])
	}
	return b
}

func testToken() string { return strings.Repeat("ab", 32) }

func testHandler(t *testing.T) *Handler {
	t.Helper()
	h, err := New(Options{Token: testToken(), Timeout: 5 * time.Second, Version: "test", PublicURL: "http://127.0.0.1:0/a2a", Collect: func(context.Context) (domain.Bundle, error) { return freshBundle(t), nil }})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// pushTestHandler allows push notifications to the loopback httptest server.
func pushTestHandler(t *testing.T) *Handler {
	t.Helper()
	h, err := New(Options{Token: testToken(), Timeout: 5 * time.Second, Version: "test", PublicURL: "http://127.0.0.1:0/a2a", Collect: func(context.Context) (domain.Bundle, error) { return freshBundle(t), nil }, PushDestinations: notify.Destinations{Hosts: []string{"127.0.0.1"}}})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

type rpcMsg struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func call(t *testing.T, h *Handler, authed bool, method string, params any) rpcMsg {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/a2a", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if authed {
		req.Header.Set("Authorization", "Bearer "+testToken())
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var m rpcMsg
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("invalid JSON-RPC response body %q: %v", rec.Body.String(), err)
	}
	return m
}

// awaitTerminal polls get until the task is terminal, failing the test after
// a bounded wait. SendMessage returns before the tool call finishes.
func awaitTerminal(t *testing.T, get func() rpcMsg) Task {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		resp := get()
		if resp.Error != nil {
			t.Fatalf("GetTask failed while awaiting a terminal state: %+v", resp.Error)
		}
		var task Task
		if err := json.Unmarshal(resp.Result, &task); err != nil {
			t.Fatal(err)
		}
		if isTerminal(task.Status.State) {
			return task
		}
		if time.Now().After(deadline) {
			t.Fatalf("task did not reach a terminal state in time, last status %+v", task.Status)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func sendMessageParams(skill string, arguments any) map[string]any {
	data, _ := json.Marshal(map[string]any{"skill": skill, "arguments": arguments})
	return map[string]any{"message": map[string]any{
		"messageId": "msg-1", "role": RoleUser,
		"parts": []map[string]any{{"data": json.RawMessage(data)}},
	}}
}

func TestTokenReviewerAcceptsAFallbackCredentialWhenStaticTokenDoesNotMatch(t *testing.T) {
	var sawToken string
	h, err := New(Options{
		Token: testToken(), Timeout: 5 * time.Second, Version: "test", PublicURL: "http://127.0.0.1:0/a2a",
		Collect: func(context.Context) (domain.Bundle, error) { return freshBundle(t), nil },
		TokenReviewer: func(ctx context.Context, tok string) (string, error) {
			sawToken = tok
			if tok == "real-k8s-token" {
				return "system:serviceaccount:demo:reader", nil
			}
			return "", errors.New("not authenticated")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "message/send", "params": sendMessageParams("scan", map[string]any{})})

	req := httptest.NewRequest(http.MethodPost, "/a2a", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer real-k8s-token")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected the TokenReviewer fallback to authenticate, got %d", rec.Code)
	}
	if sawToken != "real-k8s-token" {
		t.Fatalf("expected the raw bearer value forwarded to TokenReviewer, got %q", sawToken)
	}

	req = httptest.NewRequest(http.MethodPost, "/a2a", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer some-other-garbage")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected a token neither matching the static secret nor accepted by TokenReviewer to be rejected, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/a2a", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+testToken())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected the original static token to still authenticate, got %d", rec.Code)
	}
}

func TestAgentCardServedUnauthenticated(t *testing.T) {
	h := testHandler(t)
	req := httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("expected the public agent card to be served without auth, got %d: %s", rec.Code, rec.Body.String())
	}
	var card AgentCard
	if err := json.Unmarshal(rec.Body.Bytes(), &card); err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, s := range card.Skills {
		names[s.ID] = true
	}
	for _, want := range []string{"scan", "incidents", "investigate", "plan"} {
		if !names[want] {
			t.Fatalf("expected skill %q in agent card, got %+v", want, card.Skills)
		}
	}
	if card.SecuritySchemes["bearer"].HTTPAuthSecurityScheme == nil || card.SecuritySchemes["bearer"].HTTPAuthSecurityScheme.Scheme != "Bearer" {
		t.Fatalf("expected a declared bearer security scheme, got %+v", card.SecuritySchemes)
	}
	if !card.Capabilities.Streaming || !card.Capabilities.PushNotifications {
		t.Fatalf("expected the agent card to advertise streaming and push-notification support now that both are genuinely implemented, got %+v", card.Capabilities)
	}
}

func TestRPCEndpointRequiresAuth(t *testing.T) {
	h := testHandler(t)
	req := httptest.NewRequest(http.MethodPost, "/a2a", bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":1,"method":"GetTask","params":{"id":"x"}}`)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without Authorization, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestSendMessageScanReturnsRealFindings(t *testing.T) {
	h := testHandler(t)
	resp := call(t, h, true, "SendMessage", sendMessageParams("scan", map[string]any{}))
	if resp.Error != nil {
		t.Fatalf("expected SendMessage to succeed, got %+v", resp.Error)
	}
	var result SendMessageResult
	if err := json.Unmarshal(resp.Result, &result); err != nil {
		t.Fatal(err)
	}
	if result.Task == nil || result.Task.Status.State != TaskStateSubmitted {
		t.Fatalf("expected a newly submitted task, got %+v", result.Task)
	}
	task := awaitTerminal(t, func() rpcMsg { return call(t, h, true, "GetTask", GetTaskRequest{ID: result.Task.ID}) })
	if task.Status.State != TaskStateCompleted {
		t.Fatalf("expected a completed task, got %+v", task)
	}
	if len(task.Artifacts) != 1 || len(task.Artifacts[0].Parts) != 1 {
		t.Fatalf("expected exactly one artifact with one data part, got %+v", task.Artifacts)
	}
	if !strings.Contains(string(task.Artifacts[0].Parts[0].Data), "findings") {
		t.Fatalf("expected the artifact data part to contain real scan findings, got %s", task.Artifacts[0].Parts[0].Data)
	}

	// GetTask must return the same stored terminal task.
	getResp := call(t, h, true, "GetTask", GetTaskRequest{ID: task.ID})
	var fetched Task
	if err := json.Unmarshal(getResp.Result, &fetched); err != nil {
		t.Fatal(err)
	}
	if fetched.ID != task.ID || fetched.Status.State != TaskStateCompleted {
		t.Fatalf("GetTask returned a different task: %+v", fetched)
	}

	// A terminal task can never be canceled.
	cancelResp := call(t, h, true, "CancelTask", CancelTaskRequest{ID: task.ID})
	if cancelResp.Error == nil || cancelResp.Error.Code != errTaskNotCancelable {
		t.Fatalf("expected TaskNotCancelableError (-32002), got %+v", cancelResp.Error)
	}
}

// callAs sends an RPC with tok as the bearer token, so tests can use
// several TokenReviewer identities against one Handler.
func callAs(t *testing.T, h *Handler, tok, method string, params any) rpcMsg {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/a2a", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var m rpcMsg
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("invalid JSON-RPC response body %q: %v", rec.Body.String(), err)
	}
	return m
}

// TestTaskOwnershipIsolatesDistinctTokenReviewerIdentities checks that
// GetTask and CancelTask serve only the identity that created the task.
func TestTaskOwnershipIsolatesDistinctTokenReviewerIdentities(t *testing.T) {
	h, err := New(Options{
		Token: testToken(), Timeout: 5 * time.Second, Version: "test", PublicURL: "http://127.0.0.1:0/a2a",
		Collect: func(context.Context) (domain.Bundle, error) { return freshBundle(t), nil },
		TokenReviewer: func(ctx context.Context, tok string) (string, error) {
			switch tok {
			case "tenant-a-token":
				return "system:serviceaccount:demo:tenant-a", nil
			case "tenant-b-token":
				return "system:serviceaccount:demo:tenant-b", nil
			}
			return "", errors.New("not authenticated")
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	sendResp := callAs(t, h, "tenant-a-token", "SendMessage", sendMessageParams("scan", map[string]any{}))
	if sendResp.Error != nil {
		t.Fatalf("expected tenant-a's SendMessage to succeed, got %+v", sendResp.Error)
	}
	var result SendMessageResult
	if err := json.Unmarshal(sendResp.Result, &result); err != nil {
		t.Fatal(err)
	}
	taskID := result.Task.ID

	// The owner can retrieve its task and attempt to cancel it.
	awaitTerminal(t, func() rpcMsg { return callAs(t, h, "tenant-a-token", "GetTask", GetTaskRequest{ID: taskID}) })
	ownCancel := callAs(t, h, "tenant-a-token", "CancelTask", CancelTaskRequest{ID: taskID})
	if ownCancel.Error == nil || ownCancel.Error.Code != errTaskNotCancelable {
		t.Fatalf("expected tenant-a's own cancel to reach the terminal-task check, got %+v", ownCancel.Error)
	}

	// Another identity must get "not found", not "forbidden", which would
	// confirm the ID exists.
	otherGet := callAs(t, h, "tenant-b-token", "GetTask", GetTaskRequest{ID: taskID})
	if otherGet.Error == nil || otherGet.Error.Code != errTaskNotFound {
		t.Fatalf("expected tenant-b to get TaskNotFound for tenant-a's task, got %+v", otherGet.Error)
	}
	otherCancel := callAs(t, h, "tenant-b-token", "CancelTask", CancelTaskRequest{ID: taskID})
	if otherCancel.Error == nil || otherCancel.Error.Code != errTaskNotFound {
		t.Fatalf("expected tenant-b to get TaskNotFound canceling tenant-a's task, got %+v", otherCancel.Error)
	}

	// The static Token is a separate identity and must not see it either.
	staticGet := call(t, h, true, "GetTask", GetTaskRequest{ID: taskID})
	if staticGet.Error == nil || staticGet.Error.Code != errTaskNotFound {
		t.Fatalf("expected the static-token identity to get TaskNotFound for a TokenReviewer identity's task, got %+v", staticGet.Error)
	}
}

func TestSendMessageInvestigateAdaptiveModeAddsBlastRadius(t *testing.T) {
	h := testHandler(t)
	resp := call(t, h, true, "SendMessage", sendMessageParams("investigate", map[string]any{"target": "deployment/checkout", "maxSteps": 2, "adaptive": true}))
	if resp.Error != nil {
		t.Fatalf("expected SendMessage to succeed, got %+v", resp.Error)
	}
	var result SendMessageResult
	if err := json.Unmarshal(resp.Result, &result); err != nil {
		t.Fatal(err)
	}
	task := awaitTerminal(t, func() rpcMsg { return call(t, h, true, "GetTask", GetTaskRequest{ID: result.Task.ID}) })
	if task.Status.State != TaskStateCompleted {
		t.Fatalf("expected a completed task, got %+v", task)
	}
	if !strings.Contains(string(task.Artifacts[0].Parts[0].Data), "blastRadius") {
		t.Fatalf("expected adaptive mode's BlastRadius in the response, got %s", task.Artifacts[0].Parts[0].Data)
	}
}

type fakeAdvisor struct{ calls int }

func (f *fakeAdvisor) Choose(context.Context, string, []string) (string, error) {
	f.calls++
	return "A", nil
}

// TestSendMessageInvestigateConsultsConfiguredAdvisor checks that
// Options.Advisor reaches mcp.CallTool.
func TestSendMessageInvestigateConsultsConfiguredAdvisor(t *testing.T) {
	advisor := &fakeAdvisor{}
	h, err := New(Options{Token: testToken(), Timeout: 5 * time.Second, Version: "test", PublicURL: "http://127.0.0.1:0/a2a", Collect: func(context.Context) (domain.Bundle, error) { return freshBundle(t), nil }, Advisor: advisor})
	if err != nil {
		t.Fatal(err)
	}
	resp := call(t, h, true, "SendMessage", sendMessageParams("investigate", map[string]any{"target": "pod/crash", "maxSteps": 2}))
	if resp.Error != nil {
		t.Fatalf("expected SendMessage to succeed, got %+v", resp.Error)
	}
	var result SendMessageResult
	if err := json.Unmarshal(resp.Result, &result); err != nil {
		t.Fatal(err)
	}
	task := awaitTerminal(t, func() rpcMsg { return call(t, h, true, "GetTask", GetTaskRequest{ID: result.Task.ID}) })
	if task.Status.State != TaskStateCompleted {
		t.Fatalf("expected a completed task, got %+v", task)
	}
	if !strings.Contains(string(task.Artifacts[0].Parts[0].Data), `"decisionSource":"local-model-advisory"`) || advisor.calls != 1 {
		t.Fatalf("expected the configured Advisor to actually be consulted, got %s calls=%d", task.Artifacts[0].Parts[0].Data, advisor.calls)
	}
}

func TestSendMessageUnknownSkillIsFailedTaskNotProtocolError(t *testing.T) {
	h := testHandler(t)
	resp := call(t, h, true, "SendMessage", sendMessageParams("execute", map[string]any{}))
	if resp.Error != nil {
		t.Fatalf("an unknown skill is a failed task, not a JSON-RPC error: %+v", resp.Error)
	}
	var result SendMessageResult
	if err := json.Unmarshal(resp.Result, &result); err != nil {
		t.Fatal(err)
	}
	task := awaitTerminal(t, func() rpcMsg { return call(t, h, true, "GetTask", GetTaskRequest{ID: result.Task.ID}) })
	if task.Status.State != TaskStateFailed {
		t.Fatalf("expected a failed task for an unknown skill, got %+v", task)
	}
	if task.Status.Message == nil || len(task.Status.Message.Parts) == 0 {
		t.Fatal("expected a status message explaining the failure")
	}
}

func TestSendMessageMissingDataPartIsInvalidParams(t *testing.T) {
	h := testHandler(t)
	params := map[string]any{"message": map[string]any{"messageId": "m", "role": RoleUser, "parts": []map[string]any{{"text": "hello"}}}}
	resp := call(t, h, true, "SendMessage", params)
	if resp.Error == nil || resp.Error.Code != errInvalidParams {
		t.Fatalf("expected invalid params for a message with no data Part, got %+v", resp)
	}
}

func TestGetTaskUnknownIDReturnsTaskNotFound(t *testing.T) {
	h := testHandler(t)
	resp := call(t, h, true, "GetTask", GetTaskRequest{ID: "does-not-exist"})
	if resp.Error == nil || resp.Error.Code != errTaskNotFound {
		t.Fatalf("expected TaskNotFoundError (-32001), got %+v", resp)
	}
}

func TestUnknownMethodReturnsMethodNotFound(t *testing.T) {
	h := testHandler(t)
	resp := call(t, h, true, "NotAMethod", map[string]any{})
	if resp.Error == nil || resp.Error.Code != errMethodNotFound {
		t.Fatalf("expected method-not-found (-32601), got %+v", resp)
	}
}

func TestMalformedJSONReturnsParseError(t *testing.T) {
	h := testHandler(t)
	req := httptest.NewRequest(http.MethodPost, "/a2a", bytes.NewReader([]byte("not even json")))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+testToken())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var m rpcMsg
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if m.Error == nil || m.Error.Code != errParse {
		t.Fatalf("expected a parse error (-32700), got %+v", m)
	}
}

func TestNewRejectsInvalidConfiguration(t *testing.T) {
	collect := func(context.Context) (domain.Bundle, error) { return domain.Bundle{}, nil }
	cases := []Options{
		{Token: "short", Timeout: time.Second, Version: "v", PublicURL: "http://x", Collect: collect},
		{Token: hex.EncodeToString(make([]byte, 32)), Timeout: 0, Version: "v", PublicURL: "http://x", Collect: collect},
		{Token: hex.EncodeToString(make([]byte, 32)), Timeout: time.Second, Version: "", PublicURL: "http://x", Collect: collect},
		{Token: hex.EncodeToString(make([]byte, 32)), Timeout: time.Second, Version: "v", PublicURL: "", Collect: collect},
		{Token: hex.EncodeToString(make([]byte, 32)), Timeout: time.Second, Version: "v", PublicURL: "http://x", Collect: nil},
	}
	for i, o := range cases {
		if _, err := New(o); err == nil {
			t.Fatalf("case %d: expected invalid configuration to be rejected", i)
		}
	}
}

// TestServeAndHealthOverRealTLS checks that Serve terminates TLS and Health
// verifies it when a certificate and trust file are configured.
func TestServeAndHealthOverRealTLS(t *testing.T) {
	h := testHandler(t)
	dir := t.TempDir() + "/certs"
	if err := guardianwebhook.GenerateCert(dir, "k8g-a2a", "demo"); err != nil {
		t.Fatal(err)
	}
	certFile, keyFile, caFile := dir+"/tls.crt", dir+"/tls.key", dir+"/ca.crt"
	serverName := "k8g-a2a.demo.svc"

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	readyCh := make(chan string, 1)
	done := make(chan error, 1)
	tlsConfig := servetls.Config{CertFile: certFile, KeyFile: keyFile}
	go func() { done <- Serve(ctx, "127.0.0.1:0", h, false, tlsConfig, func(addr string) { readyCh <- addr }) }()
	var addr string
	select {
	case addr = <-readyCh:
	case <-time.After(3 * time.Second):
		t.Fatal("server never became ready")
	}

	if err := Health(context.Background(), addr, caFile, serverName); err != nil {
		t.Fatalf("expected a trusted TLS health check to succeed, got %v", err)
	}
	if err := Health(context.Background(), addr, "", ""); err == nil {
		t.Fatal("expected a plain-HTTP health check against a TLS listener to fail")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("serve did not shut down")
	}
}

func TestTaskStoreIsBounded(t *testing.T) {
	s := newTaskStore()
	for i := 0; i < maxTasks+50; i++ {
		s.put(Task{ID: string(rune('a')) + time.Now().Format("150405.000000000") + string(rune(i))})
	}
	s.mu.Lock()
	size := len(s.tasks)
	s.mu.Unlock()
	if size > maxTasks {
		t.Fatalf("expected the task store to stay bounded at %d, got %d", maxTasks, size)
	}
}

// TestCancelTaskActivelyAbortsAnInFlightCall uses a Collect that blocks until
// its context is canceled, so only CancelTask can end the call.
func TestCancelTaskActivelyAbortsAnInFlightCall(t *testing.T) {
	blocking := func(ctx context.Context) (domain.Bundle, error) {
		<-ctx.Done()
		return domain.Bundle{}, ctx.Err()
	}
	h, err := New(Options{Token: testToken(), Timeout: 5 * time.Second, Version: "test", PublicURL: "http://127.0.0.1:0/a2a", Collect: blocking})
	if err != nil {
		t.Fatal(err)
	}
	sendResp := call(t, h, true, "SendMessage", sendMessageParams("scan", map[string]any{}))
	if sendResp.Error != nil {
		t.Fatalf("expected SendMessage to succeed, got %+v", sendResp.Error)
	}
	var result SendMessageResult
	if err := json.Unmarshal(sendResp.Result, &result); err != nil {
		t.Fatal(err)
	}
	if result.Task == nil || result.Task.Status.State != TaskStateSubmitted {
		t.Fatalf("expected a submitted task before cancellation, got %+v", result.Task)
	}

	cancelResp := call(t, h, true, "CancelTask", CancelTaskRequest{ID: result.Task.ID})
	if cancelResp.Error != nil {
		t.Fatalf("expected an in-flight task to be genuinely cancelable, got %+v", cancelResp.Error)
	}
	var canceled Task
	if err := json.Unmarshal(cancelResp.Result, &canceled); err != nil {
		t.Fatal(err)
	}
	if canceled.Status.State != TaskStateCanceled {
		t.Fatalf("expected CancelTask to report the task as canceled once the abort took effect, got %+v", canceled)
	}

	again := call(t, h, true, "CancelTask", CancelTaskRequest{ID: result.Task.ID})
	if again.Error == nil || again.Error.Code != errTaskNotCancelable {
		t.Fatalf("expected a second cancel on an already-terminal (canceled) task to report TaskNotCancelableError, got %+v", again)
	}
}

// TestSendStreamingMessageStreamsRealStateTransitionsBeforeCompletion holds
// the tool call until the first SSE event is read, so that event must be
// non-terminal.
func TestSendStreamingMessageStreamsRealStateTransitionsBeforeCompletion(t *testing.T) {
	bundle := freshBundle(t)
	release := make(chan struct{})
	gated := func(ctx context.Context) (domain.Bundle, error) {
		select {
		case <-release:
			return bundle, nil
		case <-ctx.Done():
			return domain.Bundle{}, ctx.Err()
		}
	}
	h, err := New(Options{Token: testToken(), Timeout: 5 * time.Second, Version: "test", PublicURL: "http://127.0.0.1:0/a2a", Collect: gated})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(h)
	defer server.Close()

	raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "SendStreamingMessage", "params": sendMessageParams("scan", map[string]any{})})
	req, err := http.NewRequest(http.MethodPost, server.URL+"/a2a", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+testToken())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("expected an SSE response, got Content-Type %q", ct)
	}

	reader := bufio.NewReader(resp.Body)
	readEvent := func() SendMessageResult {
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				t.Fatalf("stream ended unexpectedly: %v", err)
			}
			if !strings.HasPrefix(line, "data: ") {
				continue
			}
			var m rpcMsg
			if err := json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(line, "data: "))), &m); err != nil {
				t.Fatal(err)
			}
			var result SendMessageResult
			if err := json.Unmarshal(m.Result, &result); err != nil {
				t.Fatal(err)
			}
			return result
		}
	}

	first := readEvent()
	if first.Task == nil || first.Task.Status.State == TaskStateCompleted {
		t.Fatalf("expected a non-terminal first streamed event (Collect is still gated), got %+v", first.Task)
	}
	close(release)

	var last SendMessageResult
	for {
		last = readEvent()
		if last.Task != nil && isTerminal(last.Task.Status.State) {
			break
		}
	}
	if last.Task.Status.State != TaskStateCompleted {
		t.Fatalf("expected the stream's final event to report completion, got %+v", last.Task)
	}
}

// TestResubscribeTaskImmediatelyReturnsATerminalSnapshot expects exactly one
// event, the terminal snapshot, for a task that finished before the stream
// opened.
func TestResubscribeTaskImmediatelyReturnsATerminalSnapshot(t *testing.T) {
	h := testHandler(t)
	sendResp := call(t, h, true, "SendMessage", sendMessageParams("scan", map[string]any{}))
	var result SendMessageResult
	if err := json.Unmarshal(sendResp.Result, &result); err != nil {
		t.Fatal(err)
	}
	task := awaitTerminal(t, func() rpcMsg { return call(t, h, true, "GetTask", GetTaskRequest{ID: result.Task.ID}) })

	raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ResubscribeTask", "params": GetTaskRequest{ID: task.ID}})
	req := httptest.NewRequest(http.MethodPost, "/a2a", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+testToken())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if ct := rec.Header().Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("expected an SSE response, got Content-Type %q", ct)
	}
	body := strings.TrimSpace(rec.Body.String())
	if n := strings.Count(body, "data: "); n != 1 {
		t.Fatalf("expected exactly one event for an already-terminal task, got %d: %s", n, body)
	}
}

func TestResubscribeTaskUnknownIDReturnsOrdinaryJSONError(t *testing.T) {
	h := testHandler(t)
	raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ResubscribeTask", "params": GetTaskRequest{ID: "does-not-exist"}})
	req := httptest.NewRequest(http.MethodPost, "/a2a", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+testToken())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("expected an ordinary (non-streamed) JSON error response, got Content-Type %q", ct)
	}
	var m rpcMsg
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if m.Error == nil || m.Error.Code != errTaskNotFound {
		t.Fatalf("expected TaskNotFoundError, got %+v", m)
	}
}

// TestPushNotificationFiresOnceTaskReachesTerminalState covers the Set,
// deliver and Get round trip and checks the payload is signed with the
// configured secret.
func TestPushNotificationFiresOnceTaskReachesTerminalState(t *testing.T) {
	h := pushTestHandler(t)
	received := make(chan []byte, 1)
	var sigHeader string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sigHeader = r.Header.Get("X-K8G-Signature")
		w.WriteHeader(http.StatusOK)
		received <- body
	}))
	defer server.Close()

	sendResp := call(t, h, true, "SendMessage", sendMessageParams("scan", map[string]any{}))
	var sendResult SendMessageResult
	if err := json.Unmarshal(sendResp.Result, &sendResult); err != nil {
		t.Fatal(err)
	}
	taskID := sendResult.Task.ID

	setResp := call(t, h, true, "SetTaskPushNotificationConfig", SetTaskPushNotificationConfigRequest{TaskID: taskID, URL: server.URL, Secret: "topsecret"})
	if setResp.Error != nil {
		t.Fatalf("expected SetTaskPushNotificationConfig to succeed, got %+v", setResp.Error)
	}
	var setCfg TaskPushNotificationConfig
	if err := json.Unmarshal(setResp.Result, &setCfg); err != nil {
		t.Fatal(err)
	}
	if setCfg.URL != server.URL {
		t.Fatalf("expected the configured URL echoed back, got %+v", setCfg)
	}

	getResp := call(t, h, true, "GetTaskPushNotificationConfig", GetTaskPushNotificationConfigRequest{TaskID: taskID})
	if getResp.Error != nil {
		t.Fatalf("expected GetTaskPushNotificationConfig to succeed, got %+v", getResp.Error)
	}
	var getCfg TaskPushNotificationConfig
	if err := json.Unmarshal(getResp.Result, &getCfg); err != nil {
		t.Fatal(err)
	}
	if getCfg.URL != server.URL {
		t.Fatalf("expected GetTaskPushNotificationConfig to return the configured URL (never the secret), got %+v", getCfg)
	}

	select {
	case body := <-received:
		if sigHeader == "" {
			t.Fatal("expected a signed push notification")
		}
		mac := hmac.New(sha256.New, []byte("topsecret"))
		mac.Write(body)
		want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if sigHeader != want {
			t.Fatalf("signature mismatch: got %q want %q", sigHeader, want)
		}
		if !strings.Contains(string(body), taskID) {
			t.Fatalf("expected the delivered payload to reference the task, got %s", body)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("push notification was never delivered")
	}
}

func TestSetTaskPushNotificationConfigRejectsAnInvalidURL(t *testing.T) {
	h := testHandler(t)
	sendResp := call(t, h, true, "SendMessage", sendMessageParams("scan", map[string]any{}))
	var sendResult SendMessageResult
	if err := json.Unmarshal(sendResp.Result, &sendResult); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"not-a-url", "ftp://example.com/hook", "https://user:pass@example.com/hook",
		// internal destinations and plain http need an explicitly allowed host
		"http://example.com/hook", "https://127.0.0.1/hook", "https://169.254.169.254/latest/meta-data/",
		"https://10.0.0.5/hook", "https://[::1]/hook", "https://localhost/hook", "http://192.168.1.10/hook"} {
		resp := call(t, h, true, "SetTaskPushNotificationConfig", SetTaskPushNotificationConfigRequest{TaskID: sendResult.Task.ID, URL: bad})
		if resp.Error == nil || resp.Error.Code != errInvalidParams {
			t.Fatalf("expected URL %q to be rejected as invalid params, got %+v", bad, resp)
		}
	}
}

// TestTaskPushNotificationConfigRequiresOwnership checks that only the task
// owner can set or read its push target, or learn whether one is set.
func TestTaskPushNotificationConfigRequiresOwnership(t *testing.T) {
	h, err := New(Options{
		Token: testToken(), Timeout: 5 * time.Second, Version: "test", PublicURL: "http://127.0.0.1:0/a2a",
		Collect: func(context.Context) (domain.Bundle, error) { return freshBundle(t), nil },
		TokenReviewer: func(ctx context.Context, tok string) (string, error) {
			if tok == "tenant-a-token" {
				return "system:serviceaccount:demo:tenant-a", nil
			}
			return "", errors.New("not authenticated")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	sendResp := callAs(t, h, "tenant-a-token", "SendMessage", sendMessageParams("scan", map[string]any{}))
	var sendResult SendMessageResult
	if err := json.Unmarshal(sendResp.Result, &sendResult); err != nil {
		t.Fatal(err)
	}
	taskID := sendResult.Task.ID

	setResp := call(t, h, true, "SetTaskPushNotificationConfig", SetTaskPushNotificationConfigRequest{TaskID: taskID, URL: "https://example.invalid/hook"})
	if setResp.Error == nil || setResp.Error.Code != errTaskNotFound {
		t.Fatalf("expected a non-owner Set to report TaskNotFoundError, got %+v", setResp)
	}
	getResp := call(t, h, true, "GetTaskPushNotificationConfig", GetTaskPushNotificationConfigRequest{TaskID: taskID})
	if getResp.Error == nil || getResp.Error.Code != errTaskNotFound {
		t.Fatalf("expected a non-owner Get to report TaskNotFoundError, got %+v", getResp)
	}
}

// TestStoreCancelRejectsTerminalTaskStillRegistered: run stores a task's
// terminal state before clearing its cancel func, so a cancel in between
// must still report the task as not cancelable.
func TestStoreCancelRejectsTerminalTaskStillRegistered(t *testing.T) {
	s := newTaskStore()
	called := false
	s.setCancel("t1", func() { called = true })
	s.put(Task{ID: "t1", Status: TaskStatus{State: TaskStateCompleted}})
	if s.cancel("t1") || called {
		t.Fatal("a terminal task must not be cancelable, even while its cancel func is registered")
	}
	s.setCancel("t2", func() { called = true })
	s.put(Task{ID: "t2", Status: TaskStatus{State: TaskStateWorking}})
	if !s.cancel("t2") || !called {
		t.Fatal("an in-flight task must be cancelable")
	}
}

func TestPushConfigSetAfterTaskFinishedDeliversOnce(t *testing.T) {
	h := pushTestHandler(t)
	var deliveries atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { deliveries.Add(1) }))
	defer server.Close()
	sendResp := call(t, h, true, "SendMessage", sendMessageParams("scan", map[string]any{}))
	var sendResult SendMessageResult
	if err := json.Unmarshal(sendResp.Result, &sendResult); err != nil {
		t.Fatal(err)
	}
	id := sendResult.Task.ID
	deadline := time.Now().Add(5 * time.Second)
	for {
		if task, _ := h.store.get(id); isTerminal(task.Status.State) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("task never finished")
		}
		time.Sleep(10 * time.Millisecond)
	}
	for i := 0; i < 2; i++ {
		if resp := call(t, h, true, "SetTaskPushNotificationConfig", SetTaskPushNotificationConfigRequest{TaskID: id, URL: server.URL}); resp.Error != nil {
			t.Fatal(resp.Error)
		}
	}
	deadline = time.Now().Add(2 * time.Second)
	for deliveries.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if got := deliveries.Load(); got != 1 {
		t.Fatalf("want exactly one delivery, got %d", got)
	}
}

// TestAIToolsAreSkillsAndDescribeRuleRunsAsATask: the Agent Card mirrors
// mcp.Tools, so the knowledge tools are skills without extra wiring, and
// search_runbooks fails as a Task (not a protocol error) when the server
// has no runbook collection.
func TestAIToolsAreSkillsAndDescribeRuleRunsAsATask(t *testing.T) {
	h := testHandler(t)
	req := httptest.NewRequest(http.MethodGet, "/.well-known/agent-card.json", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var card AgentCard
	if err := json.Unmarshal(rec.Body.Bytes(), &card); err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, s := range card.Skills {
		names[s.ID] = true
	}
	for _, want := range []string{"search_runbooks", "describe_rule", "query_incident_graph"} {
		if !names[want] {
			t.Fatalf("expected skill %q in agent card, got %+v", want, card.Skills)
		}
	}

	run := func(skill string, args any) Task {
		resp := call(t, h, true, "SendMessage", sendMessageParams(skill, args))
		if resp.Error != nil {
			t.Fatalf("SendMessage %s: %+v", skill, resp.Error)
		}
		var result SendMessageResult
		if err := json.Unmarshal(resp.Result, &result); err != nil {
			t.Fatal(err)
		}
		return awaitTerminal(t, func() rpcMsg { return call(t, h, true, "GetTask", GetTaskRequest{ID: result.Task.ID}) })
	}
	task := run("describe_rule", map[string]any{"rule": "pod.crash-loop"})
	if task.Status.State != TaskStateCompleted || len(task.Artifacts) != 1 || !strings.Contains(string(task.Artifacts[0].Parts[0].Data), `"hasTypedRunbook":true`) {
		t.Fatalf("expected a completed describe_rule task, got %+v", task)
	}
	if task = run("search_runbooks", map[string]any{"query": "oom"}); task.Status.State != TaskStateFailed {
		t.Fatalf("expected a failed task without --runbooks-path, got %+v", task.Status)
	}
}

// TestRunningTasksAreBoundedAndRefusalsAcceptNothing: without a bound one
// caller started a cluster collection per request, up to maxTasks at once.
func TestRunningTasksAreBoundedAndRefusalsAcceptNothing(t *testing.T) {
	release := make(chan struct{})
	h, err := New(Options{Token: testToken(), Timeout: 5 * time.Second, Version: "test", PublicURL: "http://127.0.0.1:0/a2a",
		Collect: func(ctx context.Context) (domain.Bundle, error) {
			select {
			case <-release:
			case <-ctx.Done():
			}
			return freshBundle(t), nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	h.submit = rate.NewLimiter(rate.Inf, 0)
	for i := range maxRunningTasks {
		if resp := call(t, h, true, "SendMessage", sendMessageParams("scan", map[string]any{})); resp.Error != nil {
			t.Fatalf("task %d refused: %+v", i, resp.Error)
		}
	}
	resp := call(t, h, true, "SendMessage", sendMessageParams("scan", map[string]any{}))
	if resp.Error == nil || resp.Error.Code != errBusy {
		t.Fatalf("a task beyond %d running was accepted: %+v", maxRunningTasks, resp)
	}
	h.store.mu.Lock()
	stored := len(h.store.tasks)
	h.store.mu.Unlock()
	if stored != maxRunningTasks {
		t.Fatalf("a refused SendMessage stored a task: %d stored", stored)
	}
	close(release)
	deadline := time.Now().Add(5 * time.Second)
	for {
		if r := call(t, h, true, "SendMessage", sendMessageParams("scan", map[string]any{})); r.Error == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("slots were not released when the tasks ended")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// The submit rate is bounded too.
	h2 := testHandler(t)
	refused := 0
	for range 3 * maxRunningTasks {
		if r := call(t, h2, true, "SendMessage", sendMessageParams("scan", map[string]any{})); r.Error != nil && r.Error.Code == errBusy {
			refused++
		}
	}
	if refused == 0 {
		t.Fatal("a burst of submissions was never refused")
	}
}

// TestSkillRequestMustBeUnambiguous: a second data Part or bytes after the
// JSON object were ignored, so what ran could differ from what a reviewer
// or a gateway read.
func TestSkillRequestMustBeUnambiguous(t *testing.T) {
	one := json.RawMessage(`{"skill":"scan","arguments":{}}`)
	for name, parts := range map[string][]Part{
		"two data Parts":  {{Data: one}, {Data: json.RawMessage(`{"skill":"plan","arguments":{}}`)}},
		"trailing object": {{Data: json.RawMessage(`{"skill":"scan","arguments":{}}{"skill":"plan"}`)}},
		"trailing token":  {{Data: json.RawMessage(`{"skill":"scan","arguments":{}} 1`)}},
		"no data Part":    {{Text: "scan"}},
	} {
		if _, err := extractSkillRequest(Message{Parts: parts}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if req, err := extractSkillRequest(Message{Parts: []Part{{Text: "context"}, {Data: one}}}); err != nil || req.Skill != "scan" {
		t.Fatalf("a text Part beside one data Part must stay valid: %+v %v", req, err)
	}
}

// TestCancelOfAnEvictedTaskIsNotFound: a task evicted while CancelTask
// waited was returned as an empty Task with no error.
func TestCancelOfAnEvictedTaskIsNotFound(t *testing.T) {
	h := testHandler(t)
	h.store.put(Task{ID: "gone", Owner: "o", Status: TaskStatus{State: TaskStateWorking}})
	h.store.mu.Lock()
	delete(h.store.tasks, "gone")
	h.store.mu.Unlock()
	if task, ok := h.awaitTerminal(context.Background(), "gone"); ok || task.ID != "" {
		t.Fatalf("an evicted task was reported as %+v", task)
	}
}
