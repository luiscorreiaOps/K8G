package a2a

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/guardianwebhook"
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
	if result.Task == nil || result.Task.Status.State != TaskStateCompleted {
		t.Fatalf("expected a completed task, got %+v", result.Task)
	}
	if len(result.Task.Artifacts) != 1 || len(result.Task.Artifacts[0].Parts) != 1 {
		t.Fatalf("expected exactly one artifact with one data part, got %+v", result.Task.Artifacts)
	}
	if !strings.Contains(string(result.Task.Artifacts[0].Parts[0].Data), "findings") {
		t.Fatalf("expected the artifact data part to contain real scan findings, got %s", result.Task.Artifacts[0].Parts[0].Data)
	}

	// GetTask must retrieve the exact same stored, already-terminal task.
	getResp := call(t, h, true, "GetTask", GetTaskRequest{ID: result.Task.ID})
	var fetched Task
	if err := json.Unmarshal(getResp.Result, &fetched); err != nil {
		t.Fatal(err)
	}
	if fetched.ID != result.Task.ID || fetched.Status.State != TaskStateCompleted {
		t.Fatalf("GetTask returned a different task: %+v", fetched)
	}

	// A terminal task can never be canceled.
	cancelResp := call(t, h, true, "CancelTask", CancelTaskRequest{ID: result.Task.ID})
	if cancelResp.Error == nil || cancelResp.Error.Code != errTaskNotCancelable {
		t.Fatalf("expected TaskNotCancelableError (-32002), got %+v", cancelResp.Error)
	}
}

// callAs sends an authenticated RPC using tok as the literal bearer value
// (unlike call, which always uses the shared static testToken), so tests
// can exercise two DISTINCT TokenReviewer-verified identities against the
// same Handler/taskStore.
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

// TestTaskOwnershipIsolatesDistinctTokenReviewerIdentities reproduces a
// real gap: GetTask/CancelTask never checked WHO was asking, only that
// SOME valid credential was presented -- so any authenticated caller
// could read or cancel any other caller's task, including one created by
// a completely different ServiceAccount/OIDC subject sharing this same
// server. Two distinct TokenReviewer-verified identities must not be
// able to see each other's tasks, while each can still see its own.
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

	// The owner itself can retrieve and (fail to usefully, but
	// legitimately) cancel its own already-terminal task.
	ownGet := callAs(t, h, "tenant-a-token", "GetTask", GetTaskRequest{ID: taskID})
	if ownGet.Error != nil {
		t.Fatalf("expected tenant-a to retrieve its own task, got %+v", ownGet.Error)
	}
	ownCancel := callAs(t, h, "tenant-a-token", "CancelTask", CancelTaskRequest{ID: taskID})
	if ownCancel.Error == nil || ownCancel.Error.Code != errTaskNotCancelable {
		t.Fatalf("expected tenant-a's own cancel to reach the terminal-task check, got %+v", ownCancel.Error)
	}

	// A DIFFERENT identity must see neither: both must look exactly like
	// the task never existed, never a distinct "forbidden" response that
	// would itself confirm the ID belongs to someone else.
	otherGet := callAs(t, h, "tenant-b-token", "GetTask", GetTaskRequest{ID: taskID})
	if otherGet.Error == nil || otherGet.Error.Code != errTaskNotFound {
		t.Fatalf("expected tenant-b to get TaskNotFound for tenant-a's task, got %+v", otherGet.Error)
	}
	otherCancel := callAs(t, h, "tenant-b-token", "CancelTask", CancelTaskRequest{ID: taskID})
	if otherCancel.Error == nil || otherCancel.Error.Code != errTaskNotFound {
		t.Fatalf("expected tenant-b to get TaskNotFound canceling tenant-a's task, got %+v", otherCancel.Error)
	}

	// The shared static Token credential is its own single trust domain,
	// distinct from either TokenReviewer identity -- it must not see
	// tenant-a's task either.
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
	if result.Task == nil || result.Task.Status.State != TaskStateCompleted {
		t.Fatalf("expected a completed task, got %+v", result.Task)
	}
	if !strings.Contains(string(result.Task.Artifacts[0].Parts[0].Data), "blastRadius") {
		t.Fatalf("expected adaptive mode's BlastRadius in the response, got %s", result.Task.Artifacts[0].Parts[0].Data)
	}
}

type fakeAdvisor struct{ calls int }

func (f *fakeAdvisor) Choose(context.Context, string, []string) (string, error) {
	f.calls++
	return "A", nil
}

// TestSendMessageInvestigateConsultsConfiguredAdvisor covers FALTA.md's
// "expor ... advisor ... também pelo ... A2A" gap: an Options.Advisor
// configured by this server's own operator (never by the skill call) must
// actually reach mcp.CallTool, the same way internal/mcp's own equivalent
// Options.Advisor wiring already does.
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
	if result.Task == nil || result.Task.Status.State != TaskStateCompleted {
		t.Fatalf("expected a completed task, got %+v", result.Task)
	}
	if !strings.Contains(string(result.Task.Artifacts[0].Parts[0].Data), `"decisionSource":"local-model-advisory"`) || advisor.calls != 1 {
		t.Fatalf("expected the configured Advisor to actually be consulted, got %s calls=%d", result.Task.Artifacts[0].Parts[0].Data, advisor.calls)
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
	if result.Task == nil || result.Task.Status.State != TaskStateFailed {
		t.Fatalf("expected a failed task for an unknown skill, got %+v", result.Task)
	}
	if result.Task.Status.Message == nil || len(result.Task.Status.Message.Parts) == 0 {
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

// TestServeAndHealthOverRealTLS proves a2a.Serve/Health actually
// terminate and verify real TLS end to end once --tls-cert-file/
// --tls-key-file (and Health's matching --tls-trust-file/
// --tls-server-name) are set -- the same mechanism metrics.Serve uses,
// exercised here through A2A's own Serve/Health.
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
