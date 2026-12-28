package mcp

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/time/rate"
)

type decodedRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func testToken() string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i)
	}
	return hex.EncodeToString(raw)
}

func testHTTPHandler(t *testing.T) (*HTTPHandler, string) {
	t.Helper()
	token := testToken()
	h, err := NewHTTP(HTTPOptions{Options: testOptions(t), Token: token})
	if err != nil {
		t.Fatal(err)
	}
	// Relax both rate limits so request-handling tests, which each make
	// many calls in a row, do not have to sleep.
	h.limit = rate.NewLimiter(rate.Every(time.Millisecond), 1000)
	h.work = rate.NewLimiter(rate.Every(time.Millisecond), 1000)
	return h, token
}

func postRPC(t *testing.T, srv *httptest.Server, token, body string) *http.Response {
	t.Helper()
	return postRPCWithSession(t, srv, token, "", body)
}

func postRPCWithSession(t *testing.T, srv *httptest.Server, token, sessionID, body string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/mcp", bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if sessionID != "" {
		req.Header.Set("Mcp-Session-Id", sessionID)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// initializeSession performs the initialize handshake and returns the
// assigned session id.
func initializeSession(t *testing.T, srv *httptest.Server, token string) string {
	t.Helper()
	resp := postRPC(t, srv, token, `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("initialize failed: %d", resp.StatusCode)
	}
	id := resp.Header.Get("Mcp-Session-Id")
	if id == "" {
		t.Fatal("expected initialize to return an Mcp-Session-Id header")
	}
	return id
}

func TestHTTPTransportRequiresAuthentication(t *testing.T) {
	h, _ := testHTTPHandler(t)
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp := postRPC(t, srv, "", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if resp.StatusCode != 401 {
		t.Fatalf("got %d", resp.StatusCode)
	}
	resp = postRPC(t, srv, "wrong-token", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if resp.StatusCode != 401 {
		t.Fatalf("got %d", resp.StatusCode)
	}
}

func TestHTTPTransportDispatchesToolsListAndCall(t *testing.T) {
	h, token := testHTTPHandler(t)
	srv := httptest.NewServer(h)
	defer srv.Close()
	sessionID := initializeSession(t, srv, token)

	resp := postRPCWithSession(t, srv, token, sessionID, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if resp.StatusCode != 200 {
		t.Fatalf("got %d", resp.StatusCode)
	}
	var listResp decodedRPCResponse
	if err := json.NewDecoder(resp.Body).Decode(&listResp); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if listResp.Error != nil {
		t.Fatalf("unexpected error: %+v", listResp.Error)
	}

	resp = postRPCWithSession(t, srv, token, sessionID, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"scan","arguments":{}}}`)
	if resp.StatusCode != 200 {
		t.Fatalf("got %d", resp.StatusCode)
	}
	var callResp decodedRPCResponse
	if err := json.NewDecoder(resp.Body).Decode(&callResp); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	var result CallResult
	if err := json.Unmarshal(callResp.Result, &result); err != nil {
		t.Fatal(err)
	}
	if result.IsError || !strings.Contains(result.Content[0].Text, "findings") {
		t.Fatalf("expected a real scan result, got %+v", result)
	}
}

func TestHTTPTransportRejectsNonPostAndWrongRouteAndOrigin(t *testing.T) {
	h, token := testHTTPHandler(t)
	srv := httptest.NewServer(h)
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 405 {
		t.Fatalf("got %d", resp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/other", bytes.NewReader([]byte(`{}`)))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err = srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 404 {
		t.Fatalf("got %d", resp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/mcp", bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Origin", "https://evil.example")
	resp, err = srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 403 {
		t.Fatalf("got %d", resp.StatusCode)
	}
}

func TestHTTPTransportRejectsOversizedBody(t *testing.T) {
	h, token := testHTTPHandler(t)
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp := postRPC(t, srv, token, `{"jsonrpc":"2.0","id":1,"method":"tools/list","padding":"`+strings.Repeat("x", 5000)+`"}`)
	if resp.StatusCode != 413 {
		t.Fatalf("got %d", resp.StatusCode)
	}
}

func TestNewHTTPRejectsInvalidConfiguration(t *testing.T) {
	if _, err := NewHTTP(HTTPOptions{Options: testOptions(t), Token: "too-short"}); err == nil {
		t.Fatal("expected a short token to be rejected")
	}
}

func TestInitializeAssignsSessionRequiredByLaterCalls(t *testing.T) {
	h, token := testHTTPHandler(t)
	srv := httptest.NewServer(h)
	defer srv.Close()

	resp := postRPC(t, srv, token, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if resp.StatusCode != 400 {
		t.Fatalf("expected a call without a session id to be rejected, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	resp = postRPCWithSession(t, srv, token, "0000000000000000000000000000000000000000000000000000000000000000", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if resp.StatusCode != 404 {
		t.Fatalf("expected an unknown session id to be rejected, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	sessionID := initializeSession(t, srv, token)
	resp = postRPCWithSession(t, srv, token, sessionID, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if resp.StatusCode != 200 {
		t.Fatalf("expected the session id returned by initialize to be accepted, got %d", resp.StatusCode)
	}
	resp.Body.Close()
}

func TestEachInitializeIssuesADistinctSession(t *testing.T) {
	h, token := testHTTPHandler(t)
	srv := httptest.NewServer(h)
	defer srv.Close()

	first := initializeSession(t, srv, token)
	second := initializeSession(t, srv, token)
	if first == second {
		t.Fatal("expected two initialize calls to receive distinct session ids")
	}
	// A new initialize must not revoke an earlier live session.
	resp := postRPCWithSession(t, srv, token, first, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if resp.StatusCode != 200 {
		t.Fatalf("expected the first session to remain valid, got %d", resp.StatusCode)
	}
	resp.Body.Close()
}

func TestDeleteTerminatesSession(t *testing.T) {
	h, token := testHTTPHandler(t)
	srv := httptest.NewServer(h)
	defer srv.Close()
	sessionID := initializeSession(t, srv, token)

	req, _ := http.NewRequest(http.MethodDelete, srv.URL+"/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Mcp-Session-Id", sessionID)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("expected DELETE to terminate a live session, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	resp = postRPCWithSession(t, srv, token, sessionID, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if resp.StatusCode != 404 {
		t.Fatalf("expected the terminated session to be rejected afterward, got %d", resp.StatusCode)
	}
	resp.Body.Close()
}

func TestDeleteWithoutOrWithUnknownSessionIsNotFound(t *testing.T) {
	h, token := testHTTPHandler(t)
	srv := httptest.NewServer(h)
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodDelete, srv.URL+"/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 404 {
		t.Fatalf("expected DELETE without a session id to be rejected, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	req, _ = http.NewRequest(http.MethodDelete, srv.URL+"/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Mcp-Session-Id", "does-not-exist")
	resp, err = srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 404 {
		t.Fatalf("expected DELETE with an unknown session id to be rejected, got %d", resp.StatusCode)
	}
	resp.Body.Close()
}

func TestNotificationAfterInitializeGetsNoJSONRPCBody(t *testing.T) {
	h, token := testHTTPHandler(t)
	srv := httptest.NewServer(h)
	defer srv.Close()
	sessionID := initializeSession(t, srv, token)

	resp := postRPCWithSession(t, srv, token, sessionID, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if resp.StatusCode != 202 {
		t.Fatalf("expected a notification to be accepted with 202, got %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if len(body) != 0 {
		t.Fatalf("expected an empty body for a notification response, got %q", body)
	}
}

func TestSessionStoreIsBounded(t *testing.T) {
	s := newSessionStore(time.Hour)
	for i := 0; i < maxSessions; i++ {
		if _, err := s.create(); err != nil {
			t.Fatalf("session %d: %v", i, err)
		}
	}
	if _, err := s.create(); !errors.Is(err, errTooManySessions) {
		t.Fatalf("want errTooManySessions once full, got %v", err)
	}
	var some string
	for id := range s.lastSeen {
		some = id
		break
	}
	if !s.terminate(some) {
		t.Fatal("terminate a live session")
	}
	if _, err := s.create(); err != nil {
		t.Fatalf("an ended session frees a slot: %v", err)
	}
}

// TestInitializeAsANotificationMakesNoSession: a notification gets no
// response, so a session made for one could never be used or ended; each
// would hold a place in the bounded store until it idled out.
func TestInitializeAsANotificationMakesNoSession(t *testing.T) {
	h, token := testHTTPHandler(t)
	srv := httptest.NewServer(h)
	defer srv.Close()
	for _, body := range []string{
		`{"jsonrpc":"2.0","method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`,
		`{"jsonrpc":"2.0","id":null,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`,
	} {
		for range 5 {
			resp := postRPC(t, srv, token, body)
			resp.Body.Close()
			if resp.StatusCode != 400 {
				t.Fatalf("initialize as a notification got %d", resp.StatusCode)
			}
		}
	}
	h.sessions.mu.Lock()
	n := len(h.sessions.lastSeen)
	h.sessions.mu.Unlock()
	if n != 0 {
		t.Fatalf("notifications left %d sessions behind", n)
	}
}

// TestAHandshakeDoesNotSpendTheToolCallBudget pins the limits a real
// client meets: initialize, the initialized notification and tools/list
// in a row leave room for tool calls, and tool calls, the only requests
// that read the cluster or the store, stay at a burst of two.
func TestAHandshakeDoesNotSpendTheToolCallBudget(t *testing.T) {
	token := testToken()
	h, err := NewHTTP(HTTPOptions{Options: testOptions(t), Token: token})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	session := initializeSession(t, srv, token)
	for i, body := range []string{
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"describe_rule","arguments":{"rule":"pod.crash-loop"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"describe_rule","arguments":{"rule":"pod.crash-loop"}}}`,
	} {
		resp := postRPCWithSession(t, srv, token, session, body)
		resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			t.Fatalf("request %d of a handshake and two tool calls was refused with 429", i+2)
		}
	}
	resp := postRPCWithSession(t, srv, token, session, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"describe_rule","arguments":{"rule":"pod.crash-loop"}}}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("a third tool call in the same second: want 429, got %d", resp.StatusCode)
	}
}
