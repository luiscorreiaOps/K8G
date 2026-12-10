package mcp

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
	return h, token
}

func postRPC(t *testing.T, srv *httptest.Server, token, body string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/mcp", bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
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

	resp := postRPC(t, srv, token, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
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

	resp = postRPC(t, srv, token, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"scan","arguments":{}}}`)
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
