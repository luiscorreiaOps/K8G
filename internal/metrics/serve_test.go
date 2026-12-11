package metrics

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/guardianwebhook"
	"github.com/luiscorreiaOps/K8G/internal/servetls"
)

func testToken() string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i)
	}
	return hex.EncodeToString(raw)
}

func okCollect(context.Context) (domain.Bundle, error) { return domain.Bundle{}, nil }
func okAnalyze(domain.Bundle) domain.Report            { return domain.Report{Status: "complete"} }

func TestNewRejectsInvalidOptions(t *testing.T) {
	cases := []Options{
		{Token: "short", Timeout: time.Second, Collect: okCollect, Analyze: okAnalyze},
		{Token: testToken(), Timeout: 0, Collect: okCollect, Analyze: okAnalyze},
		{Token: testToken(), Timeout: time.Second, Collect: nil, Analyze: okAnalyze},
		{Token: testToken(), Timeout: time.Second, Collect: okCollect, Analyze: nil},
	}
	for i, c := range cases {
		if _, err := New(c); err == nil {
			t.Fatalf("case %d: expected invalid options to be rejected", i)
		}
	}
}

func newTestHandler(t *testing.T) (*Handler, string) {
	t.Helper()
	token := testToken()
	h, err := New(Options{Token: token, Timeout: 5 * time.Second, Collect: okCollect, Analyze: okAnalyze})
	if err != nil {
		t.Fatal(err)
	}
	return h, token
}

func TestTokenReviewerAcceptsAFallbackCredentialWhenStaticTokenDoesNotMatch(t *testing.T) {
	token := testToken()
	var sawToken string
	h, err := New(Options{
		Token: token, Timeout: 5 * time.Second, Collect: okCollect, Analyze: okAnalyze,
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
	srv := httptest.NewServer(h)
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/metrics", nil)
	req.Header.Set("Authorization", "Bearer real-k8s-token")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("expected the TokenReviewer fallback to authenticate, got %d", resp.StatusCode)
	}
	if sawToken != "real-k8s-token" {
		t.Fatalf("expected the raw bearer value forwarded to TokenReviewer, got %q", sawToken)
	}

	req, _ = http.NewRequest(http.MethodGet, srv.URL+"/metrics", nil)
	req.Header.Set("Authorization", "Bearer some-other-garbage")
	resp, err = srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 401 {
		t.Fatalf("expected a token neither matching the static secret nor accepted by TokenReviewer to be rejected, got %d", resp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodGet, srv.URL+"/metrics", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err = srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("expected the original static token to still authenticate, got %d", resp.StatusCode)
	}
}

func TestServeHTTPRequiresAuth(t *testing.T) {
	h, token := newTestHandler(t)
	srv := httptest.NewServer(h)
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/metrics", nil)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing auth: got %d", resp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodGet, srv.URL+"/metrics", nil)
	req.Header.Set("Authorization", "Bearer wrong")
	resp, err = srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong token: got %d", resp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodGet, srv.URL+"/metrics", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err = srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("correct auth: got %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("unexpected content-type: %s", ct)
	}
}

func TestServeHTTPRejectsQueryWrongPathAndMethod(t *testing.T) {
	h, token := newTestHandler(t)
	srv := httptest.NewServer(h)
	defer srv.Close()
	authed := func(method, path string) *http.Response {
		req, _ := http.NewRequest(method, srv.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	if resp := authed(http.MethodGet, "/metrics?x=1"); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("query params: got %d", resp.StatusCode)
	}
	if resp := authed(http.MethodGet, "/other"); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("wrong path: got %d", resp.StatusCode)
	}
	if resp := authed(http.MethodPost, "/metrics"); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("wrong method: got %d", resp.StatusCode)
	}
}

func TestServeHTTPCollectionFailureReturns503(t *testing.T) {
	token := testToken()
	h, err := New(Options{Token: token, Timeout: time.Second, Collect: func(context.Context) (domain.Bundle, error) {
		return domain.Bundle{}, context.DeadlineExceeded
	}, Analyze: okAnalyze})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/metrics", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on collection failure, got %d", resp.StatusCode)
	}
}

func TestHealthRequiresLoopbackAndAuth(t *testing.T) {
	h, token := newTestHandler(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	readyCh := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, "127.0.0.1:0", h, false, servetls.Config{}, func(addr string) { readyCh <- addr })
	}()
	var addr string
	select {
	case addr = <-readyCh:
	case <-time.After(3 * time.Second):
		t.Fatal("server never became ready")
	}
	if err := Health(context.Background(), addr, token, "", ""); err != nil {
		t.Fatalf("expected healthy: %v", err)
	}
	if err := Health(context.Background(), addr, "wrong", "", ""); err == nil {
		t.Fatal("health succeeded with wrong token")
	}
	if err := Health(context.Background(), "example.com:80", token, "", ""); err == nil {
		t.Fatal("expected non-loopback health target to be rejected")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("serve did not shut down")
	}
}

func TestServeBindsLoopbackOnlyByDefault(t *testing.T) {
	h, _ := newTestHandler(t)
	for _, addr := range []string{"example.com:0", "0.0.0.0:0", "::0"} {
		if err := Serve(context.Background(), addr, h, false, servetls.Config{}, nil); err == nil {
			t.Fatalf("non-loopback bind accepted without --allow-nonloopback-bind: %s", addr)
		}
	}
}

func TestServeAllowsNonLoopbackWhenExplicitlyOptedIn(t *testing.T) {
	h, _ := newTestHandler(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	readyCh := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, "0.0.0.0:0", h, true, servetls.Config{}, func(addr string) { readyCh <- addr })
	}()
	select {
	case <-readyCh:
	case <-time.After(3 * time.Second):
		t.Fatal("server never became ready with allowNonLoopback=true")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("serve did not shut down")
	}
}

// TestServeAndHealthOverRealTLS proves metrics.Serve/Health actually
// terminate and verify real TLS end to end (not just that servetls's own
// unit tests do, in isolation) once --tls-cert-file/--tls-key-file (and
// Health's matching --tls-trust-file/--tls-server-name) are set.
func TestServeAndHealthOverRealTLS(t *testing.T) {
	h, token := newTestHandler(t)
	dir := t.TempDir() + "/certs"
	if err := guardianwebhook.GenerateCert(dir, "k8g-metrics", "demo"); err != nil {
		t.Fatal(err)
	}
	certFile, keyFile, caFile := dir+"/tls.crt", dir+"/tls.key", dir+"/ca.crt"
	serverName := "k8g-metrics.demo.svc"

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

	if err := Health(context.Background(), addr, token, caFile, serverName); err != nil {
		t.Fatalf("expected a trusted TLS health check to succeed, got %v", err)
	}
	// Missing tlsTrustFile means Health tries plain HTTP against a TLS
	// listener -- must fail, never silently "succeed" against the wrong
	// transport.
	if err := Health(context.Background(), addr, token, "", ""); err == nil {
		t.Fatal("expected a plain-HTTP health check against a TLS listener to fail")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("serve did not shut down")
	}
}

func TestServeStillRejectsUnparsableAddressEvenWhenAllowed(t *testing.T) {
	h, _ := newTestHandler(t)
	if err := Serve(context.Background(), "not-an-address", h, true, servetls.Config{}, nil); err == nil {
		t.Fatal("expected an unparsable address to be rejected even with allowNonLoopback=true")
	}
}
