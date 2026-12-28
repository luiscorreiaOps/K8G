package otlpreceive

import (
	"context"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/guardianwebhook"
	"github.com/luiscorreiaOps/K8G/internal/servetls"
)

// TestServeAndHealthOverRealTLS: like a2a and metrics, the receiver can
// terminate TLS itself, so a collector elsewhere does not need a mesh to
// keep the bearer token off the wire; the health check verifies the
// certificate and a plain-HTTP client is refused.
func TestServeAndHealthOverRealTLS(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir() + "/certs"
	if err := guardianwebhook.GenerateCert(dir, "k8g-otlp", "demo"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan string, 1)
	done := make(chan error, 1)
	tlsConfig := servetls.Config{CertFile: dir + "/tls.crt", KeyFile: dir + "/tls.key"}
	go func() { done <- Serve(ctx, "127.0.0.1:0", h.handler, false, tlsConfig, func(a string) { ready <- a }) }()
	var addr string
	select {
	case addr = <-ready:
	case err := <-done:
		t.Fatalf("serve failed: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("server never became ready")
	}
	if err := Health(context.Background(), addr, testToken(), dir+"/ca.crt", "k8g-otlp.demo.svc"); err != nil {
		t.Fatalf("a trusted TLS health check failed: %v", err)
	}
	if err := Health(context.Background(), addr, testToken(), "", ""); err == nil {
		t.Fatal("plain HTTP against the TLS listener must fail")
	}
	if err := Health(context.Background(), addr, testToken(), dir+"/ca.crt", "someone-else.demo.svc"); err == nil {
		t.Fatal("a certificate for another name must not be trusted")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not shut down")
	}
}
