package agui

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/guardianwebhook"
	"github.com/luiscorreiaOps/K8G/internal/incidents"
	"github.com/luiscorreiaOps/K8G/internal/servetls"
)

// TestServeStreamsARunOverRealTLS: like a2a and metrics, AG-UI can
// terminate TLS itself, so a UI on another host does not need a mesh to
// keep the bearer token off the wire. A client trusting the CA gets the
// run; a plain-HTTP client gets nothing.
func TestServeStreamsARunOverRealTLS(t *testing.T) {
	h, err := New(Options{
		Token: testToken(), Namespace: "demo", Timeout: 10 * time.Second,
		Collect: func(context.Context) (domain.Bundle, error) {
			return domain.Bundle{SchemaVersion: domain.Version, Cluster: "c", Namespace: "demo"}, nil
		},
		Analyze: func(domain.Bundle) domain.Report { return testReport() },
		Group:   func(r domain.Report) []domain.Incident { return incidents.Group(r) },
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir() + "/certs"
	if err := guardianwebhook.GenerateCert(dir, "k8g-agui", "demo"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan string, 1)
	done := make(chan error, 1)
	tlsConfig := servetls.Config{CertFile: dir + "/tls.crt", KeyFile: dir + "/tls.key"}
	go func() { done <- Serve(ctx, "127.0.0.1:0", h, false, tlsConfig, func(a string) { ready <- a }) }()
	var addr string
	select {
	case addr = <-ready:
	case err := <-done:
		t.Fatalf("serve failed: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("server never became ready")
	}
	post := func(scheme string, client *http.Client) (*http.Response, error) {
		req, _ := http.NewRequest(http.MethodPost, scheme+"://"+addr+Path, strings.NewReader(input("scan")))
		req.Header.Set("Authorization", "Bearer "+testToken())
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "text/event-stream")
		return client.Do(req)
	}
	_, client, err := servetls.LoopbackClient(addr, dir+"/ca.crt", "k8g-agui.demo.svc", 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := post("https", client)
	if err != nil {
		t.Fatalf("a client trusting the CA could not run: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"type":"RunFinished"`) {
		t.Fatalf("the run did not finish over TLS: %d %s", resp.StatusCode, body)
	}
	plain := &http.Client{Timeout: 3 * time.Second}
	if resp, err := post("http", plain); err == nil {
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if strings.Contains(string(b), `"type":"RunStarted"`) {
			t.Fatal("a plain-HTTP client was served by the TLS listener")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not shut down")
	}
}
