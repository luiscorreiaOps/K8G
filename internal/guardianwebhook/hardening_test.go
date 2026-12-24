package guardianwebhook

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admission/v1"
)

// startTLS serves h over TLS with the webhook's own TLS configuration.
func startTLS(t *testing.T, h http.Handler, clientCAFile string) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	dir := filepath.Join(t.TempDir(), "certs")
	if err := GenerateCert(dir, "svc", "ns"); err != nil {
		t.Fatal(err)
	}
	cfg, err := ServerTLSConfig(&CertReloader{CertFile: filepath.Join(dir, "tls.crt"), KeyFile: filepath.Join(dir, "tls.key")}, clientCAFile)
	if err != nil {
		t.Fatal(err)
	}
	srv.TLS = cfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func insecureTLS() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true} // #nosec G402 -- test server with a throwaway certificate
}

// TestSlowClientsCannotStarveRealReviews reproduces the slowloris attack:
// connections that send headers and then trickle their body used to take
// every in-flight slot before reading, so a real review got 429 and, with
// failurePolicy Ignore, the API server admitted it. The body is now read
// before a slot is taken, under reviewReadTimeout.
func TestSlowClientsCannotStarveRealReviews(t *testing.T) {
	defer func(old time.Duration) { reviewReadTimeout = old }(reviewReadTimeout)
	reviewReadTimeout = 500 * time.Millisecond
	defer func(old time.Duration) { inFlightWait = old }(inFlightWait)
	inFlightWait = time.Second
	h := &Handler{MaxInFlight: 1}
	srv := startTLS(t, h, "")
	addr := strings.TrimPrefix(srv.URL, "https://")

	const slowClients = 8
	var conns []*tls.Conn
	for i := 0; i < slowClients; i++ {
		conn, err := tls.Dial("tcp", addr, insecureTLS())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := io.WriteString(conn, "POST /validate HTTP/1.1\r\nHost: webhook\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{"); err != nil {
			t.Fatal(err)
		}
		conns = append(conns, conn)
	}
	time.Sleep(100 * time.Millisecond) // let every slow request reach the handler

	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: insecureTLS()}}
	start := time.Now()
	resp, err := client.Post(srv.URL+"/validate", "application/json", bytes.NewReader(review("real", "", "namespaces", "DELETE", "", "k8g-action-lab")))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	elapsed := time.Since(start)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected the real review to be answered while %d slow clients hold connections, got %d", slowClients, resp.StatusCode)
	}
	if elapsed >= inFlightWait {
		t.Fatalf("expected an answer without queueing for a slot, took %s", elapsed)
	}
	var out admissionv1.AdmissionReview
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.Response == nil || out.Response.Allowed || out.Response.UID != "real" {
		t.Fatalf("expected the protected delete to be denied, got %+v %v", out.Response, err)
	}

	// Each slow client is cut off with 408 once its body deadline passes.
	for _, conn := range conns {
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		status, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil || !strings.Contains(status, "408") {
			t.Fatalf("expected 408 for a slow body, got %q %v", status, err)
		}
	}
	waitBudgetReleased(t, h)
}

// waitBudgetReleased waits for every buffer reservation to be returned; a
// handler releases its own just after its response may have been read.
func waitBudgetReleased(t *testing.T, h *Handler) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		h.budgetMu.Lock()
		buffered, sources := h.small.used+h.large.used, len(h.small.by)+len(h.large.by)
		h.budgetMu.Unlock()
		if buffered == 0 && sources == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected every buffer reservation to be released, got %d bytes over %d sources", buffered, sources)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestOversizedReviewGets413(t *testing.T) {
	srv := httptest.NewServer(&Handler{})
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/validate", "application/json", bytes.NewReader(make([]byte, maxReviewBytes+10)))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", resp.StatusCode)
	}
}

func TestReviewBodiesBeyondTheBufferBudgetGet429(t *testing.T) {
	defer func(old int64) { maxBufferedBytesPerSource = old }(maxBufferedBytesPerSource)
	maxBufferedBytesPerSource = 16 << 10
	h := &Handler{}
	srv := httptest.NewServer(h)
	defer srv.Close()
	big := review("big", "", "configmaps", "UPDATE", "default", strings.Repeat("x", 64<<10))
	resp, err := http.Post(srv.URL+"/validate", "application/json", bytes.NewReader(big))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 for a body over the per-source buffer budget, got %d", resp.StatusCode)
	}
	if out := post(t, h, review("small", "", "namespaces", "DELETE", "", "other")); out.Response == nil || !out.Response.Allowed {
		t.Fatalf("expected a small review to be served after the budget was released, got %+v", out.Response)
	}
	waitBudgetReleased(t, h)
}

func TestConcurrentReviewsReleaseTheirBudget(t *testing.T) {
	h := &Handler{}
	srv := httptest.NewServer(h)
	defer srv.Close()
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := http.Post(srv.URL+"/validate", "application/json", bytes.NewReader(review("u", "", "namespaces", "DELETE", "", "other")))
			if err == nil {
				resp.Body.Close()
			}
		}()
	}
	wg.Wait()
	waitBudgetReleased(t, h)
}

func TestDecisionLogRecordsRemoteAddressAndUnauthenticatedClient(t *testing.T) {
	var log bytes.Buffer
	h := &Handler{Log: &log}
	post(t, h, review("u", "", "namespaces", "DELETE", "", "k8g-action-lab"))
	var line logLine
	if err := json.Unmarshal(bytes.TrimSpace(log.Bytes()), &line); err != nil {
		t.Fatal(err)
	}
	if line.RemoteAddr == "" || line.ClientAuthenticated {
		t.Fatalf("expected the remote address and clientAuthenticated=false, got %+v", line)
	}
}

// writeClientPKI creates a CA file and a client certificate it signed.
func writeClientPKI(t *testing.T) (caFile string, clientCert tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-client-ca"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "kube-apiserver"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caFile = filepath.Join(t.TempDir(), "client-ca.crt")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return caFile, tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}
}

func TestClientCertificateRequiredWhenConfigured(t *testing.T) {
	caFile, clientCert := writeClientPKI(t)
	var log bytes.Buffer
	h := &Handler{Log: &log, RequireClientCert: true}
	srv := startTLS(t, h, caFile)

	anonymous := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: insecureTLS()}}
	resp, err := anonymous.Post(srv.URL+"/validate", "application/json", bytes.NewReader(review("forged", "", "namespaces", "DELETE", "", "k8g-action-lab")))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for a review without a client certificate, got %d", resp.StatusCode)
	}
	if log.Len() != 0 {
		t.Fatalf("expected a refused review to stay out of the decision log, got %q", log.String())
	}
	if resp, err := anonymous.Get(srv.URL + "/status"); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for anonymous /status, got %v %v", resp, err)
	}
	if resp, err := anonymous.Get(srv.URL + "/readyz"); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected /readyz to stay open to probes, got %v %v", resp, err)
	}

	cfg := insecureTLS()
	cfg.Certificates = []tls.Certificate{clientCert}
	authed := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
	resp, err = authed.Post(srv.URL+"/validate", "application/json", bytes.NewReader(review("real", "", "namespaces", "DELETE", "", "k8g-action-lab")))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with a verified client certificate, got %d", resp.StatusCode)
	}
	var line logLine
	if err := json.Unmarshal(bytes.TrimSpace(log.Bytes()), &line); err != nil || !line.ClientAuthenticated {
		t.Fatalf("expected clientAuthenticated=true in the decision log, got %+v %v", line, err)
	}
	if resp, err := authed.Get(srv.URL + "/status"); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected /status for a verified client, got %v %v", resp, err)
	}

	// A certificate from another CA fails the handshake.
	_, foreign := writeClientPKI(t)
	cfg = insecureTLS()
	cfg.Certificates = []tls.Certificate{foreign}
	other := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
	if resp, err := other.Get(srv.URL + "/readyz"); err == nil {
		resp.Body.Close()
		t.Fatal("expected a client certificate from an unknown CA to fail the handshake")
	}
}

// dialFrom opens a TLS connection to addr from the loopback address ip,
// so tests can act as distinct source IPs (127.0.0.0/8 on Linux).
func dialFrom(ip, addr string) (*tls.Conn, error) {
	d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}, Timeout: 2 * time.Second}
	return tls.DialWithDialer(d, "tcp", addr, insecureTLS())
}

// TestStalledLargeBodiesCannotStarveSmallReviews reproduces the review
// finding: four source IPs each stall several large bodies, exhausting the
// shared buffer budget, so a small real review used to get 429 and, with
// failurePolicy Ignore, be admitted. Large bodies now only exhaust the
// large lane; the small review is still answered.
func TestStalledLargeBodiesCannotStarveSmallReviews(t *testing.T) {
	defer func(old time.Duration) { reviewReadTimeout = old }(reviewReadTimeout)
	reviewReadTimeout = 5 * time.Second
	h := &Handler{}
	srv := startTLS(t, h, "")
	addr := strings.TrimPrefix(srv.URL, "https://")
	if c, err := dialFrom("127.0.0.2", addr); err != nil {
		t.Skip("no extra loopback addresses on this platform:", err)
	} else {
		c.Close()
	}

	chunk := bytes.Repeat([]byte("x"), 900<<10)
	for _, ip := range []string{"127.0.0.1", "127.0.0.2", "127.0.0.3", "127.0.0.4"} {
		for i := 0; i < 3; i++ {
			conn, err := dialFrom(ip, addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			go func() {
				_, _ = io.WriteString(conn, "POST /validate HTTP/1.1\r\nHost: webhook\r\nContent-Type: application/json\r\nContent-Length: 1000000\r\n\r\n")
				_, _ = conn.Write(chunk) // then stall
			}()
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		h.budgetMu.Lock()
		used := h.large.used
		h.budgetMu.Unlock()
		if used > maxBufferedBytes-(1<<20) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the stalled bodies never filled the large lane (%d bytes)", used)
		}
		time.Sleep(20 * time.Millisecond)
	}

	client := func(ip string) *http.Client {
		d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}}
		return &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: insecureTLS(), DialContext: d.DialContext}}
	}
	// The large lane is exhausted: another large body is refused.
	big := review("big", "", "configmaps", "UPDATE", "default", strings.Repeat("y", 200<<10))
	resp, err := client("127.0.0.6").Post(srv.URL+"/validate", "application/json", bytes.NewReader(big))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected the exhausted large lane to refuse another large body, got %d", resp.StatusCode)
	}
	// A real review is small and still answered.
	resp, err = client("127.0.0.5").Post(srv.URL+"/validate", "application/json", bytes.NewReader(review("real", "", "namespaces", "DELETE", "", "k8g-action-lab")))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected a small real review to be answered while large bodies stall, got %d", resp.StatusCode)
	}
	var out admissionv1.AdmissionReview
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.Response == nil || out.Response.Allowed {
		t.Fatalf("expected the protected delete to be denied, got %+v %v", out.Response, err)
	}
}
