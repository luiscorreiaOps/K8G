package servetls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// testCA is a minimal, self-contained CA for this package's own tests --
// deliberately independent of guardianwebhook.GenerateCert (that
// package's own concern is one fixed service/namespace DNS shape;
// servetls is general-purpose and needs more than one independently
// signed identity per test, e.g. a server cert and a SEPARATE client
// trust anchor, to actually exercise mTLS acceptance/rejection).
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCA(t *testing.T, cn string) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testCA{cert: cert, key: key}
}

func (ca testCA) writePEM(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "ca.crt")
	writeCertPEM(t, path, ca.cert.Raw)
	return path
}

// leaf issues a certificate signed by ca, for either server (dnsNames
// set, ExtKeyUsageServerAuth) or client (ExtKeyUsageClientAuth) use, and
// writes it (and its private key) to dir, returning both paths.
func (ca testCA) leaf(t *testing.T, dir, cn string, dnsNames []string, server bool) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	extKeyUsage := x509.ExtKeyUsageClientAuth
	if server {
		extKeyUsage = x509.ExtKeyUsageServerAuth
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{extKeyUsage},
		DNSNames:     dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	certPath = filepath.Join(dir, cn+".crt")
	keyPath = filepath.Join(dir, cn+".key")
	writeCertPEM(t, certPath, der)
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	writeKeyPEM(t, keyPath, keyDER)
	return certPath, keyPath
}

func writeCertPEM(t *testing.T, path string, der []byte) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		t.Fatal(err)
	}
}

func writeKeyPEM(t *testing.T, path string, der []byte) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := pem.Encode(f, &pem.Block{Type: "EC PRIVATE KEY", Bytes: der}); err != nil {
		t.Fatal(err)
	}
}

func TestConfigDisabledServesPlainHTTP(t *testing.T) {
	var c Config
	if c.Enabled() {
		t.Fatal("zero-value Config must report disabled")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })}
	go c.Serve(server, listener)
	defer server.Close()
	time.Sleep(50 * time.Millisecond)
	resp, err := http.Get("http://" + listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("expected plain HTTP to work, got %d", resp.StatusCode)
	}
}

func TestConfigEnabledServesRealTLS(t *testing.T) {
	dir := t.TempDir()
	ca := newTestCA(t, "test-ca")
	caFile := ca.writePEM(t, dir)
	certFile, keyFile := ca.leaf(t, dir, "server", []string{"server.test"}, true)

	c := Config{CertFile: certFile, KeyFile: keyFile}
	if !c.Enabled() {
		t.Fatal("expected Enabled() once CertFile/KeyFile are set")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })}
	go c.Serve(server, listener)
	defer server.Close()
	time.Sleep(50 * time.Millisecond)

	// A plain HTTP client must never get the handler's real 200 response
	// from a TLS listener -- Go's server replies with a plaintext "you
	// spoke HTTP to an HTTPS endpoint" diagnostic over the raw
	// connection rather than simply refusing it, so check the status
	// rather than assuming a transport-level error.
	plainClient := &http.Client{Timeout: time.Second}
	if resp, err := plainClient.Get("http://" + listener.Addr().String()); err == nil {
		defer resp.Body.Close()
		if resp.StatusCode == 200 {
			t.Fatal("expected a plain HTTP request to a TLS listener to never reach the real handler")
		}
	}

	trust, err := TrustConfig(caFile)
	if err != nil {
		t.Fatal(err)
	}
	trust.ServerName = "server.test"
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: trust}}
	resp, err := client.Get("https://" + listener.Addr().String())
	if err != nil {
		t.Fatalf("expected a trusted TLS client to succeed, got %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	// An untrusting client (no custom RootCAs) must reject the
	// self-signed certificate.
	untrusting := &http.Client{Timeout: time.Second}
	if _, err := untrusting.Get("https://" + listener.Addr().String()); err == nil {
		t.Fatal("expected an untrusting client to reject the self-signed certificate")
	}
}

func TestConfigMutualTLSRequiresAClientCertificate(t *testing.T) {
	dir := t.TempDir()
	serverCA := newTestCA(t, "server-ca")
	certFile, keyFile := serverCA.leaf(t, dir, "server", []string{"server.test"}, true)

	clientCA := newTestCA(t, "client-ca")
	clientCAFile := clientCA.writePEM(t, dir)
	clientCertFile, clientKeyFile := clientCA.leaf(t, dir, "client", nil, false)

	// A second, unrelated CA used only to prove a client cert from the
	// WRONG CA is rejected.
	otherCA := newTestCA(t, "other-ca")
	otherCertFile, otherKeyFile := otherCA.leaf(t, dir, "impostor", nil, false)

	c := Config{CertFile: certFile, KeyFile: keyFile, ClientCAFile: clientCAFile}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })}
	go c.Serve(server, listener)
	defer server.Close()
	time.Sleep(50 * time.Millisecond)

	// Trust the SERVER's own leaf directly (self-contained test, avoids
	// needing the server CA's own cert file separately).
	serverTrustPool := x509.NewCertPool()
	leafPEM, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	if !serverTrustPool.AppendCertsFromPEM(leafPEM) {
		t.Fatal("failed to build server trust pool")
	}

	// No client certificate presented at all -- the handshake itself
	// must fail, not merely return an application-level 401/403.
	noClientCert := &http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: serverTrustPool, ServerName: "server.test"}}}
	if _, err := noClientCert.Get("https://" + listener.Addr().String()); err == nil {
		t.Fatal("expected mTLS to reject a connection with no client certificate")
	}

	// A client certificate signed by an UNRELATED CA is rejected.
	otherPair, err := tls.LoadX509KeyPair(otherCertFile, otherKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	foreignClient := &http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: serverTrustPool, ServerName: "server.test", Certificates: []tls.Certificate{otherPair}}}}
	if _, err := foreignClient.Get("https://" + listener.Addr().String()); err == nil {
		t.Fatal("expected mTLS to reject a client certificate from an unrelated CA")
	}

	// The legitimate client certificate, signed by clientCAFile's own
	// CA, is accepted.
	clientPair, err := tls.LoadX509KeyPair(clientCertFile, clientKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	okClient := &http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: serverTrustPool, ServerName: "server.test", Certificates: []tls.Certificate{clientPair}}}}
	resp, err := okClient.Get("https://" + listener.Addr().String())
	if err != nil {
		t.Fatalf("expected a client certificate signed by the trusted CA to be accepted, got %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
}

func TestServeRejectsHalfConfiguredTLS(t *testing.T) {
	c := Config{CertFile: "/some/path.crt"} // KeyFile deliberately unset
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	server := &http.Server{}
	if err := c.Serve(server, listener); err == nil {
		t.Fatal("expected a cert file with no key file to be rejected")
	}
}

func TestTrustConfigRejectsMissingOrInvalidFile(t *testing.T) {
	if _, err := TrustConfig(filepath.Join(t.TempDir(), "does-not-exist.crt")); err == nil {
		t.Fatal("expected a missing trust file to fail")
	}
	bad := filepath.Join(t.TempDir(), "bad.crt")
	if err := os.WriteFile(bad, []byte("not a certificate"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := TrustConfig(bad); err == nil {
		t.Fatal("expected a non-PEM trust file to fail")
	}
}
