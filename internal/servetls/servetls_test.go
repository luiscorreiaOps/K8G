package servetls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// testCA is a minimal CA for these tests, which need several independent
// identities (server certificate, separate client trust anchors) to
// exercise mTLS acceptance and rejection.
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
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature | x509.KeyUsageCRLSign,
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

// leaf issues a server (dnsNames set) or client certificate signed by ca
// and writes it and its key to dir, returning both paths. serial lets
// tests revoke one leaf of a CA but not another.
func (ca testCA) leaf(t *testing.T, dir, cn string, dnsNames []string, server bool, serial int64) (certPath, keyPath string) {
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
		SerialNumber: big.NewInt(serial),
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
	certFile, keyFile := ca.leaf(t, dir, "server", []string{"server.test"}, true, 2)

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

	// Go's TLS server answers plain HTTP with a plaintext 400 diagnostic
	// instead of failing the connection, so check the status code.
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
	certFile, keyFile := serverCA.leaf(t, dir, "server", []string{"server.test"}, true, 2)

	clientCA := newTestCA(t, "client-ca")
	clientCAFile := clientCA.writePEM(t, dir)
	clientCertFile, clientKeyFile := clientCA.leaf(t, dir, "client", nil, false, 2)

	// An unrelated CA whose client certificates must be rejected.
	otherCA := newTestCA(t, "other-ca")
	otherCertFile, otherKeyFile := otherCA.leaf(t, dir, "impostor", nil, false, 2)

	c := Config{CertFile: certFile, KeyFile: keyFile, ClientCAFile: clientCAFile}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })}
	go c.Serve(server, listener)
	defer server.Close()
	time.Sleep(50 * time.Millisecond)

	// Trust the server leaf directly.
	serverTrustPool := x509.NewCertPool()
	leafPEM, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	if !serverTrustPool.AppendCertsFromPEM(leafPEM) {
		t.Fatal("failed to build server trust pool")
	}

	// Without a client certificate the handshake itself must fail.
	noClientCert := &http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: serverTrustPool, ServerName: "server.test"}}}
	if _, err := noClientCert.Get("https://" + listener.Addr().String()); err == nil {
		t.Fatal("expected mTLS to reject a connection with no client certificate")
	}

	otherPair, err := tls.LoadX509KeyPair(otherCertFile, otherKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	foreignClient := &http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: serverTrustPool, ServerName: "server.test", Certificates: []tls.Certificate{otherPair}}}}
	if _, err := foreignClient.Get("https://" + listener.Addr().String()); err == nil {
		t.Fatal("expected mTLS to reject a client certificate from an unrelated CA")
	}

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

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, raw, 0600); err != nil {
		t.Fatal(err)
	}
}

// crl writes a PEM CRL signed by ca to dir/name, revoking revokedSerials
// and valid until nextUpdate.
func (ca testCA) crl(t *testing.T, dir, name string, revokedSerials []int64, nextUpdate time.Time) string {
	t.Helper()
	var entries []x509.RevocationListEntry
	for _, s := range revokedSerials {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: big.NewInt(s), RevocationTime: time.Now()})
	}
	template := &x509.RevocationList{
		Number:                    big.NewInt(1),
		ThisUpdate:                nextUpdate.Add(-2 * time.Hour),
		NextUpdate:                nextUpdate,
		RevokedCertificateEntries: entries,
	}
	der, err := x509.CreateRevocationList(rand.Reader, template, ca.cert, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name+".crl")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := pem.Encode(f, &pem.Block{Type: "X509 CRL", Bytes: der}); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestServeReloadsRotatedServerCertificateWithoutRestart covers in-place
// rotation as done by cert-manager or ACME renewals.
func TestServeReloadsRotatedServerCertificateWithoutRestart(t *testing.T) {
	dir := t.TempDir()
	ca := newTestCA(t, "test-ca")
	caFile := ca.writePEM(t, dir)
	certFile := filepath.Join(dir, "server.crt")
	keyFile := filepath.Join(dir, "server.key")

	issue := func(cn string) {
		tmpCert, tmpKey := ca.leaf(t, dir, cn, []string{"server.test"}, true, 2)
		copyFile(t, tmpCert, certFile)
		copyFile(t, tmpKey, keyFile)
	}
	issue("server-v1")

	c := Config{CertFile: certFile, KeyFile: keyFile}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })}
	go c.Serve(server, listener)
	defer server.Close()
	time.Sleep(50 * time.Millisecond)

	trust, err := TrustConfig(caFile)
	if err != nil {
		t.Fatal(err)
	}
	trust.ServerName = "server.test"
	dialAndGetCN := func() string {
		conn, err := tls.Dial("tcp", listener.Addr().String(), trust)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		return conn.ConnectionState().PeerCertificates[0].Subject.CommonName
	}

	if cn := dialAndGetCN(); cn != "server-v1" {
		t.Fatalf("expected the initial certificate, got CN %q", cn)
	}

	issue("server-v2")
	// Some filesystems have coarse mtime resolution; force a later modtime
	// so the reload is deterministic.
	later := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(certFile, later, later); err != nil {
		t.Fatal(err)
	}

	if cn := dialAndGetCN(); cn != "server-v2" {
		t.Fatalf("expected the rotated certificate to be served on the next handshake, got CN %q", cn)
	}
}

func TestServeRejectsRevokedClientCertificate(t *testing.T) {
	dir := t.TempDir()
	serverCA := newTestCA(t, "server-ca")
	certFile, keyFile := serverCA.leaf(t, dir, "server", []string{"server.test"}, true, 2)

	clientCA := newTestCA(t, "client-ca")
	clientCAFile := clientCA.writePEM(t, dir)
	goodCertFile, goodKeyFile := clientCA.leaf(t, dir, "good-client", nil, false, 10)
	revokedCertFile, revokedKeyFile := clientCA.leaf(t, dir, "revoked-client", nil, false, 20)
	crlFile := clientCA.crl(t, dir, "clients", []int64{20}, time.Now().Add(time.Hour))

	c := Config{CertFile: certFile, KeyFile: keyFile, ClientCAFile: clientCAFile, CRLFile: crlFile}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })}
	go c.Serve(server, listener)
	defer server.Close()
	time.Sleep(50 * time.Millisecond)

	serverTrustPool := x509.NewCertPool()
	leafPEM, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	if !serverTrustPool.AppendCertsFromPEM(leafPEM) {
		t.Fatal("failed to build server trust pool")
	}

	goodPair, err := tls.LoadX509KeyPair(goodCertFile, goodKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	goodClient := &http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: serverTrustPool, ServerName: "server.test", Certificates: []tls.Certificate{goodPair}}}}
	resp, err := goodClient.Get("https://" + listener.Addr().String())
	if err != nil {
		t.Fatalf("expected a non-revoked client certificate to be accepted, got %v", err)
	}
	resp.Body.Close()

	revokedPair, err := tls.LoadX509KeyPair(revokedCertFile, revokedKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	revokedClient := &http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: serverTrustPool, ServerName: "server.test", Certificates: []tls.Certificate{revokedPair}}}}
	if _, err := revokedClient.Get("https://" + listener.Addr().String()); err == nil {
		t.Fatal("expected a revoked client certificate to be rejected")
	}
}

// TestServeRejectsAllMTLSWhenCRLIsStale: a CRL past NextUpdate fails
// closed rather than meaning "nothing is revoked".
func TestServeRejectsAllMTLSWhenCRLIsStale(t *testing.T) {
	dir := t.TempDir()
	serverCA := newTestCA(t, "server-ca")
	certFile, keyFile := serverCA.leaf(t, dir, "server", []string{"server.test"}, true, 2)

	clientCA := newTestCA(t, "client-ca")
	clientCAFile := clientCA.writePEM(t, dir)
	clientCertFile, clientKeyFile := clientCA.leaf(t, dir, "client", nil, false, 10)
	staleCRLFile := clientCA.crl(t, dir, "clients", nil, time.Now().Add(-time.Hour))

	c := Config{CertFile: certFile, KeyFile: keyFile, ClientCAFile: clientCAFile, CRLFile: staleCRLFile}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })}
	go c.Serve(server, listener)
	defer server.Close()
	time.Sleep(50 * time.Millisecond)

	serverTrustPool := x509.NewCertPool()
	leafPEM, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	if !serverTrustPool.AppendCertsFromPEM(leafPEM) {
		t.Fatal("failed to build server trust pool")
	}
	clientPair, err := tls.LoadX509KeyPair(clientCertFile, clientKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: serverTrustPool, ServerName: "server.test", Certificates: []tls.Certificate{clientPair}}}}
	if _, err := client.Get("https://" + listener.Addr().String()); err == nil {
		t.Fatal("expected a stale (past NextUpdate) CRL to reject every mTLS connection, not permit them")
	}
}

func TestServeEnforcesAllowedClientNamesAllowlist(t *testing.T) {
	dir := t.TempDir()
	serverCA := newTestCA(t, "server-ca")
	certFile, keyFile := serverCA.leaf(t, dir, "server", []string{"server.test"}, true, 2)

	clientCA := newTestCA(t, "client-ca")
	clientCAFile := clientCA.writePEM(t, dir)
	allowedCertFile, allowedKeyFile := clientCA.leaf(t, dir, "allowed-client", nil, false, 10)
	otherCertFile, otherKeyFile := clientCA.leaf(t, dir, "other-client", nil, false, 20)

	c := Config{CertFile: certFile, KeyFile: keyFile, ClientCAFile: clientCAFile, AllowedClientNames: []string{"allowed-client"}}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })}
	go c.Serve(server, listener)
	defer server.Close()
	time.Sleep(50 * time.Millisecond)

	serverTrustPool := x509.NewCertPool()
	leafPEM, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	if !serverTrustPool.AppendCertsFromPEM(leafPEM) {
		t.Fatal("failed to build server trust pool")
	}

	allowedPair, err := tls.LoadX509KeyPair(allowedCertFile, allowedKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	allowedClient := &http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: serverTrustPool, ServerName: "server.test", Certificates: []tls.Certificate{allowedPair}}}}
	resp, err := allowedClient.Get("https://" + listener.Addr().String())
	if err != nil {
		t.Fatalf("expected the allowlisted common name to be accepted, got %v", err)
	}
	resp.Body.Close()

	otherPair, err := tls.LoadX509KeyPair(otherCertFile, otherKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	otherClient := &http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: serverTrustPool, ServerName: "server.test", Certificates: []tls.Certificate{otherPair}}}}
	if _, err := otherClient.Get("https://" + listener.Addr().String()); err == nil {
		t.Fatal("expected a valid but non-allowlisted common name to be rejected")
	}
}

func TestConfigValidateRejectsCRLOrAllowlistWithoutClientCA(t *testing.T) {
	dir := t.TempDir()
	ca := newTestCA(t, "test-ca")
	certFile, keyFile := ca.leaf(t, dir, "server", []string{"server.test"}, true, 2)

	for _, c := range []Config{
		{CertFile: certFile, KeyFile: keyFile, CRLFile: "/some/file.crl"},
		{CertFile: certFile, KeyFile: keyFile, AllowedClientNames: []string{"someone"}},
	} {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		server := &http.Server{}
		err = c.Serve(server, listener)
		listener.Close()
		if err == nil {
			t.Fatalf("expected %+v to be rejected without ClientCAFile set", c)
		}
	}
}

// TestServeRejectsClientRevokedAfterItsSessionWasIssued: Go skips
// VerifyPeerCertificate on a resumed TLS session, so the revocation and
// allowlist checks must also run for resumed connections.
func TestServeRejectsClientRevokedAfterItsSessionWasIssued(t *testing.T) {
	dir := t.TempDir()
	serverCA := newTestCA(t, "server-ca")
	certFile, keyFile := serverCA.leaf(t, dir, "server", []string{"server.test"}, true, 2)
	clientCA := newTestCA(t, "client-ca")
	clientCAFile := clientCA.writePEM(t, dir)
	clientCertFile, clientKeyFile := clientCA.leaf(t, dir, "client", nil, false, 30)
	crlFile := clientCA.crl(t, dir, "clients", nil, time.Now().Add(time.Hour))

	c := Config{CertFile: certFile, KeyFile: keyFile, ClientCAFile: clientCAFile, CRLFile: crlFile}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })}
	go c.Serve(server, listener)
	defer server.Close()
	time.Sleep(50 * time.Millisecond)

	leafPEM, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	trust := x509.NewCertPool()
	trust.AppendCertsFromPEM(leafPEM)
	pair, err := tls.LoadX509KeyPair(clientCertFile, clientKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	cache := tls.NewLRUClientSessionCache(4)
	dial := func() (tls.ConnectionState, error) {
		conn, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{RootCAs: trust, ServerName: "server.test", Certificates: []tls.Certificate{pair}, ClientSessionCache: cache})
		if err != nil {
			return tls.ConnectionState{}, err
		}
		defer conn.Close()
		// TLS 1.3 reports a client-certificate rejection on the first read.
		conn.SetDeadline(time.Now().Add(time.Second))
		if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: server.test\r\nConnection: close\r\n\r\n")); err != nil {
			return tls.ConnectionState{}, err
		}
		buf := make([]byte, 12)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return tls.ConnectionState{}, err
		}
		return conn.ConnectionState(), nil
	}
	if _, err := dial(); err != nil {
		t.Fatalf("first connection: %v", err)
	}
	// Prove resumption actually happens while the certificate is valid.
	if cs, err := dial(); err != nil || !cs.DidResume {
		t.Fatalf("expected a resumed session before revocation (resumed=%v, err=%v)", cs.DidResume, err)
	}
	// Revoke the client; replace the CRL file the server reloads.
	time.Sleep(10 * time.Millisecond)
	clientCA.crl(t, dir, "clients", []int64{30}, time.Now().Add(time.Hour))
	future := time.Now().Add(2 * time.Second)
	os.Chtimes(crlFile, future, future)
	if cs, err := dial(); err == nil {
		t.Fatalf("revoked client was accepted (resumed=%v)", cs.DidResume)
	}
}

func TestCertReloaderServesThePreviousPairDuringAHalfRotation(t *testing.T) {
	dir := t.TempDir()
	ca := newTestCA(t, "test-ca")
	certFile := filepath.Join(dir, "server.crt")
	keyFile := filepath.Join(dir, "server.key")
	v1Cert, v1Key := ca.leaf(t, dir, "server-v1", []string{"server.test"}, true, 2)
	copyFile(t, v1Cert, certFile)
	copyFile(t, v1Key, keyFile)
	r := newCertReloader(certFile, keyFile)
	cn := func() string {
		t.Helper()
		cert, err := r.get()
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		return leaf.Subject.CommonName
	}
	if got := cn(); got != "server-v1" {
		t.Fatal(got)
	}
	// Only the certificate is replaced so far: the pair no longer matches.
	v2Cert, v2Key := ca.leaf(t, dir, "server-v2", []string{"server.test"}, true, 3)
	copyFile(t, v2Cert, certFile)
	later := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(certFile, later, later); err != nil {
		t.Fatal(err)
	}
	if got := cn(); got != "server-v1" {
		t.Fatalf("a mismatched half-rotated pair must keep serving v1, got %q", got)
	}
	// The key arrives later: its change alone triggers the reload.
	copyFile(t, v2Key, keyFile)
	evenLater := later.Add(2 * time.Second)
	if err := os.Chtimes(keyFile, evenLater, evenLater); err != nil {
		t.Fatal(err)
	}
	if got := cn(); got != "server-v2" {
		t.Fatalf("the completed rotation must be picked up, got %q", got)
	}
}

func TestCRLReloadFailureStaysFailClosed(t *testing.T) {
	dir := t.TempDir()
	ca := newTestCA(t, "client-ca")
	crlFile := ca.crl(t, dir, "clients", nil, time.Now().Add(time.Hour))
	c := &fileCache[[]*x509.RevocationList]{path: crlFile, parse: parseCRLs}
	if _, err := c.get(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(crlFile, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(crlFile, later, later); err != nil {
		t.Fatal(err)
	}
	if _, err := c.get(); err == nil {
		t.Fatal("an unreadable revocation list must be an error, never the stale cached one")
	}
}

// TestRevocationIsCheckedAgainstTheLeafsOwnIssuer: serial numbers are
// unique per issuer only. With two client CAs, each certificate must be
// checked against its own CA's CRL: a serial revoked by one CA must not
// refuse the other CA's certificate, a certificate revoked by the second
// CA must not pass because only the first CRL was read, and a CA with no
// CRL in the file is refused.
func TestRevocationIsCheckedAgainstTheLeafsOwnIssuer(t *testing.T) {
	dir := t.TempDir()
	serverCA := newTestCA(t, "server-ca")
	certFile, keyFile := serverCA.leaf(t, dir, "server", []string{"server.test"}, true, 2)
	caA, caB, caC := newTestCA(t, "client-ca-a"), newTestCA(t, "client-ca-b"), newTestCA(t, "client-ca-c")
	clientCAFile := filepath.Join(dir, "client-cas.crt")
	var bundle []byte
	for _, ca := range []testCA{caA, caB, caC} {
		bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})...)
	}
	if err := os.WriteFile(clientCAFile, bundle, 0o600); err != nil {
		t.Fatal(err)
	}
	dirA, dirB, dirC := t.TempDir(), t.TempDir(), t.TempDir()
	crlA, err := os.ReadFile(caA.crl(t, dirA, "a", []int64{20}, time.Now().Add(time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	crlB, err := os.ReadFile(caB.crl(t, dirB, "b", []int64{30}, time.Now().Add(time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	crlFile := filepath.Join(dir, "clients.crl")
	if err := os.WriteFile(crlFile, append(crlA, crlB...), 0o600); err != nil {
		t.Fatal(err)
	}
	c := Config{CertFile: certFile, KeyFile: keyFile, ClientCAFile: clientCAFile, CRLFile: crlFile}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })}
	go c.Serve(server, listener)
	defer server.Close()
	time.Sleep(50 * time.Millisecond)
	trust := x509.NewCertPool()
	trust.AddCert(serverCA.cert)
	accepted := func(ca testCA, d, cn string, serial int64) bool {
		cf, kf := ca.leaf(t, d, cn, nil, false, serial)
		pair, err := tls.LoadX509KeyPair(cf, kf)
		if err != nil {
			t.Fatal(err)
		}
		client := &http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: trust, ServerName: "server.test", Certificates: []tls.Certificate{pair}}}}
		resp, err := client.Get("https://" + listener.Addr().String())
		if err != nil {
			return false
		}
		resp.Body.Close()
		return true
	}
	for _, tc := range []struct {
		name   string
		ca     testCA
		dir    string
		serial int64
		want   bool
	}{
		{"CA A, revoked serial", caA, dirA, 20, false},
		{"CA A, good serial", caA, dirA, 10, true},
		{"CA B, the serial CA A revoked", caB, dirB, 20, true},
		{"CA B, revoked in the second CRL of the file", caB, dirB, 30, false},
		{"CA C, which has no CRL", caC, dirC, 10, false},
	} {
		if got := accepted(tc.ca, tc.dir, tc.name, tc.serial); got != tc.want {
			t.Errorf("%s: accepted=%v, want %v", tc.name, got, tc.want)
		}
	}
}
