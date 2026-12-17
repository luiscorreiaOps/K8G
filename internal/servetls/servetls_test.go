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

// leaf issues a certificate signed by ca, for either server (dnsNames
// set, ExtKeyUsageServerAuth) or client (ExtKeyUsageClientAuth) use, and
// writes it (and its private key) to dir, returning both paths. serial
// is caller-chosen (rather than always the same fixed value) so tests
// that issue more than one leaf from the same CA -- e.g. to revoke one
// but not the other -- can tell them apart by serial number exactly as
// a real CRL would.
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
	certFile, keyFile := serverCA.leaf(t, dir, "server", []string{"server.test"}, true, 2)

	clientCA := newTestCA(t, "client-ca")
	clientCAFile := clientCA.writePEM(t, dir)
	clientCertFile, clientKeyFile := clientCA.leaf(t, dir, "client", nil, false, 2)

	// A second, unrelated CA used only to prove a client cert from the
	// WRONG CA is rejected.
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

// crl issues a CRL signed by ca, revoking exactly revokedSerials, valid
// until nextUpdate, and writes it (PEM-encoded, the common on-disk
// shape) to dir/name.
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

// TestServeReloadsRotatedServerCertificateWithoutRestart reproduces the
// real rotation gap: before Serve's GetCertificate reload, a server
// loaded CertFile/KeyFile exactly once at startup, so an operator
// rotating a cert in place (the normal cert-manager/ACME renewal shape)
// had no effect until the process was restarted.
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
	// Some filesystems have coarse mtime resolution; force a visibly
	// later modtime so the reload check is exercised deterministically
	// rather than depending on scheduling luck.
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

// TestServeRejectsAllMTLSWhenCRLIsStale reproduces the fail-closed
// requirement: a CRL past its own NextUpdate must never be silently
// treated as "nothing is revoked" -- every mTLS connection is refused
// until a current CRL is back in place.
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
