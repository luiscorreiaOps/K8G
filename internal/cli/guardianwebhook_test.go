package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/guardianwebhook"
	"github.com/luiscorreiaOps/K8G/internal/localapi"
)

func TestPolicyTestDeniesAgainstDefaultPolicy(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"guardian-webhook", "policy", "test", "--resource", "namespaces", "--operation", "DELETE", "--name", "k8g-action-lab"}, &out, &errOut)
	if code != 4 {
		t.Fatalf("expected exit 4 (denied by policy), got %d: out=%s err=%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "DENIED") {
		t.Fatalf("expected DENIED in output, got %q", out.String())
	}
}

func TestPolicyTestAllowsUnrelatedRequestAgainstDefaultPolicy(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"guardian-webhook", "policy", "test", "--resource", "configmaps", "--operation", "DELETE", "--namespace", "demo", "--name", "foo"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d: out=%s err=%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "ALLOWED") {
		t.Fatalf("expected ALLOWED in output, got %q", out.String())
	}
}

func TestPolicyTestAgainstCustomFileReplacesDefault(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.yaml")
	content := "rules:\n  - name: deny-secret-delete\n    apiGroups: [\"\"]\n    resources: [\"secrets\"]\n    operations: [\"DELETE\"]\n    reason: \"secrets protected\"\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	var out1, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"guardian-webhook", "policy", "test", "--file", path, "--resource", "secrets", "--operation", "DELETE", "--namespace", "demo", "--name", "creds"}, &out1, &errOut)
	if code != 4 || !strings.Contains(out1.String(), "DENIED") {
		t.Fatalf("expected the custom policy to deny deleting secrets, got code=%d out=%q", code, out1.String())
	}
	var out2 bytes.Buffer
	code2 := Execute(context.Background(), []string{"guardian-webhook", "policy", "test", "--file", path, "--resource", "namespaces", "--operation", "DELETE", "--name", "k8g-action-lab"}, &out2, &errOut)
	if code2 != 0 || !strings.Contains(out2.String(), "ALLOWED") {
		t.Fatalf("expected the custom policy to REPLACE the default (never mentions namespaces), got code=%d out=%q", code2, out2.String())
	}
}

func TestPolicyTestRejectsInvalidPolicyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, []byte("rules:\n  - resources: [\"pods\"]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"guardian-webhook", "policy", "test", "--file", path, "--resource", "pods", "--operation", "DELETE"}, &out, &errOut)
	if code != 3 {
		t.Fatalf("expected exit 3 (invalid policy), got %d: %s", code, errOut.String())
	}
}

func TestServeRejectsPolicyFileAndPolicyCRDTogether(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"guardian-webhook", "serve", "--cert", "/nonexistent-cert", "--key", "/nonexistent-key", "--policy-file", "/nonexistent-policy.yaml", "--policy-crd-namespace", "k8g-system", "--policy-crd-name", "default"}, &out, &errOut)
	if code != 2 {
		t.Fatalf("expected exit 2 (mutually exclusive policy sources), got %d: %s", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "mutually exclusive") {
		t.Fatalf("expected a mutually-exclusive error, got %q", errOut.String())
	}
}

func TestServeRejectsPolicyCRDNamespaceWithoutName(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"guardian-webhook", "serve", "--cert", "/nonexistent-cert", "--key", "/nonexistent-key", "--policy-crd-namespace", "k8g-system"}, &out, &errOut)
	if code != 2 {
		t.Fatalf("expected exit 2 (--policy-crd-namespace without --policy-crd-name), got %d: %s", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "set together") {
		t.Fatalf("expected a 'must be set together' error, got %q", errOut.String())
	}
}

func TestServeRejectsMaxInFlightBelowOne(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"guardian-webhook", "serve", "--cert", "/nonexistent-cert", "--key", "/nonexistent-key", "--max-in-flight", "0"}, &out, &errOut)
	if code != 2 || !strings.Contains(errOut.String(), "--max-in-flight") {
		t.Fatalf("expected exit 2 naming --max-in-flight, got %d: %s", code, errOut.String())
	}
}

func TestPolicyTestRequiresResourceAndOperation(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"guardian-webhook", "policy", "test"}, &out, &errOut)
	if code != 2 {
		t.Fatalf("expected exit 2 (missing required flags), got %d: %s", code, errOut.String())
	}
}

func TestGuardianWebhookServeRejectsAnUnreadableClientCA(t *testing.T) {
	t.Setenv("K8G_NO_WELCOME", "1")
	certs := filepath.Join(t.TempDir(), "certs")
	if err := guardianwebhook.GenerateCert(certs, "svc", "ns"); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"guardian-webhook", "serve", "--cert", filepath.Join(certs, "tls.crt"), "--key", filepath.Join(certs, "tls.key"), "--listen", "127.0.0.1:0", "--client-ca", filepath.Join(certs, "missing-ca.crt")}, &out, &errOut)
	if code != 2 || !strings.Contains(errOut.String(), "--client-ca") {
		t.Fatalf("expected exit 2 naming --client-ca, got %d: %s", code, errOut.String())
	}
}

func TestGuardianWebhookStatusSendsTheToken(t *testing.T) {
	t.Setenv("K8G_NO_WELCOME", "1")
	tokenFile := filepath.Join(t.TempDir(), "status-token.json")
	if err := localapi.GenerateToken(tokenFile); err != nil {
		t.Fatal(err)
	}
	token, err := localapi.LoadToken(tokenFile)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(&guardianwebhook.Handler{StatusToken: token})
	defer srv.Close()

	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"guardian-webhook", "status", "--endpoint", srv.URL, "--insecure-skip-verify"}, &out, &errOut)
	if code != 2 || !strings.Contains(errOut.String(), "--token-file") {
		t.Fatalf("expected exit 2 naming --token-file, got %d: %s", code, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	code = Execute(context.Background(), []string{"guardian-webhook", "status", "--endpoint", srv.URL, "--insecure-skip-verify", "--token-file", tokenFile}, &out, &errOut)
	if code != 0 || !strings.Contains(out.String(), `"mode": "enforce"`) {
		t.Fatalf("expected the status with a valid token, got %d: %s %s", code, out.String(), errOut.String())
	}
}

func TestGuardianWebhookStatusIsRefusedWithoutAuthentication(t *testing.T) {
	srv := httptest.NewTLSServer(&guardianwebhook.Handler{})
	defer srv.Close()
	client := srv.Client()
	resp, err := client.Get(srv.URL + "/status")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected /status to be refused when no status auth is configured, got %d", resp.StatusCode)
	}
}

func TestPolicyValidateRejectsAnEmptyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"guardian-webhook", "policy", "validate", "--file", path}, &out, &errOut)
	if code != 3 || !strings.Contains(errOut.String(), "empty") {
		t.Fatalf("expected exit 3 for an empty policy file, got %d: %s %s", code, out.String(), errOut.String())
	}
}

// writeWebhookClientPKI writes a client CA and a client certificate/key it
// signed, as PEM files.
func writeWebhookClientPKI(t *testing.T) (caFile, certFile, keyFile string) {
	t.Helper()
	dir := t.TempDir()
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
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "operator"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name, typ string, der []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	return write("ca.crt", "CERTIFICATE", caDER), write("client.crt", "CERTIFICATE", leafDER), write("client.key", "EC PRIVATE KEY", keyDER)
}

func TestGuardianWebhookStatusWithAClientCertificate(t *testing.T) {
	t.Setenv("K8G_NO_WELCOME", "1")
	caFile, certFile, keyFile := writeWebhookClientPKI(t)
	certs := filepath.Join(t.TempDir(), "certs")
	if err := guardianwebhook.GenerateCert(certs, "svc", "ns"); err != nil {
		t.Fatal(err)
	}
	tlsConfig, err := guardianwebhook.ServerTLSConfig(&guardianwebhook.CertReloader{CertFile: filepath.Join(certs, "tls.crt"), KeyFile: filepath.Join(certs, "tls.key")}, caFile)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(&guardianwebhook.Handler{RequireClientCert: true})
	srv.TLS = tlsConfig
	srv.StartTLS()
	defer srv.Close()

	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"guardian-webhook", "status", "--endpoint", srv.URL, "--ca", filepath.Join(certs, "ca.crt"), "--cert", certFile}, &out, &errOut)
	if code != 2 || !strings.Contains(errOut.String(), "--key") {
		t.Fatalf("expected exit 2 for --cert without --key, got %d: %s", code, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	// The webhook's certificate is for svc.ns.svc, so verify against its CA
	// with the insecure escape hatch only because the test reaches it by IP.
	code = Execute(context.Background(), []string{"guardian-webhook", "status", "--endpoint", srv.URL, "--insecure-skip-verify", "--cert", certFile, "--key", keyFile}, &out, &errOut)
	if code != 0 || !strings.Contains(out.String(), `"mode": "enforce"`) {
		t.Fatalf("expected the status with a client certificate, got %d: %s %s", code, out.String(), errOut.String())
	}
}
