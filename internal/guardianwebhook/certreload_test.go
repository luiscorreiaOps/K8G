package guardianwebhook

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeCert(t *testing.T, certFile, keyFile string) {
	t.Helper()
	gen := filepath.Join(t.TempDir(), "gen")
	if err := GenerateCert(gen, "svc", "ns"); err != nil {
		t.Fatalf("generate cert: %v", err)
	}
	crt, err := os.ReadFile(filepath.Join(gen, "tls.crt"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(filepath.Join(gen, "tls.key"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile, crt, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, key, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestCertReloaderServesInitiallyLoadedCertificate(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, "tls.crt")
	keyFile := filepath.Join(dir, "tls.key")
	writeCert(t, certFile, keyFile)
	r := &CertReloader{CertFile: certFile, KeyFile: keyFile}
	cert, err := r.GetCertificate(nil)
	if err != nil || cert == nil {
		t.Fatalf("expected a loaded certificate, got %v, err=%v", cert, err)
	}
}

func TestCertReloaderPicksUpRotationWithoutRestart(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, "tls.crt")
	keyFile := filepath.Join(dir, "tls.key")
	writeCert(t, certFile, keyFile)
	r := &CertReloader{CertFile: certFile, KeyFile: keyFile}
	first, err := r.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}

	// A real rotation (a new Helm-managed Secret mounted over the same
	// path) always lands with a distinctly later mtime; force that here
	// too so the reloader's own mtime check -- not just a content diff --
	// is what is actually being exercised.
	writeCert(t, certFile, keyFile)
	future := time.Now().Add(time.Minute)
	if err := os.Chtimes(certFile, future, future); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(keyFile, future, future); err != nil {
		t.Fatal(err)
	}

	second, err := r.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	if string(second.Certificate[0]) == string(first.Certificate[0]) {
		t.Fatal("expected the reloader to pick up the rotated certificate with no restart, got the same bytes")
	}
}

func TestCertReloaderKeepsLastGoodCertificateWhenFilesBreak(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, "tls.crt")
	keyFile := filepath.Join(dir, "tls.key")
	writeCert(t, certFile, keyFile)
	r := &CertReloader{CertFile: certFile, KeyFile: keyFile}
	good, err := r.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}

	future := time.Now().Add(time.Minute)
	if err := os.WriteFile(certFile, []byte("not a certificate"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(certFile, future, future); err != nil {
		t.Fatal(err)
	}

	stale, err := r.GetCertificate(nil)
	if err != nil {
		t.Fatalf("a broken cert file mid-rotation must keep serving the last known-good certificate, not error: %v", err)
	}
	if string(stale.Certificate[0]) != string(good.Certificate[0]) {
		t.Fatal("expected the last known-good certificate to still be served")
	}
}

func TestCertReloaderErrorsWhenNeverLoadedSuccessfully(t *testing.T) {
	dir := t.TempDir()
	r := &CertReloader{CertFile: filepath.Join(dir, "missing.crt"), KeyFile: filepath.Join(dir, "missing.key")}
	if _, err := r.GetCertificate(nil); err == nil {
		t.Fatal("expected an error when there is no certificate at all, good or bad, to fall back to")
	}
}
