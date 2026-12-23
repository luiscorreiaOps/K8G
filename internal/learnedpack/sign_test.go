package learnedpack

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func keys(t *testing.T) (ed25519.PrivateKey, ed25519.PublicKey, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "learn.key")
	pub, err := GenerateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := LoadPrivateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadPublicKey(path + ".pub")
	if err != nil || !loaded.Equal(pub) {
		t.Fatalf("public key %v", err)
	}
	return priv, pub, path
}

func TestSignedPacksVerifyOnlyWithTheirKey(t *testing.T) {
	priv, pub, _ := keys(t)
	_, other, _ := keys(t)
	base := t.TempDir()
	signed, unsigned := filepath.Join(base, "gen-000001"), filepath.Join(base, "gen-000002")
	c := contents(t)
	c.Signer = priv
	if err := Write(signed, c); err != nil {
		t.Fatal(err)
	}
	c.Signer, c.Generation = nil, 2
	if err := Write(unsigned, c); err != nil {
		t.Fatal(err)
	}
	p, err := Read(signed, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Verify([]ed25519.PublicKey{other, pub}); err != nil {
		t.Fatalf("signed pack: %v", err)
	}
	if err := p.Verify([]ed25519.PublicKey{other}); err == nil {
		t.Fatal("a foreign key verified the pack")
	}
	if err := p.Verify(nil); err != nil {
		t.Fatal("no trusted keys means nothing to check")
	}
	u, err := Read(unsigned, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := u.Verify([]ed25519.PublicKey{pub}); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("unsigned pack: %v", err)
	}

	// The signature of one generation does not vouch for another.
	sig, _ := os.ReadFile(filepath.Join(signed, SignatureFile))
	if err := os.WriteFile(filepath.Join(unsigned, SignatureFile), sig, 0o600); err != nil {
		t.Fatal(err)
	}
	if u, err = Read(unsigned, now); err != nil {
		t.Fatal(err)
	}
	if err := u.Verify([]ed25519.PublicKey{pub}); err == nil {
		t.Fatal("a copied signature verified another generation")
	}

	// A changed manifest (here: one more paused entry) breaks the signature.
	raw, _ := os.ReadFile(filepath.Join(signed, ManifestFile))
	changed := strings.Replace(string(raw), `"keep": 0`, `"paused": ["routine:logins"]`, 1)
	if changed == string(raw) {
		changed = strings.Replace(string(raw), `"generation": 1,`, `"generation": 1, "paused": ["routine:logins"],`, 1)
	}
	if err := os.WriteFile(filepath.Join(signed, ManifestFile), []byte(changed), 0o600); err != nil {
		t.Fatal(err)
	}
	if p, err = Read(signed, now); err != nil {
		t.Fatal(err)
	}
	if err := p.Verify([]ed25519.PublicKey{pub}); err == nil {
		t.Fatal("a changed manifest still verified")
	}
}

func TestKeyFilesAreGuarded(t *testing.T) {
	_, _, path := keys(t)
	if _, err := GenerateKey(path); err == nil {
		t.Fatal("a key was overwritten")
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Fatalf("private key mode %v", st.Mode())
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPrivateKey(path); err == nil {
		t.Fatal("a world-readable private key was used")
	}
	if err := os.Chmod(path, 0o440); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPrivateKey(path); err != nil {
		t.Fatalf("a mounted Secret (0440) was refused: %v", err)
	}
	if err := os.Chmod(path+".pub", 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPublicKey(path + ".pub"); err == nil {
		t.Fatal("a world-writable trusted key was used")
	}
	// A symlink may resolve inside the key's directory (a mounted
	// Secret), never outside it.
	dir := filepath.Dir(path)
	outside := filepath.Join(t.TempDir(), "k")
	if err := os.Symlink(path, outside); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPrivateKey(outside); err == nil {
		t.Fatal("a symlink leaving the directory was followed")
	}
	inside := filepath.Join(dir, "current")
	if err := os.Symlink(filepath.Base(path), inside); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPrivateKey(inside); err != nil {
		t.Fatalf("a symlink inside the directory was refused: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bad"), []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPrivateKey(filepath.Join(dir, "bad")); err == nil {
		t.Fatal("garbage was read as a key")
	}
}

// Text with terminal escape sequences is refused on read even when the
// hashes and the signature match; long plain notes are kept.
func TestProvenanceTextMustBePlain(t *testing.T) {
	for _, tc := range []struct {
		name string
		prov Provenance
		ok   bool
	}{
		{"long plain note", Provenance{Notes: []Note{{Entry: "routine:logins", Text: strings.Repeat("a", 400), Provider: "operator"}}}, true},
		{"escape in a note", Provenance{Notes: []Note{{Entry: "routine:logins", Text: "x\x1b]0;pwned\x07", Provider: "operator"}}}, false},
		{"escape in reorganized", Provenance{Reorganized: []string{"\x1b[2J"}}, false},
		{"bidi in a model name", Provenance{Notes: []Note{{Entry: "routine:logins", Text: "x", Model: "m\u202e"}}}, false},
		{"escape in a gate", Provenance{Gates: []Gate{{Entry: "routine:logins", Gate: "g", Detail: "\x1b[31m"}}}, false},
	} {
		if err := validateProvenance(tc.prov); (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}
