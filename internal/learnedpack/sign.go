package learnedpack

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// SignatureFile holds a generation's signature: an Ed25519 signature of
// manifest.json, which pins every other file by its SHA-256.
const SignatureFile = "manifest.sig"

// SignatureSchema is the version of SignatureFile.
const SignatureSchema = "k8g.io/learned-pack-signature/v1alpha1"

// Signature is the content of SignatureFile.
type Signature struct {
	SchemaVersion string `json:"schemaVersion"`
	Algorithm     string `json:"algorithm"`
	// KeyID is the first 16 hex digits of the SHA-256 of the public key.
	KeyID     string `json:"keyId"`
	Signature string `json:"signature"`
}

// ErrUnsigned is returned by Verify for a generation without a signature.
var ErrUnsigned = errors.New("the generation is not signed")

// KeyID names a public key in signatures and logs.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

func sign(key ed25519.PrivateKey, manifest []byte) ([]byte, error) {
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("not an Ed25519 key")
	}
	raw, err := json.MarshalIndent(Signature{SchemaVersion: SignatureSchema, Algorithm: "ed25519", KeyID: KeyID(pub), Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(key, manifest))}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// Verify checks that p was signed by one of trusted. With no trusted keys
// there is nothing to check.
func (p *Pack) Verify(trusted []ed25519.PublicKey) error {
	if len(trusted) == 0 {
		return nil
	}
	if p.Signature == nil {
		return ErrUnsigned
	}
	sig, err := base64.StdEncoding.DecodeString(p.Signature.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("the signature is malformed")
	}
	for _, k := range trusted {
		if KeyID(k) == p.Signature.KeyID && ed25519.Verify(k, p.manifestRaw, sig) {
			return nil
		}
	}
	return fmt.Errorf("the signature (key %s) is not from a trusted key or does not match the manifest", p.Signature.KeyID)
}

func readSignature(dir string) (*Signature, error) {
	raw, err := readTrusted(filepath.Join(dir, SignatureFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s Signature
	if err := decodeStrict(raw, &s); err != nil {
		return nil, err
	}
	if s.SchemaVersion != SignatureSchema || s.Algorithm != "ed25519" || len(s.KeyID) != 16 || len(s.Signature) > 128 {
		return nil, fmt.Errorf("must be %s with an ed25519 signature", SignatureSchema)
	}
	return &s, nil
}

// maxKeyBytes bounds a key file.
const maxKeyBytes = 4096

// readKeyFile opens path inside its own directory (a symlink may resolve
// within it, as in a mounted Kubernetes Secret, but not leave it). A
// private key must be owner-private or read-only to its group (0600, 0400,
// 0440); a public key must not be writable by group or others.
func readKeyFile(path string, private bool) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.Open(filepath.Base(path))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	switch {
	case !st.Mode().IsRegular():
		return nil, errors.New("must be a regular file")
	case ownedByUserOrRoot(st) != nil:
		// Another user could replace the key at any time. Mounted
		// Secrets and ConfigMaps are owned by root.
		return nil, errors.New("must be owned by this user or root")
	case private && st.Mode().Perm()&0o137 != 0:
		return nil, errors.New("a private key must be owner-private or read-only to its group (chmod 600)")
	case !private && st.Mode().Perm()&0o022 != 0:
		return nil, errors.New("a public key must not be writable by group or others")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxKeyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxKeyBytes {
		return nil, errors.New("too large for a key")
	}
	return raw, nil
}

// LoadPrivateKey reads a PEM PKCS #8 Ed25519 private key ('k8g learn
// keygen', or openssl genpkey -algorithm ed25519).
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	raw, err := readKeyFile(path, true)
	if err != nil {
		return nil, fmt.Errorf("signing key %s: %w", path, err)
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("signing key %s: not a PEM PRIVATE KEY", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("signing key %s: %w", path, err)
	}
	key, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("signing key %s: not an Ed25519 key", path)
	}
	return key, nil
}

// LoadPublicKey reads a PEM PKIX Ed25519 public key.
func LoadPublicKey(path string) (ed25519.PublicKey, error) {
	raw, err := readKeyFile(path, false)
	if err != nil {
		return nil, fmt.Errorf("trusted key %s: %w", path, err)
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("trusted key %s: not a PEM PUBLIC KEY", path)
	}
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("trusted key %s: %w", path, err)
	}
	key, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("trusted key %s: not an Ed25519 key", path)
	}
	return key, nil
}

// GenerateKey writes a new private key to path (0600) and its public key
// to path+".pub" (0644). Neither may exist: a key is never overwritten.
func GenerateKey(path string) (ed25519.PublicKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	if _, err := os.Lstat(path + ".pub"); err == nil {
		return nil, fmt.Errorf("%s.pub exists; a key is never overwritten", path)
	}
	if err := writeExclusive(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	if err := writeExclusive(path+".pub", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o644); err != nil {
		_ = os.Remove(path)
		return nil, err
	}
	return pub, nil
}

func writeExclusive(path string, raw []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s exists; a key is never overwritten", path)
		}
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
