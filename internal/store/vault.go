package store

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// vaultKeySize is 32 bytes (AES-256). AES-GCM is authenticated encryption:
// a single primitive gives both confidentiality AND integrity (a
// tampered or truncated ciphertext fails to decrypt at all, it is never
// silently accepted) -- directly the "integridade e criptografia" this
// Evidence Vault needs, with no new third-party dependency (crypto/aes,
// crypto/cipher are already stdlib).
const vaultKeySize = 32

// NewVaultKey generates a fresh random AES-256 key and writes it,
// hex-encoded, to path as a new, private (0600), never-overwritten file
// -- the exact same "generate once, protect the file, the OS owner is
// the access control" discipline this project already applies to
// internal/remediation's own approver signing key. There is no separate
// ACL layer: whoever can read this one file can decrypt every bundle it
// protects, by design (a single trusted local operator, not a
// multi-tenant system).
func NewVaultKey(path string) error {
	key := make([]byte, vaultKeySize)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = io.WriteString(f, hex.EncodeToString(key)+"\n")
	if err == nil {
		err = f.Sync()
	}
	closed := f.Close()
	if err != nil {
		return err
	}
	return closed
}

// LoadVaultKey reads a key file NewVaultKey (or an operator-supplied
// equivalent) created -- rejecting anything that is not a private
// (0600-or-stricter), regular file containing exactly vaultKeySize bytes
// of hex.
func LoadVaultKey(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("vault key must be a private regular file")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(key) != vaultKeySize {
		return nil, errors.New("vault key file is not a valid AES-256 key")
	}
	return key, nil
}

func seal(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

func unseal(key, sealed []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(sealed) < gcm.NonceSize() {
		return nil, errors.New("sealed bundle is truncated")
	}
	nonce, ciphertext := sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ciphertext, nil)
}

// OpenVault decrypts one bundle previously saved by a *Store opened with
// an encryption key (see Store.Encrypted/LoadVaultKey), and validates
// the result exactly as evidence.Decode would for a plain bundle -- a
// corrupted, truncated or wrong-key ciphertext fails to authenticate (an
// explicit error), it is never silently accepted as empty/garbage
// evidence.
func OpenVault(path string, key []byte) (domain.Bundle, error) {
	f, err := os.Open(path)
	if err != nil {
		return domain.Bundle{}, err
	}
	defer f.Close()
	sealed, err := io.ReadAll(io.LimitReader(f, evidence.MaxBundleBytes+64))
	if err != nil {
		return domain.Bundle{}, err
	}
	raw, err := unseal(key, sealed)
	if err != nil {
		return domain.Bundle{}, errors.New("cannot decrypt bundle: wrong key or tampered/corrupted file")
	}
	return evidence.Decode(bytes.NewReader(raw))
}
