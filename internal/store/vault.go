package store

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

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
//
// expectCluster, when non-empty, is the caller's own explicitly-declared
// authorized scope (e.g. a CLI operator's --expect-cluster flag): the
// decrypted bundle's own Bundle.Cluster must match it exactly, or this
// call fails rather than returning evidence for a different cluster than
// the one the caller actually asked for. This is deliberately NOT a
// multi-tenant ACL layer -- the key itself remains the sole real access
// control, by design (see NewVaultKey's own doc comment) -- it is a
// second, independent check against the narrower and much more common
// mistake of pointing a trusted key at the wrong file or directory
// (an operator working across more than one cluster's evidence). An
// empty expectCluster preserves this function's original, unrestricted
// behavior exactly.
func OpenVault(path string, key []byte, expectCluster string) (domain.Bundle, error) {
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
	b, err := evidence.Decode(bytes.NewReader(raw))
	if err != nil {
		return domain.Bundle{}, err
	}
	if expectCluster != "" && b.Cluster != expectCluster {
		return domain.Bundle{}, fmt.Errorf("bundle cluster %q does not match the authorized scope %q", b.Cluster, expectCluster)
	}
	return b, nil
}

const vaultSealedSuffix = ".json.enc"

// RotateVaultKey re-encrypts every sealed bundle in dir from oldKey to
// newKey: each file is fully decrypted under oldKey and re-sealed under
// newKey (a fresh random nonce, same as a normal Save) before anything
// on disk is touched, then replaced in place via a same-directory
// temp-file-plus-rename -- exactly Store.Save's own write discipline, so
// a crash mid-rotation leaves every untouched file exactly as it was and
// every rotated file either fully old or fully new, never a half-written
// one. A failure decrypting or re-encrypting any single file aborts
// immediately, before that file (or any later one) is modified.
// oldKey/newKey must differ, so an operator mistake pointing both flags
// at the same key file is rejected rather than silently doing nothing
// while reporting success.
func RotateVaultKey(dir string, oldKey, newKey []byte) (int, error) {
	if subtle.ConstantTimeCompare(oldKey, newKey) == 1 {
		return 0, errors.New("new vault key must differ from the old key")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return 0, err
	}
	defer root.Close()
	d, err := root.Open(".")
	if err != nil {
		return 0, err
	}
	entries, err := d.ReadDir(-1)
	d.Close()
	if err != nil {
		return 0, err
	}
	rotated := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, vaultSealedSuffix) {
			continue
		}
		sealed, err := root.ReadFile(name)
		if err != nil {
			return rotated, err
		}
		raw, err := unseal(oldKey, sealed)
		if err != nil {
			return rotated, fmt.Errorf("cannot decrypt %q under the old key: wrong key or tampered/corrupted file", name)
		}
		resealed, err := seal(newKey, raw)
		if err != nil {
			return rotated, err
		}
		tmp := "." + name + ".rotating"
		f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return rotated, err
		}
		_, err = f.Write(resealed)
		if err == nil {
			err = f.Sync()
		}
		closeErr := f.Close()
		if err == nil {
			err = closeErr
		}
		if err != nil {
			root.Remove(tmp)
			return rotated, err
		}
		if err := root.Rename(tmp, name); err != nil {
			root.Remove(tmp)
			return rotated, err
		}
		rotated++
	}
	return rotated, nil
}

// VerifyVault attempts to decrypt and decode every sealed bundle in dir
// under key, without modifying anything, and reports which ones are
// healthy versus which failed and why. AES-GCM authentication means a
// corrupted, truncated or wrong-key file is always caught here rather
// than silently accepted -- but authenticated encryption also means a
// file that fails this check has no partial-recovery path: the only
// available remedies are restoring it from a backup taken outside this
// project, or removing it (see Prune/CLI "store prune"). There is no
// vault-internal redundancy to "recover" from, by design.
//
// expectCluster, like OpenVault's own parameter of the same name, is the
// caller's explicitly-declared authorized scope: a bundle that decrypts
// and decodes perfectly well but whose own Cluster does not match it is
// reported in corrupt (with a message distinguishing it from genuine
// corruption), not in healthy -- the same catch against a key pointed at
// the wrong directory, surfaced across the whole directory at once
// rather than one file at a time. Empty expectCluster preserves this
// function's original, unrestricted behavior exactly.
func VerifyVault(dir string, key []byte, expectCluster string) (healthy []string, corrupt map[string]string, err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	d, err := root.Open(".")
	if err != nil {
		return nil, nil, err
	}
	entries, err := d.ReadDir(-1)
	d.Close()
	if err != nil {
		return nil, nil, err
	}
	corrupt = map[string]string{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, vaultSealedSuffix) {
			continue
		}
		sealed, err := root.ReadFile(name)
		if err != nil {
			corrupt[name] = err.Error()
			continue
		}
		raw, err := unseal(key, sealed)
		if err != nil {
			corrupt[name] = "cannot decrypt: wrong key or tampered/corrupted file"
			continue
		}
		b, err := evidence.Decode(bytes.NewReader(raw))
		if err != nil {
			corrupt[name] = "decrypted but invalid bundle: " + err.Error()
			continue
		}
		if expectCluster != "" && b.Cluster != expectCluster {
			corrupt[name] = fmt.Sprintf("decrypted and valid, but cluster %q does not match the authorized scope %q", b.Cluster, expectCluster)
			continue
		}
		healthy = append(healthy, name)
	}
	return healthy, corrupt, nil
}

// PruneVault removes sealed AND plain snapshot files in dir whose
// modification time is older than olderThan relative to now, returning
// how many were removed. This is retention cleanup only -- it never
// verifies a file before deleting it, so run VerifyVault first if the
// goal is distinguishing "old" from "corrupt."
func PruneVault(dir string, olderThan time.Duration, now time.Time) (int, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return 0, err
	}
	defer root.Close()
	d, err := root.Open(".")
	if err != nil {
		return 0, err
	}
	entries, err := d.ReadDir(-1)
	d.Close()
	if err != nil {
		return 0, err
	}
	cutoff := now.Add(-olderThan)
	removed := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || (!strings.HasSuffix(name, vaultSealedSuffix) && !strings.HasSuffix(name, ".json")) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			return removed, err
		}
		if info.ModTime().After(cutoff) {
			continue
		}
		if err := root.Remove(name); err != nil {
			return removed, err
		}
		removed++
	}
	return removed, nil
}
