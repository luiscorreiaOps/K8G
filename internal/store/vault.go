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

// vaultKeySize is the AES-256 key size. AES-GCM provides confidentiality
// and integrity: a tampered or truncated ciphertext fails to decrypt.
const vaultKeySize = 32

// NewVaultKey generates a random AES-256 key and writes it hex-encoded to
// a new 0600 file at path; an existing file is never overwritten. File
// permissions are the only access control: anyone who can read the key
// can decrypt every bundle it protects.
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

// LoadVaultKey reads a key file, rejecting anything that is not a private
// (0600 or stricter) regular file holding exactly vaultKeySize hex-encoded
// bytes.
func LoadVaultKey(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("vault key must be a private regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// The file checked above must be the one read, and a key file is a
	// few dozen bytes: a larger one is refused before it is read whole.
	if opened, err := f.Stat(); err != nil || !os.SameFile(info, opened) {
		return nil, errors.New("vault key file was replaced while opening")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxVaultKeyFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxVaultKeyFileBytes {
		return nil, errors.New("vault key file is not a valid AES-256 key")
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

// OpenVault decrypts one bundle saved by a Store from NewEncrypted and
// validates it with evidence.Decode. A corrupted, truncated or wrong-key
// file returns an error.
//
// A non-empty expectCluster (e.g. --expect-cluster) must equal the
// bundle's Cluster. It is not access control, which is the key alone; it
// catches a key pointed at another cluster's evidence.
func OpenVault(path string, key []byte, expectCluster string) (domain.Bundle, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return domain.Bundle{}, err
	}
	if !before.Mode().IsRegular() {
		return domain.Bundle{}, errors.New("sealed bundle must be a regular file, not a symlink or special file")
	}
	f, err := os.Open(path)
	if err != nil {
		return domain.Bundle{}, err
	}
	defer f.Close()
	if opened, err := f.Stat(); err != nil || !os.SameFile(before, opened) {
		return domain.Bundle{}, errors.New("sealed bundle was replaced while opening")
	}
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
// newKey and returns how many were rotated. Each file is resealed in memory,
// then replaced through a synced temp file and rename, so a crash leaves
// every file fully old or fully new. The first failure stops the rotation
// before that file is modified. Identical keys are rejected so a
// misconfiguration does not report a no-op as success.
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
	_ = d.Close()
	if err != nil {
		return 0, err
	}
	rotated := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, vaultSealedSuffix) {
			continue
		}
		sealed, err := readSealed(root, name)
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
		// A leftover temp file is from a rotation that died before its
		// rename; the sealed file itself is still intact, so start over.
		if err := root.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
			return rotated, err
		}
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
			_ = root.Remove(tmp)
			return rotated, err
		}
		if err := root.Rename(tmp, name); err != nil {
			_ = root.Remove(tmp)
			return rotated, err
		}
		rotated++
	}
	return rotated, nil
}

// VerifyVault decrypts and decodes every sealed bundle in dir under key,
// without modifying anything, and reports which are healthy and why the
// others failed. A failed file cannot be partially recovered; restore it
// from an external backup or remove it (PruneVault, "store prune").
//
// expectCluster works as in OpenVault; a valid bundle for another cluster
// is reported in corrupt with a distinct message.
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
	_ = d.Close()
	if err != nil {
		return nil, nil, err
	}
	corrupt = map[string]string{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, vaultSealedSuffix) {
			continue
		}
		sealed, err := readSealed(root, name)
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

// PruneVault removes sealed and plain snapshot files in dir last modified
// more than olderThan before now, and returns how many were removed. Files
// are not verified first; run VerifyVault to tell old from corrupt.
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
	_ = d.Close()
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

// maxVaultKeyFileBytes is far more than a hex key and a newline need.
const maxVaultKeyFileBytes = 1024

// readSealed reads one sealed file of the vault directory, a regular file
// no larger than a sealed bundle can be, so a stray large file in the
// directory is reported instead of read whole.
func readSealed(root *os.Root, name string) ([]byte, error) {
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	const limit = evidence.MaxBundleBytes + 64
	sealed, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if len(sealed) > limit {
		return nil, fmt.Errorf("larger than a sealed bundle can be (%d bytes)", limit)
	}
	return sealed, nil
}
