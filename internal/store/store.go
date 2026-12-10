// Package store writes bounded, private replay bundles to a newly created run directory.
package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// Store has a single writer and no automatic deletion or retention policy.
type Store struct {
	root      *os.Root
	path      string
	remaining int64
	// key, if set, is this Store's own Evidence Vault AES-256 key (see
	// vault.go/NewVaultKey) -- every Save call then writes an
	// AES-GCM-sealed "snapshot-<nonce>.json.enc" file instead of plain
	// JSON, and OpenVault (with the same key) is required to read it
	// back. nil preserves this package's original plain-JSON behavior
	// exactly.
	key []byte
}

func New(path string, maxBytes int64) (*Store, error) {
	if maxBytes < 1<<20 || maxBytes > 1<<30 {
		return nil, errors.New("store budget must be between 1 MiB and 1 GiB")
	}
	if err := os.Mkdir(path, 0700); err != nil {
		return nil, err
	}
	original, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	current, err := root.Stat(".")
	if err != nil || !os.SameFile(original, current) || !current.IsDir() || current.Mode().Perm()&0077 != 0 {
		root.Close()
		return nil, errors.New("store directory identity or private permissions invalid")
	}
	return &Store{root: root, path: path, remaining: maxBytes}, nil
}

// NewEncrypted is New plus Evidence Vault encryption: keyPath must
// already exist (see NewVaultKey) -- this function never silently
// generates one, so a caller always knows exactly which file protects a
// given run's evidence. Every Save call from the returned *Store writes
// an AES-256-GCM-sealed file; only OpenVault with this same key can read
// it back.
func NewEncrypted(path string, maxBytes int64, keyPath string) (*Store, error) {
	key, err := LoadVaultKey(keyPath)
	if err != nil {
		return nil, err
	}
	s, err := New(path, maxBytes)
	if err != nil {
		return nil, err
	}
	s.key = key
	return s, nil
}
func (s *Store) Close() error { return s.root.Close() }

// Save links a synced temporary file into its final name without replacing any
// existing file. Root confines every subsequent operation to the opened directory.
func (s *Store) Save(b domain.Bundle) (string, error) {
	current, err := os.Lstat(s.path)
	if err != nil {
		return "", err
	}
	opened, err := s.root.Stat(".")
	if err != nil || !os.SameFile(current, opened) {
		return "", errors.New("store directory was replaced or moved")
	}
	if err := evidence.Validate(b); err != nil {
		return "", err
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return "", err
	}
	raw = append(raw, '\n')
	if len(raw) > evidence.MaxBundleBytes {
		return "", errors.New("bundle exceeds 10 MiB")
	}
	if int64(len(raw)) > s.remaining {
		return "", errors.New("store byte budget exhausted")
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	stem := "snapshot-" + hex.EncodeToString(nonce)
	final := stem + ".json"
	if s.key != nil {
		sealed, err := seal(s.key, raw)
		if err != nil {
			return "", err
		}
		raw, final = sealed, stem+".json.enc"
	}
	pending := "." + stem + ".pending"
	f, err := s.root.OpenFile(pending, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	defer s.root.Remove(pending)
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return "", err
	}
	if err = s.root.Link(pending, final); err != nil {
		return "", err
	}
	s.remaining -= int64(len(raw))
	return filepath.Join(s.path, final), nil
}
