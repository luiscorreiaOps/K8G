// Package store writes bounded, private replay bundles to a newly created run directory.
package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// Store has a single writer. By default nothing is ever deleted; KeepNewest
// turns on count-based retention.
type Store struct {
	root      *os.Root
	path      string
	remaining int64
	// key, if set, is the Evidence Vault AES-256 key: Save then writes
	// AES-GCM-sealed "snapshot-<nonce>.json.enc" files, readable only with
	// OpenVault. nil writes plain JSON.
	key []byte
	// keep, when positive, is the number of newest bundles retained; saved
	// lists this run's bundles, oldest first.
	keep  int
	saved []savedFile
}

type savedFile struct {
	name string
	size int64
}

// MaxKeep bounds KeepNewest.
const MaxKeep = 10000

// KeepNewest retains only the newest n bundles written by this Store: older
// ones are deleted after each Save, and also before one when the byte budget
// would otherwise be exceeded. 0 (the default) never deletes anything.
func (s *Store) KeepNewest(n int) error {
	if n < 0 || n > MaxKeep {
		return fmt.Errorf("store retention must be between 0 and %d bundles", MaxKeep)
	}
	s.keep = n
	return nil
}

func (s *Store) evictOldest() error {
	oldest := s.saved[0]
	if err := s.root.Remove(oldest.name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	s.saved = s.saved[1:]
	s.remaining += oldest.size
	return nil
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
		_ = root.Close()
		return nil, errors.New("store directory identity or private permissions invalid")
	}
	return &Store{root: root, path: path, remaining: maxBytes}, nil
}

// NewEncrypted is New plus Evidence Vault encryption. keyPath must already
// exist (see NewVaultKey); no key is generated implicitly, so the caller
// always knows which file protects the evidence.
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
	if s.keep == 0 && int64(len(raw)) > s.remaining {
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
	if s.keep > 0 {
		for int64(len(raw)) > s.remaining && len(s.saved) > 0 {
			if err := s.evictOldest(); err != nil {
				return "", err
			}
		}
		if int64(len(raw)) > s.remaining {
			return "", errors.New("store byte budget exhausted")
		}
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
	s.saved = append(s.saved, savedFile{name: final, size: int64(len(raw))})
	for s.keep > 0 && len(s.saved) > s.keep {
		if err := s.evictOldest(); err != nil {
			return "", err
		}
	}
	return filepath.Join(s.path, final), nil
}
