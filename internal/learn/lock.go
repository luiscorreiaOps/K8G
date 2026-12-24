package learn

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/learnedpack"
)

// LockFile is the file in a pack directory that writers lock.
const LockFile = ".lock"

// LockWait is how long a writer waits for another writer of the same pack.
const LockWait = 2 * time.Minute

// ErrLocked means another writer held the pack for longer than LockWait.
var ErrLocked = errors.New("another k8g learn command is writing this pack")

// Lock takes the pack directory's writer lock and returns its release.
// Every writer holds it from reading the generation it derives from until
// the new generation is in place, so two writers never derive from the
// same generation and silently drop each other's change. Readers never
// take it: generations are immutable once renamed into place. Only a
// writer that may start a pack (create) makes a missing root; for the
// others a missing root has nothing to protect and the release is a no-op.
// Waiting stops when ctx ends.
func Lock(ctx context.Context, root string, wait time.Duration, create bool) (func(), error) {
	if create {
		if err := os.MkdirAll(root, 0o700); err != nil {
			return nil, err
		}
	} else if _, err := os.Lstat(root); errors.Is(err, os.ErrNotExist) {
		return func() {}, nil
	}
	if err := learnedpack.CheckDir(root); err != nil {
		return nil, fmt.Errorf("learned pack directory %s: %w", root, err)
	}
	f, err := openLockFile(filepath.Join(root, LockFile))
	if err != nil {
		return nil, fmt.Errorf("lock %s: %w", root, err)
	}
	deadline := time.Now().Add(wait)
	for {
		ok, err := tryLock(f)
		if err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("lock %s: %w", root, err)
		}
		if ok {
			return func() { unlock(f); _ = f.Close() }, nil
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("%w (waited %s); retry when it finishes", ErrLocked, wait)
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}
