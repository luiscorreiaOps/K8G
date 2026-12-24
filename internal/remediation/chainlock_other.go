//go:build !unix

package remediation

import (
	"errors"
	"os"
	"time"
)

// lockChain is an O_EXCL lock file where flock is not available. A crash
// can leave it behind; it is then reported for operator investigation,
// never broken. An error creating the file other than its existence is a
// *chainLockOpenError.
func (s *State) lockChain(wait time.Duration) (func(), error) {
	deadline := time.Now().Add(wait)
	for {
		f, err := s.root.OpenFile(auditChainLockName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_ = f.Close()
			return func() { _ = s.root.Remove(auditChainLockName) }, nil
		}
		if !os.IsExist(err) {
			return nil, &chainLockOpenError{err}
		}
		if time.Now().After(deadline) {
			return nil, errors.New("audit hash chain lock held; stale lock requires explicit operator investigation if no attempt is genuinely in flight")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// lockChainReadOnly cannot take this lock without creating its file.
func (s *State) lockChainReadOnly(time.Duration) (func(), error) {
	return nil, &chainLockOpenError{errors.New("the lock file cannot be created in this directory")}
}
