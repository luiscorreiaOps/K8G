//go:build unix

package remediation

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// chainLockPoll is how often a waiter retries the chain lock. It is short,
// so a waiter is not starved by appends that come back to back (a long
// interval let other writers take the lock between every retry).
const chainLockPoll = 20 * time.Millisecond

// lockChain takes an exclusive flock on the chain lock file, creating it
// if needed, waiting up to wait. It polls a non-blocking flock rather than
// blocking on another goroutine, so a wait that ends leaves no thread
// blocked in the kernel and closes its file descriptor on every path. An
// error opening the file is a *chainLockOpenError.
func (s *State) lockChain(wait time.Duration) (func(), error) {
	f, err := s.root.OpenFile(auditChainLockName, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, &chainLockOpenError{err}
	}
	return flockWait(f, wait)
}

// lockChainReadOnly takes the same lock through an existing lock file
// opened read-only (flock needs no write access), for a verification of a
// state directory it cannot write, such as a read-only copy.
func (s *State) lockChainReadOnly(wait time.Duration) (func(), error) {
	f, err := s.root.OpenFile(auditChainLockName, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, &chainLockOpenError{err}
	}
	return flockWait(f, wait)
}

// flockWait polls LOCK_EX|LOCK_NB on f until it is taken or wait has
// passed. f is closed unless the lock is returned; the release closes it.
func flockWait(f *os.File, wait time.Duration) (func(), error) {
	deadline := time.Now().Add(wait)
	for {
		err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) // #nosec G115 -- a file descriptor fits in int
		if err == nil {
			return func() { _ = f.Close() }, nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
			_ = f.Close()
			return nil, err
		}
		left := time.Until(deadline)
		if left <= 0 {
			_ = f.Close()
			return nil, errors.New("audit hash chain lock still held by another attempt after " + wait.String() + "; try again when it finishes")
		}
		time.Sleep(min(chainLockPoll, left))
	}
}
