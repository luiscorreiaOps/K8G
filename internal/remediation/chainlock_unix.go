//go:build unix

package remediation

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// lockChain takes an exclusive flock on the chain lock file, waiting up to
// wait. The blocking flock runs on its own goroutine so the wait can end;
// if the wait ends first, that goroutine releases the lock as soon as it
// gets it.
func (s *State) lockChain(wait time.Duration) (func(), error) {
	f, err := s.root.OpenFile(auditChainLockName, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	got := make(chan error, 1)
	go func() { got <- flockRetry(f) }()
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case err := <-got:
		if err != nil {
			_ = f.Close()
			return nil, err
		}
		return func() { _ = f.Close() }, nil
	case <-timer.C:
		go func() {
			<-got
			_ = f.Close()
		}()
		return nil, errors.New("audit hash chain lock still held by another attempt after " + wait.String() + "; try again when it finishes")
	}
}

// flockRetry takes the lock, retrying when a signal interrupts the wait.
func flockRetry(f *os.File) error {
	for {
		err := unix.Flock(int(f.Fd()), unix.LOCK_EX) // #nosec G115 -- a file descriptor fits in int
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}
