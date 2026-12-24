//go:build unix

package remediation

import (
	"os"
	"runtime"
	"testing"
	"time"
)

// openFDs counts this process's open file descriptors.
func openFDs(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skip("no /proc/self/fd on this system")
	}
	return len(entries)
}

// A wait for the chain lock that times out while another process holds
// it must not leave its file descriptor (or a thread blocked in flock)
// behind: a suspended holder would otherwise leak one per attempt.
func TestTimedOutChainLockWaitsLeakNothing(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("counts descriptors in /proc/self/fd")
	}
	_, _, s := authority(t)
	holdChainLock(t, s, time.Hour)
	before := openFDs(t)
	for range 50 {
		if release, err := s.lockChain(time.Millisecond); err == nil {
			release()
			t.Fatal("took the lock another process holds")
		}
	}
	// Give any background goroutine a moment to run.
	time.Sleep(100 * time.Millisecond)
	if after := openFDs(t); after != before {
		t.Fatalf("open descriptors %d -> %d after 50 timed-out waits", before, after)
	}
}
