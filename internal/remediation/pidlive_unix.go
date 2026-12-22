//go:build unix

package remediation

import "syscall"

// pidAlive probes pid with signal 0. Only ESRCH counts as dead: EPERM means
// the process exists, and any other error is treated as alive so the lock is
// not reclaimed.
func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || err != syscall.ESRCH
}
