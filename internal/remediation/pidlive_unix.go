//go:build unix

package remediation

import "syscall"

// pidAlive reports whether pid is still a running process, using the
// standard POSIX "send signal 0" liveness probe -- it delivers no actual
// signal, only asks the kernel whether a process table entry still exists
// at pid. ESRCH ("no such process") is the only case treated as dead:
// EPERM (a live process this caller simply cannot signal, e.g. a
// different user) still means the PID is alive, and any other error is
// treated conservatively as "cannot tell, so do not reclaim".
func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || err != syscall.ESRCH
}
