//go:build unix

package guardian

import "syscall"

// mkfifo creates a named pipe at path for tests.
func mkfifo(path string) error { return syscall.Mkfifo(path, 0o600) }
