//go:build unix

package cli

import "syscall"

// refsFileOpenFlags make readRefsFile's open fail on a symlink and never
// block on a FIFO put in place of the file after it was checked.
const refsFileOpenFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
