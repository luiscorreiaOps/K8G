//go:build unix

package cli

import (
	"io/fs"
	"syscall"
)

// rootOwned reports whether the file is owned by root.
func rootOwned(st fs.FileInfo) bool {
	sys, ok := st.Sys().(*syscall.Stat_t)
	return ok && sys.Uid == 0
}
