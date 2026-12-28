//go:build unix

package remediation

import (
	"errors"
	"os"
	"syscall"
)

func privateOwnerAndMode(st os.FileInfo) error {
	perm := st.Mode().Perm()
	if perm&0o037 != 0 {
		return errors.New("trusted input must be a private regular file: its group may not write it and others may not read it")
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("trusted input: cannot read the file owner")
	}
	uid := int(sys.Uid)
	if uid != os.Geteuid() && uid != 0 {
		return errors.New("trusted input must be owned by the current user or root")
	}
	if perm&0o040 != 0 && (uid != 0 || int(sys.Gid) != os.Getegid()) {
		return errors.New("trusted input must be a private regular file (chmod 600); only a root-owned file in this process's own group, such as a mounted Secret, may be group-readable")
	}
	return nil
}
