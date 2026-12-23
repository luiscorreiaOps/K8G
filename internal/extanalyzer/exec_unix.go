//go:build unix

package extanalyzer

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

// checkExecutable refuses a program that someone other than the current
// user or root could have replaced: the resolved file and its directory
// must be owned by one of them and not group- or world-writable, and the
// file must be a regular executable file.
func checkExecutable(path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("exec path must be absolute")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("cannot resolve exec path: %w", err)
	}
	st, err := os.Stat(resolved)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o111 == 0 {
		return errors.New("exec path must be a regular executable file")
	}
	if err := checkOwnerAndMode(st, "exec file"); err != nil {
		return err
	}
	dir, err := os.Stat(filepath.Dir(resolved))
	if err != nil {
		return err
	}
	return checkOwnerAndMode(dir, "exec file's directory")
}

func checkOwnerAndMode(st os.FileInfo, what string) error {
	if isWritableByOthers(st.Mode()) {
		return fmt.Errorf("%s must not be group- or world-writable", what)
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot read the owner of the %s", what)
	}
	if uid := int(sys.Uid); uid != os.Getuid() && uid != 0 {
		return fmt.Errorf("%s must be owned by the current user or root", what)
	}
	return nil
}

// isolateProcessGroup starts the program in its own process group and
// makes cancellation kill the whole group, so a child it spawned cannot
// outlive the timeout.
func isolateProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
