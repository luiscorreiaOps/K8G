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

// checkExecutable resolves path and returns the file to run. It refuses a
// program that someone other than the current user or root could replace:
// the resolved file, opened without following a symlink and checked on
// the open descriptor, must be a regular executable owned by one of them
// and not group- or world-writable, and its directories must pass
// CheckExecDir. The caller runs the returned resolved path, never path:
// with every directory above it closed to other accounts, only the user or
// root could swap the file between this check and exec.
func checkExecutable(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", errors.New("exec path must be absolute")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("cannot resolve exec path: %w", err)
	}
	if err := CheckExecDir(filepath.Dir(resolved)); err != nil {
		return "", err
	}
	// #nosec G304 -- the operator's exec analyzer, checked below on the
	// open file itself.
	f, err := os.OpenFile(resolved, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", fmt.Errorf("cannot open exec file: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o111 == 0 {
		return "", errors.New("exec path must be a regular executable file")
	}
	if err := checkOwnerAndMode(st, "exec file"); err != nil {
		return "", err
	}
	return resolved, nil
}

// CheckExecDir reports whether exec analyzers may live in dir. dir itself
// must be a real directory owned by the current user or root and not
// group- or world-writable. Every directory above it must be a real
// directory owned by the user or root and either not group- or
// world-writable or sticky (like /tmp or /nix/store): in a sticky
// directory nobody but an entry's owner, the directory's owner and root
// can rename or remove the entry, and the entry below it was already
// checked to belong to the user or root. dir must be absolute and free of
// symlinks, as filepath.EvalSymlinks returns it.
func CheckExecDir(dir string) error {
	if !filepath.IsAbs(dir) {
		return errors.New("exec directory must be absolute")
	}
	own := filepath.Clean(dir)
	for d := own; ; d = filepath.Dir(d) {
		st, err := os.Lstat(d)
		if err != nil {
			return err
		}
		if !st.IsDir() {
			return fmt.Errorf("%s must be a directory, not a symlink", d)
		}
		what := "directory " + d + " above the exec file"
		if d == own {
			what = "exec file's directory " + d
		}
		mode := st.Mode()
		if d != own && mode&os.ModeSticky != 0 {
			// Writable but sticky: only ownership matters.
			mode &^= 0o022
		}
		if err := checkOwnerAndMode(modeInfo{st, mode}, what); err != nil {
			return err
		}
		if filepath.Dir(d) == d {
			return nil
		}
	}
}

// modeInfo is a FileInfo with an adjusted mode.
type modeInfo struct {
	os.FileInfo
	mode os.FileMode
}

func (m modeInfo) Mode() os.FileMode { return m.mode }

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

// killProcessGroup kills what is left of the program's process group
// once Run has returned, on success, failure and timeout alike, so a child
// it started in the background does not outlive the call. The group's ID
// is the program's PID, which the kernel does not reuse while the group
// has members; an empty group is ESRCH, ignored.
func killProcessGroup(cmd *exec.Cmd) {
	if cmd.Process == nil || cmd.Process.Pid <= 0 {
		return
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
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
