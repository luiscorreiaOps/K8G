//go:build linux

package selfrun

import (
	"os/exec"
	"runtime"
	"syscall"
)

// tieToParent makes the kernel kill the command when the process that
// started it dies, even by SIGKILL, so a console killed outright leaves no
// k8g run reading the cluster behind it. The kernel sends the signal when
// the starting thread exits, so start pins the goroutine to its thread
// until the command has been waited for.
func tieToParent(cmd *exec.Cmd) (release func()) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	runtime.LockOSThread()
	return runtime.UnlockOSThread
}
