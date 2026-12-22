//go:build unix

package remediation

import (
	"os/exec"
	"syscall"
)

// killProcessGroup runs the signer in its own process group and kills the
// whole group on timeout, so a wrapper script's children (vault, aws,
// curl) do not outlive it.
func killProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
}
