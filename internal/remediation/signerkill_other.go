//go:build !unix

package remediation

import "os/exec"

// killProcessGroup is a no-op outside unix: only the signer process itself
// is killed on timeout.
func killProcessGroup(*exec.Cmd) {}
