//go:build !unix

package extanalyzer

import (
	"errors"
	"os/exec"
)

var errExecUnsupported = errors.New("exec analyzers are supported only on Unix-like systems")

// checkExecutable refuses exec analyzers where file ownership and process
// groups cannot be checked.
func checkExecutable(string) (string, error) { return "", errExecUnsupported }

// CheckExecDir refuses every directory: exec analyzers are Unix-only.
func CheckExecDir(string) error { return errExecUnsupported }

func isolateProcessGroup(*exec.Cmd) {}

// killProcessGroup does nothing: exec analyzers never start here.
func killProcessGroup(*exec.Cmd) {}
