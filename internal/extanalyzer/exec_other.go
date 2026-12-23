//go:build !unix

package extanalyzer

import (
	"errors"
	"os/exec"
)

// checkExecutable refuses exec analyzers where file ownership and process
// groups cannot be checked.
func checkExecutable(string) error {
	return errors.New("exec analyzers are supported only on Unix-like systems")
}

func isolateProcessGroup(*exec.Cmd) {}
