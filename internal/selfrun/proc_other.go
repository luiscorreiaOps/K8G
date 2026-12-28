//go:build !linux

package selfrun

import "os/exec"

// tieToParent has no equivalent of Linux's parent-death signal here: a run
// still ends when its context is cancelled.
func tieToParent(*exec.Cmd) (release func()) { return func() {} }
