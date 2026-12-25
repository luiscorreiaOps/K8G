//go:build !linux

package aisandbox

import (
	"os/exec"
	"time"
)

// HelperArg is the Landlock helper's hidden argument; on this system there
// is no helper.
const HelperArg = "__k8g-ai-cli-sandbox"

// LandlockABI is 0: Landlock is Linux only.
func LandlockABI() int { return 0 }

// LandlockUsable is false: Landlock is Linux only.
func LandlockUsable() bool { return false }

// LandlockNetUsable is false: Landlock is Linux only.
func LandlockNetUsable() bool { return false }

// HelperMain does nothing on this system.
func HelperMain() {}

const helperGrace = time.Second

func helperArgv(Spec, []SignInMount, bool) ([]string, error) {
	return nil, ErrUnavailable
}

func stopHelper(cmd *exec.Cmd) error { return KillGroup(cmd) }
