//go:build !linux

package aisandbox

import (
	"context"
	"os/exec"
)

// HelperArg is the Landlock helper's hidden argument; on this system there
// is no helper.
const HelperArg = "__k8g-ai-cli-sandbox"

// LandlockABI is 0: Landlock is Linux only.
func LandlockABI() int { return 0 }

// LandlockUsable is false: Landlock is Linux only.
func LandlockUsable() bool { return false }

// HelperMain does nothing on this system.
func HelperMain() {}

func landlockCommand(context.Context, Spec) (*exec.Cmd, error) {
	return nil, ErrUnavailable
}
