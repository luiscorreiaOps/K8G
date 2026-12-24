//go:build windows

package aisandbox

import "syscall"

func sysProcAttr() *syscall.SysProcAttr { return &syscall.SysProcAttr{} }

// killGroup has no process group to kill on Windows; the CLI provider is
// refused there unless the sandbox is declared off, and exec's context
// cancellation kills the CLI itself.
func killGroup(int) error { return nil }
