//go:build linux

package selfrun

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestARunDiesWithTheProcessThatStartedIt pins that a command started by
// Run does not outlive its parent: a helper process starts a long command
// and then exits without cancelling it, as a console killed outright
// would, and the command must be gone.
func TestARunDiesWithTheProcessThatStartedIt(t *testing.T) {
	if dir := os.Getenv("SELFRUN_HELPER_DIR"); dir != "" {
		go Run(context.Background(), "/bin/sh", []string{"-c", "echo $$ > " + filepath.Join(dir, "pid") + "; exec sleep 60"}, Options{Timeout: time.Minute})
		for i := 0; i < 100; i++ {
			if _, err := os.Stat(filepath.Join(dir, "pid")); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		os.Exit(0)
	}
	dir := t.TempDir()
	helper := exec.Command(os.Args[0], "-test.run=^TestARunDiesWithTheProcessThatStartedIt$")
	helper.Env = append(os.Environ(), "SELFRUN_HELPER_DIR="+dir)
	if out, err := helper.CombinedOutput(); err != nil {
		t.Fatalf("helper: %v: %s", err, out)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "pid"))
	if err != nil {
		t.Fatalf("the helper's command never started: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		if gone(pid) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	t.Fatalf("command %d outlived the process that started it", pid)
}

// gone reports whether pid no longer runs. A killed process whose parent
// died is a zombie until something reaps it, and in a container whose
// PID 1 never reaps (as in CI) it stays one: dead all the same.
func gone(pid int) bool {
	if syscall.Kill(pid, 0) != nil {
		return true
	}
	stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return true
	}
	// The state follows the command name, which is in parentheses.
	i := strings.LastIndexByte(string(stat), ')')
	return i >= 0 && i+2 < len(stat) && stat[i+2] == 'Z'
}
