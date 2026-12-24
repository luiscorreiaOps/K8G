//go:build unix

package remediation

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// These tests hold the audit chain lock from another process (this test
// binary re-run as TestChainLockHelperProcess), as a second k8g process
// remediating with the same state directory does.

const (
	chainLockHelperEnv  = "K8G_CHAINLOCK_HELPER_PATH"
	chainLockHelperHold = "K8G_CHAINLOCK_HELPER_HOLD"
)

func TestChainLockHelperProcess(t *testing.T) {
	path := os.Getenv(chainLockHelperEnv)
	if path == "" {
		t.Skip("helper process only")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		os.Exit(2)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil { // #nosec G115 -- a file descriptor fits in int
		os.Exit(3)
	}
	os.Stdout.WriteString("locked\n")
	hold, _ := strconv.Atoi(os.Getenv(chainLockHelperHold))
	time.Sleep(time.Duration(hold) * time.Millisecond)
	os.Exit(0)
}

// holdChainLock starts a process that takes the chain lock of s and keeps
// it for hold, and returns once it holds it.
func holdChainLock(t *testing.T, s *State, hold time.Duration) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestChainLockHelperProcess$") // #nosec G204 -- this test binary
	cmd.Env = append(os.Environ(), chainLockHelperEnv+"="+filepath.Join(s.root.Name(), auditChainLockName), chainLockHelperHold+"="+strconv.Itoa(int(hold/time.Millisecond)))
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "locked" {
		t.Fatalf("helper did not take the lock: %q %v", line, err)
	}
	return cmd
}

func TestChainLockOfAKilledProcessDoesNotBlock(t *testing.T) {
	_, _, s := authority(t)
	writeAuditRecords(t, s, 1)
	cmd := holdChainLock(t, s, time.Hour)
	if err := cmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	start := time.Now()
	if err := s.Audit(Result{Version: "1", AttemptID: "after-kill", PlanID: "plan-1", Status: "succeeded", StartedAt: time.Now().UTC()}, "apply"); err != nil {
		t.Fatalf("an append after the holder was killed: %v", err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("the lock of a killed process held the append for %s", took)
	}
	if n, err := s.VerifyChain(); err != nil || n != 2 {
		t.Fatalf("chain after the append: %d %v", n, err)
	}
}

func TestChainLockWaitsOutASlowHolder(t *testing.T) {
	_, _, s := authority(t)
	writeAuditRecords(t, s, 1)
	holdChainLock(t, s, 3*time.Second)
	start := time.Now()
	if err := s.Audit(Result{Version: "1", AttemptID: "after-slow", PlanID: "plan-1", Status: "succeeded", StartedAt: time.Now().UTC()}, "apply"); err != nil {
		t.Fatalf("an append behind a holder slower than 2s failed: %v", err)
	}
	if took := time.Since(start); took < 2*time.Second {
		t.Fatalf("the append did not wait for the holder (%s)", took)
	}
	if _, err := s.VerifyChain(); err != nil {
		t.Fatal(err)
	}
}

func TestChainLockGivesUpAfterItsWait(t *testing.T) {
	_, _, s := authority(t)
	holdChainLock(t, s, time.Hour)
	if _, err := s.lockChain(300 * time.Millisecond); err == nil || !strings.Contains(err.Error(), "still held by another attempt") {
		t.Fatalf("a lock held past the wait must be refused: %v", err)
	}
}
