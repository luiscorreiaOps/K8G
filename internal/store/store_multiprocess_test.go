package store

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

const (
	storeHelperDirEnv  = "K8G_STORE_HELPER_DIR"
	storeHelperGateEnv = "K8G_STORE_HELPER_GATE"
)

// TestStoreHelperProcess is not a test: it is the body of a helper process
// that does what 'watch --store-dir' does: create the run directory and
// save two snapshots. It exits 3 when the directory already existed.
func TestStoreHelperProcess(t *testing.T) {
	dir := os.Getenv(storeHelperDirEnv)
	if dir == "" {
		t.Skip("helper process only")
	}
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(2 * time.Millisecond) {
		if _, err := os.Stat(os.Getenv(storeHelperGateEnv)); err == nil {
			break
		}
		if time.Now().After(deadline) {
			fmt.Println("start gate never opened")
			os.Exit(2)
		}
	}
	s, err := New(dir, 4<<20)
	if errors.Is(err, os.ErrExist) {
		os.Exit(3)
	}
	if err != nil {
		fmt.Println("error:", err)
		os.Exit(1)
	}
	defer s.Close()
	b, err := evidence.Load(filepath.Join("..", "..", "testdata", "replay.json"))
	if err != nil {
		fmt.Println("error:", err)
		os.Exit(1)
	}
	for i := 0; i < 2; i++ {
		if _, err := s.Save(b); err != nil {
			fmt.Println("error:", err)
			os.Exit(1)
		}
	}
	os.Exit(0)
}

// Several terminals start 'watch --store-dir' with the same directory at
// once: exactly one gets it, the others are refused, and the directory
// holds only that run's whole snapshots.
func TestProcessesAskingForOneStoreDirOnlyOneWrites(t *testing.T) {
	if testing.Short() {
		t.Skip("starts helper processes")
	}
	dir := filepath.Join(t.TempDir(), "run")
	gate := filepath.Join(t.TempDir(), "go")
	const procs = 5
	cmds := make([]*exec.Cmd, procs)
	for i := range cmds {
		cmd := exec.Command(os.Args[0], "-test.run=^TestStoreHelperProcess$", "-test.count=1")
		cmd.Env = append(os.Environ(), storeHelperDirEnv+"="+dir, storeHelperGateEnv+"="+gate, "K8G_NO_WELCOME=1")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		cmds[i] = cmd
	}
	if err := os.WriteFile(gate, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	winners, refused := 0, 0
	for _, cmd := range cmds {
		err := cmd.Wait()
		var exit *exec.ExitError
		switch {
		case err == nil:
			winners++
		case errors.As(err, &exit) && exit.ExitCode() == 3:
			refused++
		default:
			t.Errorf("helper failed: %v", err)
		}
	}
	if winners != 1 || refused != procs-1 {
		t.Fatalf("expected one run to get the directory and %d refused, got %d and %d", procs-1, winners, refused)
	}
	files := snapshotFiles(t, dir)
	if len(files) != 2 {
		t.Fatalf("expected the two snapshots of the one run, got %v", files)
	}
	for _, f := range files {
		if _, err := evidence.Load(filepath.Join(dir, f)); err != nil {
			t.Fatalf("snapshot %s does not load: %v", f, err)
		}
	}
}
