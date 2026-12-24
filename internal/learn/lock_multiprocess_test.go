package learn

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/learnedpack"
)

const (
	packHelperRootEnv  = "K8G_LEARN_HELPER_ROOT"
	packHelperEntryEnv = "K8G_LEARN_HELPER_ENTRY"
	packHelperGateEnv  = "K8G_LEARN_HELPER_GATE"
)

// TestLearnPackHelperProcess is not a test: it is the body of a helper
// process that edits the pack in its environment the way 'k8g learn note'
// does: take the writer lock, derive a draft from the newest generation,
// annotate one entry and commit a new generation.
func TestLearnPackHelperProcess(t *testing.T) {
	root := os.Getenv(packHelperRootEnv)
	if root == "" {
		t.Skip("helper process only")
	}
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(2 * time.Millisecond) {
		if _, err := os.Stat(os.Getenv(packHelperGateEnv)); err == nil {
			break
		}
		if time.Now().After(deadline) {
			fmt.Println("start gate never opened")
			os.Exit(2)
		}
	}
	if err := annotateLocked(root, os.Getenv(packHelperEntryEnv)); err != nil {
		fmt.Println("error:", err)
		os.Exit(1)
	}
	os.Exit(0)
}

func annotateLocked(root, entry string) error {
	release, err := Lock(context.Background(), root, 30*time.Second, false)
	if err != nil {
		return err
	}
	defer release()
	p, _, err := Current(root, now)
	if err != nil {
		return err
	}
	d := DraftOf(p)
	if err := d.Annotate(entry, "checked by the on-call for "+entry); err != nil {
		return err
	}
	_, err = Commit(root, d, "operator@"+entry, "t", now, Signer{})
	return err
}

// Several terminals edit one learned pack at once: every edit lands in its
// own generation, each derived from the one before, so none is lost and no
// generation is overwritten or left partial.
func TestProcessesEditingOnePackKeepEveryEdit(t *testing.T) {
	if testing.Short() {
		t.Skip("starts helper processes")
	}
	root := filepath.Join(t.TempDir(), "learned")
	queries := []string{"q0", "q1", "q2", "q3"}
	f := byQuery{}
	for i, q := range queries {
		f[q] = history(5, 120, 8+i, func(int) bool { return true })
	}
	res, err := Run(context.Background(), f.fetch, plan(queries...))
	if err != nil {
		t.Fatal(err)
	}
	dir, n, err := NextDir(root)
	if err != nil {
		t.Fatal(err)
	}
	Record(&res.Provenance, now, "builder", "built", n)
	if err := learnedpack.Write(dir, learnedpack.Contents{Generation: n, CreatedAt: now, K8GVersion: "t", Routines: res.Routines, Provenance: res.Provenance}); err != nil {
		t.Fatal(err)
	}
	p, _, err := Current(root, now)
	if err != nil {
		t.Fatal(err)
	}
	entries := DraftOf(p).Entries()
	if len(entries) < 3 {
		t.Fatalf("expected a pack with several entries, got %v", entries)
	}

	gate := filepath.Join(t.TempDir(), "go")
	cmds := make([]*exec.Cmd, len(entries))
	for i, entry := range entries {
		cmd := exec.Command(os.Args[0], "-test.run=^TestLearnPackHelperProcess$", "-test.count=1")
		cmd.Env = append(os.Environ(), packHelperRootEnv+"="+root, packHelperEntryEnv+"="+entry, packHelperGateEnv+"="+gate, "K8G_NO_WELCOME=1")
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		cmds[i] = cmd
	}
	if err := os.WriteFile(gate, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for i, cmd := range cmds {
		if err := cmd.Wait(); err != nil {
			t.Errorf("helper %d failed: %v\n%s", i, err, cmd.Stdout.(*bytes.Buffer).String())
		}
	}
	if t.Failed() {
		t.FailNow()
	}

	gens, err := Generations(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(gens) != 1+len(entries) {
		t.Fatalf("expected %d generations, one per edit, got %d", 1+len(entries), len(gens))
	}
	for _, g := range gens {
		if _, err := learnedpack.Read(g.Dir, now); err != nil {
			t.Fatalf("generation %d does not read back whole: %v", g.Number, err)
		}
	}
	p, _, err = Current(root, now)
	if err != nil {
		t.Fatal(err)
	}
	noted := map[string]bool{}
	for _, note := range p.Provenance.Notes {
		if note.Provider == OperatorProvider {
			noted[note.Entry] = true
		}
	}
	for _, entry := range entries {
		if !noted[entry] {
			t.Fatalf("the edit of %s was lost; notes in the newest generation: %v", entry, p.Provenance.Notes)
		}
	}
	if p.Manifest.Generation != 1+len(entries) {
		t.Fatalf("expected the newest generation to be %d, got %s", 1+len(entries), strconv.Itoa(p.Manifest.Generation))
	}
}
