package learn

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/learnedpack"
)

func signedRoot(t *testing.T) (string, ed25519.PrivateKey, ed25519.PublicKey) {
	t.Helper()
	keyPath := filepath.Join(t.TempDir(), "k")
	pub, err := learnedpack.GenerateKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := learnedpack.LoadPrivateKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "learned")
	f := byQuery{"logins": history(5, 120, 8, func(int) bool { return true })}
	res, err := Run(context.Background(), f.fetch, plan("logins"))
	if err != nil {
		t.Fatal(err)
	}
	dir, n, _ := NextDir(root)
	if err := learnedpack.Write(dir, learnedpack.Contents{Generation: n, CreatedAt: now, K8GVersion: "t", Routines: res.Routines, Provenance: res.Provenance, Signer: priv}); err != nil {
		t.Fatal(err)
	}
	return root, priv, pub
}

func pause(t *testing.T, root string, s Signer) error {
	t.Helper()
	p, _, err := Current(root, now)
	if err != nil {
		t.Fatal(err)
	}
	d := DraftOf(p)
	if err := d.Pause([]string{"routine:logins"}); err != nil {
		t.Fatal(err)
	}
	_, err = Commit(root, d, "bob@host", "t", now, s)
	return err
}

func TestSignedPacksStaySigned(t *testing.T) {
	root, priv, pub := signedRoot(t)
	trusted := []ed25519.PublicKey{pub}

	// Nothing declared: a signed pack is not silently written unsigned.
	if err := pause(t, root, Signer{}); err == nil || !strings.Contains(err.Error(), "declare signing off") {
		t.Fatalf("unsigned derive of a signed pack: %v", err)
	}
	// Signed with the key: generation 2 is trusted.
	if err := pause(t, root, Signer{Key: priv}); err != nil {
		t.Fatal(err)
	}
	if p, _, err := CurrentTrusted(root, now, trusted); err != nil || p.Manifest.Generation != 2 {
		t.Fatalf("signed generation not used: %v", err)
	}
	// Declared off: generation 3 is written unsigned, and a reader that
	// requires the key keeps using generation 2.
	if err := pause(t, root, Signer{Off: true}); err == nil {
		t.Fatal("pausing an already paused entry changed something")
	}
	p, _, _ := Current(root, now)
	d := DraftOf(p)
	if err := d.Resume([]string{"routine:logins"}); err != nil {
		t.Fatal(err)
	}
	if _, err := Commit(root, d, "carol@host", "t", now, Signer{Off: true}); err != nil {
		t.Fatal(err)
	}
	p, skipped, err := CurrentTrusted(root, now, trusted)
	if err != nil || p.Manifest.Generation != 2 || len(skipped) != 1 || !errors.Is(skipped[0].Err, learnedpack.ErrUnsigned) {
		t.Fatalf("trusted reader used %v, skipped %v, err %v", p, skipped, err)
	}
	if p, _, _ := Current(root, now); p.Manifest.Generation != 3 {
		t.Fatal("a reader without trusted keys does not check signatures")
	}
	// Rolling back from the unsigned generation 3 to 2 with the key signs
	// the restored copy.
	if _, err := Rollback(root, 2, "dan@host", "t", now, Signer{Key: priv}, nil); err != nil {
		t.Fatal(err)
	}
	if p, _, err := CurrentTrusted(root, now, trusted); err != nil || p.Manifest.Generation != 4 {
		t.Fatalf("rollback not signed: %v", err)
	}
}

func TestTamperedSignedGenerationIsNotDerivedFrom(t *testing.T) {
	root, priv, _ := signedRoot(t)
	gen := filepath.Join(root, "gen-000001")
	raw, _ := os.ReadFile(filepath.Join(gen, learnedpack.ManifestFile))
	changed := strings.Replace(string(raw), `"generation": 1,`, `"generation": 1, "paused": ["routine:logins"],`, 1)
	if changed == string(raw) {
		t.Fatal("manifest layout changed; update the test")
	}
	if err := os.WriteFile(filepath.Join(gen, learnedpack.ManifestFile), []byte(changed), 0o600); err != nil {
		t.Fatal(err)
	}
	p, _, err := Current(root, now)
	if err != nil {
		t.Fatal(err)
	}
	d := DraftOf(p)
	if err := d.Resume([]string{"routine:logins"}); err != nil {
		t.Fatal(err)
	}
	if _, err := Commit(root, d, "eve@host", "t", now, Signer{Key: priv}); err == nil || !strings.Contains(err.Error(), "changed after it was signed") {
		t.Fatalf("derived from a tampered generation: %v", err)
	}
}

// A generation planted beside a signed pack is never carried forward
// under the trusted signature: writers derive from the newest trusted
// generation, and a rollback to it is refused.
func TestWritersDoNotLaunderPlantedGenerations(t *testing.T) {
	root, priv, pub := signedRoot(t)
	p, _, _ := Current(root, now)
	planted := DraftOf(p)
	if err := planted.Pause([]string{"routine:logins"}); err != nil {
		t.Fatal(err)
	}
	if _, err := Commit(root, planted, "mallory@host", "t", now, Signer{Off: true}); err != nil {
		t.Fatal(err)
	}
	// gen 2 is unsigned with the entry paused. A signing writer derives
	// from gen 1, so the planted pause is not signed into gen 3.
	src, skipped, err := Source(root, now, Signer{Key: priv}.Keys(nil))
	if err != nil || src.Manifest.Generation != 1 || len(skipped) != 1 {
		t.Fatalf("source %v skipped %v err %v", src, skipped, err)
	}
	if _, err := Rollback(root, 2, "x@host", "t", now, Signer{Key: priv}, nil); err == nil {
		t.Fatal("an unsigned generation was restored under the trusted signature")
	}
	// A pack signed only by a foreign key is refused, not re-signed.
	foreignPath := filepath.Join(t.TempDir(), "f")
	if _, err := learnedpack.GenerateKey(foreignPath); err != nil {
		t.Fatal(err)
	}
	foreign, _ := learnedpack.LoadPrivateKey(foreignPath)
	if _, _, err := Source(root, now, Signer{Key: foreign}.Keys(nil)); err == nil || !strings.Contains(err.Error(), "not trusted here") {
		t.Fatalf("foreign-signed pack: %v", err)
	}
	// Prune keeps the newest signed generation however many unsigned ones
	// follow, so a reader trusting the key always has one.
	for range 3 {
		cur, _, _ := Current(root, now)
		d := DraftOf(cur)
		if err := d.Annotate("routine:logins", fmt.Sprintf("n%d", cur.Manifest.Generation)); err != nil {
			t.Fatal(err)
		}
		if _, err := Commit(root, d, "carol@host", "t", now, Signer{Off: true}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Prune(root, MinKeep, now, []ed25519.PublicKey{pub}); err != nil {
		t.Fatal(err)
	}
	if p, _, err := CurrentTrusted(root, now, []ed25519.PublicKey{pub}); err != nil || p.Manifest.Generation != 1 {
		t.Fatalf("prune removed the only trusted generation: %v", err)
	}
}

// A key ID is copied as easily as any file: generations signed by another
// key that claim the trusted key's ID do not make Prune drop the only
// generation that verifies.
func TestPruneKeepsTheGenerationThatVerifies(t *testing.T) {
	root, _, pub := signedRoot(t)
	foreignPath := filepath.Join(t.TempDir(), "f")
	if _, err := learnedpack.GenerateKey(foreignPath); err != nil {
		t.Fatal(err)
	}
	foreign, _ := learnedpack.LoadPrivateKey(foreignPath)
	for i := range 4 {
		cur, _, _ := Current(root, now)
		d := DraftOf(cur)
		if err := d.Annotate("routine:logins", fmt.Sprintf("forged %d", i)); err != nil {
			t.Fatal(err)
		}
		n, err := Commit(root, d, "mallory@host", "t", now, Signer{Key: foreign})
		if err != nil {
			t.Fatal(err)
		}
		sigPath := filepath.Join(root, fmt.Sprintf("gen-%06d", n), learnedpack.SignatureFile)
		raw, err := os.ReadFile(sigPath)
		if err != nil {
			t.Fatal(err)
		}
		var sig map[string]any
		if err := json.Unmarshal(raw, &sig); err != nil {
			t.Fatal(err)
		}
		sig["keyId"] = learnedpack.KeyID(pub)
		forged, _ := json.Marshal(sig)
		if err := os.WriteFile(sigPath, forged, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Prune(root, MinKeep, now, []ed25519.PublicKey{pub}); err != nil {
		t.Fatal(err)
	}
	if p, _, err := CurrentTrusted(root, now, []ed25519.PublicKey{pub}); err != nil || p.Manifest.Generation != 1 {
		t.Fatalf("prune removed the only generation that verifies: %v", err)
	}
}

// Damaging the only signed generation does not make a signing writer treat
// the pack as never signed and sign the unsigned generations after it.
func TestSourceRefusesADamagedSignedPack(t *testing.T) {
	root, priv, _ := signedRoot(t)
	if err := pause(t, root, Signer{Off: true}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "gen-000001", learnedpack.RoutinesFile), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Source(root, now, Signer{Key: priv}.Keys(nil)); err == nil || !strings.Contains(err.Error(), "has a signature") {
		t.Fatalf("a damaged signed pack was taken as never signed: %v", err)
	}
}

// Writers of one pack are serialized: while one holds the lock another
// waits, and a writer that gives up says so.
func TestLockSerializesWriters(t *testing.T) {
	root, _, _ := signedRoot(t)
	release, err := Lock(t.Context(), root, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Lock(t.Context(), root, 200*time.Millisecond, false); !errors.Is(err, ErrLocked) {
		t.Fatalf("a second writer got the lock: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		r, err := Lock(t.Context(), root, 5*time.Second, false)
		if err == nil {
			r()
		}
		done <- err
	}()
	time.Sleep(200 * time.Millisecond)
	release()
	if err := <-done; err != nil {
		t.Fatalf("the waiting writer did not get the lock: %v", err)
	}
	if gens, _ := Generations(root); len(gens) != 1 {
		t.Fatalf("the lock file is listed as a generation: %v", gens)
	}
}

// A writer that cannot start a pack leaves a missing directory alone, and
// waiting for the lock ends with the context.
func TestLockMissingRootAndCancel(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "typo", "pack")
	release, err := Lock(t.Context(), missing, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	release()
	if _, err := os.Lstat(filepath.Dir(missing)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a missing pack directory was created: %v", err)
	}
	root, _, _ := signedRoot(t)
	held, err := Lock(t.Context(), root, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	defer held()
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	if _, err := Lock(ctx, root, time.Minute, false); !errors.Is(err, context.Canceled) || time.Since(start) > 5*time.Second {
		t.Fatalf("waiting did not stop with the context: %v after %s", err, time.Since(start))
	}
}
