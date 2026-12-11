package remediation

import (
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAuditChainsEachRecordToThePriorOnesExactBytes(t *testing.T) {
	_, _, s := authority(t)

	first := Result{Version: "1", AttemptID: "attempt-1", PlanID: "plan-1", Status: "in-progress", Stage: "dry-run", StartedAt: time.Now().UTC()}
	if err := s.Audit(first, "dry-run"); err != nil {
		t.Fatal(err)
	}
	if first.PrevHash != "" {
		t.Fatalf("expected the caller's own copy to be unmodified, got %q", first.PrevHash)
	}

	hash1, err := s.lastAuditHash()
	if err != nil || hash1 == "" {
		t.Fatalf("expected a real hash of the first record, got %q %v", hash1, err)
	}

	second := Result{Version: "1", AttemptID: "attempt-1", PlanID: "plan-1", Status: "succeeded", Stage: "apply", StartedAt: time.Now().UTC()}
	if err := s.Audit(second, "apply"); err != nil {
		t.Fatal(err)
	}

	hash2, err := s.lastAuditHash()
	if err != nil || hash2 == "" || hash2 == hash1 {
		t.Fatalf("expected a different, real hash after the second record, got %q (first was %q) %v", hash2, hash1, err)
	}

	dir, err := s.root.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	entries, err := dir.ReadDir(-1)
	dir.Close()
	if err != nil {
		t.Fatal(err)
	}
	var secondRecordName string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), "-attempt-1-apply.json") {
			secondRecordName = e.Name()
		}
	}
	if secondRecordName == "" {
		t.Fatal("expected to find the second audit record's file on disk")
	}
	f, err := s.root.Open(secondRecordName)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	raw, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	var onDisk Result
	if err := json.Unmarshal(raw, &onDisk); err != nil {
		t.Fatal(err)
	}
	if onDisk.PrevHash != hash1 {
		t.Fatalf("expected the second record's own PrevHash field to equal the first record's real hash %q, got %q", hash1, onDisk.PrevHash)
	}
}

// TestConcurrentReplicasRaceForTheSameTargetLockExactlyOneWins simulates
// several independent executor REPLICAS (not goroutines sharing one
// in-process State -- each opens its own, exactly as a separate process
// would) racing to lock the identical target at the same instant. Only
// one must ever win; this is the actual cross-process mutual-exclusion
// property Lock exists for (os.Root's O_EXCL is filesystem-atomic), not
// just in-process goroutine safety.
func TestConcurrentReplicasRaceForTheSameTargetLockExactlyOneWins(t *testing.T) {
	p, _, _ := authority(t)
	const replicas = 10
	var successes atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < replicas; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			replica, err := OpenState(p)
			if err != nil {
				t.Error(err)
				return
			}
			defer replica.Close()
			release, err := replica.Lock(p.Cluster, "Deployment", p.Namespace, p.Targets[0].Name)
			if err != nil {
				return
			}
			successes.Add(1)
			// Hold the lock briefly so every other replica's own
			// concurrent attempt genuinely overlaps it (without this,
			// an immediate release/reacquire relay race would let
			// several replicas "win" in sequence, which proves nothing
			// about simultaneous exclusion).
			time.Sleep(20 * time.Millisecond)
			// Released here, while this replica's own State is still
			// open -- the exact same order engine.Execute itself uses
			// (defer unlock() runs before the caller ever closes the
			// State it was given). Releasing after this replica's own
			// State closed would itself leave a stale lock (the same
			// symptom a crashed replica leaves, by design -- see Lock's
			// own "stale locks require explicit operator investigation"
			// error), which is not what this test is checking.
			release()
		}()
	}
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatalf("expected exactly one of %d concurrent replicas to win the target lock, got %d", replicas, successes.Load())
	}
	// With the winner's lock released, a fresh replica must be able to
	// acquire it -- a crashed/finished replica never permanently wedges
	// the target for every other one.
	fresh, err := OpenState(p)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	if _, err := fresh.Lock(p.Cluster, "Deployment", p.Namespace, p.Targets[0].Name); err != nil {
		t.Fatalf("expected the lock to be acquirable again after release, got %v", err)
	}
}

// TestConcurrentAuditWritesFromSeparateReplicasProduceAnUnbrokenChain
// simulates several independent executor replicas (separate State
// handles, exactly as separate processes sharing one State directory
// would) each writing an audit record at the same instant. Before the
// chain-append lock existed, every one of them could read the same
// "latest" record and write a sibling claiming the same PrevHash/
// sequence; this proves the chain that actually lands on disk is total
// (same count as attempts) and passes VerifyChain.
func TestConcurrentAuditWritesFromSeparateReplicasProduceAnUnbrokenChain(t *testing.T) {
	p, _, _ := authority(t)
	const replicas = 10
	var wg sync.WaitGroup
	var failures atomic.Int32
	for i := 0; i < replicas; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			replica, err := OpenState(p)
			if err != nil {
				failures.Add(1)
				return
			}
			defer replica.Close()
			result := Result{Version: "1", AttemptID: "attempt-" + strconv.Itoa(i), PlanID: "plan-1", Status: "succeeded", StartedAt: time.Now().UTC()}
			if err := replica.Audit(result, "apply"); err != nil {
				failures.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if failures.Load() != 0 {
		t.Fatalf("expected every concurrent Audit call to succeed, got %d failures", failures.Load())
	}

	s, err := OpenState(p)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	count, err := s.VerifyChain()
	if err != nil {
		t.Fatalf("expected an unbroken chain after %d concurrent writers, got error at index %d: %v", replicas, count, err)
	}
	if count != replicas {
		t.Fatalf("expected exactly %d chained records, got %d", replicas, count)
	}
}

func TestVerifyChainDetectsATamperedRecord(t *testing.T) {
	_, _, s := authority(t)
	for i := 0; i < 3; i++ {
		result := Result{Version: "1", AttemptID: "attempt-" + strconv.Itoa(i), PlanID: "plan-1", Status: "succeeded", StartedAt: time.Now().UTC()}
		if err := s.Audit(result, "apply"); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := s.VerifyChain(); err != nil || n != 3 {
		t.Fatalf("expected a clean 3-record chain before tampering, got %d %v", n, err)
	}

	dir, err := s.root.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	entries, err := dir.ReadDir(-1)
	dir.Close()
	if err != nil {
		t.Fatal(err)
	}
	var middle string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), "-attempt-1-apply.json") {
			middle = e.Name()
		}
	}
	if middle == "" {
		t.Fatal("expected to find the middle record's file")
	}
	// Replace the middle record's content (its filename, and so its chain
	// position, kept identical) -- exactly what an attacker editing a
	// historical file in place looks like: the NEXT record's PrevHash was
	// computed over the ORIGINAL bytes, so it can no longer match this
	// file's new hash.
	if err := s.root.Remove(middle); err != nil {
		t.Fatal(err)
	}
	tamperedResult := Result{Version: "1", AttemptID: "attempt-1", PlanID: "plan-1", Status: "TAMPERED", StartedAt: time.Now().UTC()}
	if err := s.write(middle, tamperedResult); err != nil {
		t.Fatal(err)
	}

	if _, err := s.VerifyChain(); err == nil {
		t.Fatal("expected VerifyChain to detect the tampered middle record")
	}
}

func TestAuditGenesisRecordHasNoPrevHash(t *testing.T) {
	_, _, s := authority(t)
	hash, err := s.lastAuditHash()
	if err != nil || hash != "" {
		t.Fatalf("expected no prior audit record in a fresh state, got %q %v", hash, err)
	}
}
