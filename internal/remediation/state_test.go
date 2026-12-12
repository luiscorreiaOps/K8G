package remediation

import (
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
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
			// State it was given). This test is about ordinary release,
			// not the crash-recovery path the Lock reclaim tests below
			// exercise separately.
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

// TestLockReclaimsALockLeftByAProcessThatNoLongerExists simulates exactly
// what a crashed replica leaves behind: a lock file on disk whose
// recorded PID belongs to a process that is simply not running anymore.
// Before Lock could tell the difference between that and a still-active
// execution, this situation required a human to delete the lock file by
// hand; now a fresh Lock call must reclaim it automatically.
func TestLockReclaimsALockLeftByAProcessThatNoLongerExists(t *testing.T) {
	p, _, s := authority(t)
	deadPID := spawnAndWaitForExit(t)
	if err := s.write("lock-"+hashTarget(p), lockRecord{PID: deadPID}); err != nil {
		t.Fatal(err)
	}
	release, err := s.Lock(p.Cluster, "Deployment", p.Namespace, p.Targets[0].Name)
	if err != nil {
		if !pidAlive(deadPID) {
			t.Fatalf("expected a lock held by a dead PID to be reclaimed, got %v", err)
		}
		t.Skipf("PID %d was reassigned to a live process by the OS before this check ran; cannot exercise reclaim reliably here", deadPID)
	}
	release()
}

// TestLockNeverReclaimsAWhileItsOwnerIsStillAlive is the other half of the
// same property: a lock recorded under a PID that genuinely IS still
// running (this test process itself) must never be silently taken away,
// crash or no crash -- only Lock's normal release function may free it.
func TestLockNeverReclaimsAWhileItsOwnerIsStillAlive(t *testing.T) {
	p, _, s := authority(t)
	if err := s.write("lock-"+hashTarget(p), lockRecord{PID: os.Getpid()}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Lock(p.Cluster, "Deployment", p.Namespace, p.Targets[0].Name); err == nil {
		t.Fatal("expected Lock to refuse a target whose recorded holder PID is still alive")
	}
}

// hashTarget reproduces Lock's own lock file naming for the FIRST
// configured target, so these tests can plant a lock file directly
// without duplicating Lock's internals beyond this one line.
func hashTarget(p Policy) string {
	return domain.Hash([]string{p.Cluster, "Deployment", p.Namespace, p.Targets[0].Name}) + ".json"
}

// spawnAndWaitForExit starts and fully reaps a trivial child process,
// returning its PID -- a PID the OS guarantees is no longer in use by
// that process the instant Wait returns (though the kernel is always free
// to recycle the PID number itself for an unrelated process at any later
// point, which is exactly the residual risk pidAlive's own doc comment
// already calls out; the test below treats that outcome as inconclusive,
// not a failure).
func spawnAndWaitForExit(t *testing.T) int {
	t.Helper()
	cmd := exec.Command("true")
	if err := cmd.Run(); err != nil {
		t.Skipf("cannot spawn a short-lived process to test with: %v", err)
	}
	return cmd.Process.Pid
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

func TestSuspendedIsFalseForAnIdentityThatWasNeverSuspended(t *testing.T) {
	_, _, s := authority(t)
	suspended, _, err := s.Suspended("agent-a")
	if err != nil {
		t.Fatal(err)
	}
	if suspended {
		t.Fatal("expected an identity nobody ever suspended to report false")
	}
}

func TestSuspendBlocksAndResumeUnblocksExactlyTheNamedIdentity(t *testing.T) {
	_, _, s := authority(t)
	now := time.Now().UTC()
	if err := s.Suspend("agent-a", "repeated remediation without progress", now); err != nil {
		t.Fatal(err)
	}
	suspended, rec, err := s.Suspended("agent-a")
	if err != nil {
		t.Fatal(err)
	}
	if !suspended || rec.Reason != "repeated remediation without progress" || rec.Identity != "agent-a" {
		t.Fatalf("expected agent-a suspended with the given reason, got suspended=%v rec=%+v", suspended, rec)
	}
	if other, _, err := s.Suspended("agent-b"); err != nil || other {
		t.Fatalf("expected a DIFFERENT identity to remain unaffected, got suspended=%v err=%v", other, err)
	}
	if err := s.Resume("agent-a"); err != nil {
		t.Fatal(err)
	}
	if suspended, _, err := s.Suspended("agent-a"); err != nil || suspended {
		t.Fatalf("expected agent-a to no longer be suspended after Resume, got suspended=%v err=%v", suspended, err)
	}
}

func TestResumeOfAnIdentityNeverSuspendedIsNotAnError(t *testing.T) {
	_, _, s := authority(t)
	if err := s.Resume("agent-never-suspended"); err != nil {
		t.Fatalf("expected Resume on a never-suspended identity to be a harmless no-op, got %v", err)
	}
}

func TestSuspendIsIdempotentAndReplacesTheReason(t *testing.T) {
	_, _, s := authority(t)
	now := time.Now().UTC()
	if err := s.Suspend("agent-a", "first reason", now); err != nil {
		t.Fatal(err)
	}
	if err := s.Suspend("agent-a", "second reason", now.Add(time.Minute)); err != nil {
		t.Fatalf("expected re-suspending an already-suspended identity to succeed, got %v", err)
	}
	_, rec, err := s.Suspended("agent-a")
	if err != nil {
		t.Fatal(err)
	}
	if rec.Reason != "second reason" {
		t.Fatalf("expected the LATEST reason to win, got %q", rec.Reason)
	}
}

func TestIdentityAttemptsSinceCountsOnlyThisIdentityAcrossAllTargets(t *testing.T) {
	_, _, s := authority(t)
	now := time.Now().UTC()
	for i := 0; i < 3; i++ {
		if err := s.RecordIdentityAttempt("agent-a", now.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.RecordIdentityAttempt("agent-b", now); err != nil {
		t.Fatal(err)
	}
	count, last, err := s.IdentityAttemptsSince("agent-a", now.Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("expected agent-a's own 3 attempts, got %d (agent-b's own attempt must not be counted)", count)
	}
	if last.Before(now) {
		t.Fatalf("expected the most recent attempt timestamp, got %v", last)
	}
	countB, _, err := s.IdentityAttemptsSince("agent-b", now.Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if countB != 1 {
		t.Fatalf("expected agent-b's own single attempt, got %d", countB)
	}
	if countSince, _, err := s.IdentityAttemptsSince("agent-a", now.Add(time.Hour)); err != nil || countSince != 0 {
		t.Fatalf("expected no attempts in a future-only window, got %d %v", countSince, err)
	}
}
