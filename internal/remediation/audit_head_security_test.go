// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package remediation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// auditRecordNames returns the state's audit record file names in chain
// order.
func auditRecordNames(t *testing.T, s *State) []string {
	t.Helper()
	dir, err := s.root.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	entries, err := dir.ReadDir(-1)
	_ = dir.Close()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		if auditFilePattern.MatchString(e.Name()) {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names
}

func writeAuditRecords(t *testing.T, s *State, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		result := Result{Version: "1", AttemptID: "attempt-" + strconv.Itoa(i), PlanID: "plan-1", Status: "succeeded", StartedAt: time.Now().UTC()}
		if err := s.Audit(result, "apply"); err != nil {
			t.Fatal(err)
		}
	}
}

func TestVerifyChainReportsRecordsRemovedFromTheEnd(t *testing.T) {
	for _, removed := range []int{1, 2, 4} {
		t.Run(fmt.Sprintf("removed=%d", removed), func(t *testing.T) {
			_, _, s := authority(t)
			writeAuditRecords(t, s, 4)
			names := auditRecordNames(t, s)
			for _, name := range names[len(names)-removed:] {
				if err := s.root.Remove(name); err != nil {
					t.Fatal(err)
				}
			}
			_, err := s.VerifyChain()
			if err == nil || !strings.Contains(err.Error(), "were removed") {
				t.Fatalf("removing the last %d records must fail verification, got %v", removed, err)
			}
			// No later record may be appended on top of the shortened log.
			if err := s.Audit(Result{Version: "1", AttemptID: "after", PlanID: "plan-1", Status: "denied", StartedAt: time.Now().UTC()}, "intent"); err == nil {
				t.Fatal("Audit must refuse to extend a log that is shorter than its anchor")
			}
		})
	}
}

func TestVerifyChainReportsAMissingHeadAnchor(t *testing.T) {
	_, _, s := authority(t)
	writeAuditRecords(t, s, 2)
	if err := s.root.Remove(auditHeadName); err != nil {
		t.Fatal(err)
	}
	if _, err := s.VerifyChain(); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("a missing anchor must fail verification, got %v", err)
	}
	if err := s.Audit(Result{Version: "1", AttemptID: "after", PlanID: "plan-1", Status: "denied", StartedAt: time.Now().UTC()}, "intent"); err == nil {
		t.Fatal("Audit must refuse to write without the head anchor")
	}
}

func TestVerifyChainReportsAMissingAnchorOnAnEmptyLog(t *testing.T) {
	_, _, s := authority(t)
	if n, err := s.VerifyChain(); err != nil || n != 0 {
		t.Fatalf("a fresh state must verify with zero records, got %d %v", n, err)
	}
	if err := s.root.Remove(auditHeadName); err != nil {
		t.Fatal(err)
	}
	if _, err := s.VerifyChain(); err == nil {
		t.Fatal("deleting every record and the anchor must not look like a fresh state")
	}
}

func TestVerifyChainReportsAReplacedLastRecord(t *testing.T) {
	_, _, s := authority(t)
	writeAuditRecords(t, s, 3)
	names := auditRecordNames(t, s)
	last := names[len(names)-1]
	raw, err := s.readAuditRecord(last)
	if err != nil {
		t.Fatal(err)
	}
	// Same prevHash, so the chain itself still links; only the anchor
	// notices that the last record changed.
	if err := s.root.Remove(last); err != nil {
		t.Fatal(err)
	}
	if err := s.writeRaw(last, []byte(strings.Replace(string(raw), `"succeeded"`, `"denied"`, 1))); err != nil {
		t.Fatal(err)
	}
	if _, err := s.VerifyChain(); err == nil || !strings.Contains(err.Error(), "replaced") {
		t.Fatalf("a rewritten last record must fail verification, got %v", err)
	}
}

func TestAuditToleratesACrashBetweenRecordAndAnchor(t *testing.T) {
	_, _, s := authority(t)
	writeAuditRecords(t, s, 2)
	head, err := s.readAuditHead()
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a crash after the third record was written but before its
	// anchor: the anchor still names the second record.
	writeAuditRecords(t, s, 1)
	if err := s.writeAuditHead(head); err != nil {
		t.Fatal(err)
	}
	if n, err := s.VerifyChain(); err != nil || n != 3 {
		t.Fatalf("one record past the anchor is the crash window and must verify, got %d %v", n, err)
	}
	writeAuditRecords(t, s, 1)
	if n, err := s.VerifyChain(); err != nil || n != 4 {
		t.Fatalf("the next append must repair the anchor, got %d %v", n, err)
	}
	if head, err = s.readAuditHead(); err != nil || head.Records != 4 {
		t.Fatalf("anchor must record 4 records, got %+v %v", head, err)
	}
}

func TestAuditHeadAnchorIsPrivate(t *testing.T) {
	_, _, s := authority(t)
	writeAuditRecords(t, s, 1)
	info, err := s.root.Lstat(auditHeadName)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("anchor mode %v, want 0600", info.Mode().Perm())
	}
	if _, err := s.root.Lstat(auditHeadTempName); err == nil {
		t.Fatal("the temporary anchor must be renamed away")
	}
	if err := s.root.Chmod(auditHeadName, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := s.VerifyChain(); err == nil {
		t.Fatal("a group- or world-readable anchor must be rejected")
	}
}

func TestVerifyChainIsConsistentWhileAuditAppends(t *testing.T) {
	_, _, s := authority(t)
	writeAuditRecords(t, s, 1)
	const appends = 150
	done := make(chan error, 1)
	go func() {
		for i := 0; i < appends; i++ {
			result := Result{Version: "1", AttemptID: "concurrent-" + strconv.Itoa(i), PlanID: "plan-1", Status: "succeeded", StartedAt: time.Now().UTC()}
			if err := s.Audit(result, "apply"); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	verified := 0
	for {
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("append failed: %v", err)
			}
			if n, err := s.VerifyChain(); err != nil || n != appends+1 {
				t.Fatalf("after the appends: %d %v", n, err)
			}
			if verified == 0 {
				t.Fatal("no verification ran while appending")
			}
			return
		default:
		}
		if _, err := s.VerifyChain(); err != nil {
			t.Fatalf("verification during an append reported tampering after %d clean runs: %v", verified, err)
		}
		verified++
	}
}

func TestAuditComparesTheAnchoredRecordWhenOnePastTheAnchor(t *testing.T) {
	_, _, s := authority(t)
	writeAuditRecords(t, s, 3)
	names := auditRecordNames(t, s)
	last := names[len(names)-1]
	raw, err := s.readAuditRecord(last)
	if err != nil {
		t.Fatal(err)
	}
	// Replace the record the anchor names (same prevHash, so the chain
	// still links), then add one forged record after it so the log looks
	// like the crash window: one record past the anchor.
	forged := []byte(strings.Replace(string(raw), `"succeeded"`, `"denied"`, 1))
	if err := s.root.Remove(last); err != nil {
		t.Fatal(err)
	}
	if err := s.writeRaw(last, forged); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(forged)
	extra, err := json.Marshal(Result{Version: "1", AttemptID: "forged", PlanID: "plan-1", Status: "succeeded", PrevHash: hex.EncodeToString(sum[:])})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.writeRaw(fmt.Sprintf("audit-%012d-forged-apply.json", len(names)), append(extra, '\n')); err != nil {
		t.Fatal(err)
	}
	before, err := s.readAuditHead()
	if err != nil {
		t.Fatal(err)
	}
	err = s.Audit(Result{Version: "1", AttemptID: "after", PlanID: "plan-1", Status: "denied", StartedAt: time.Now().UTC()}, "intent")
	if err == nil || !strings.Contains(err.Error(), "replaced") {
		t.Fatalf("Audit must refuse to append over a replaced anchored record, got %v", err)
	}
	if after, err := s.readAuditHead(); err != nil || after != before {
		t.Fatalf("the anchor must not move after a refused append: %+v -> %+v (%v)", before, after, err)
	}
	if _, err := s.VerifyChain(); err == nil || !strings.Contains(err.Error(), "replaced") {
		t.Fatalf("verify-audit must report the replaced record, got %v", err)
	}
}

func TestAuditRefusesWhenTheAnchoredRecordIsMissingOnePastTheAnchor(t *testing.T) {
	_, _, s := authority(t)
	writeAuditRecords(t, s, 2)
	head, err := s.readAuditHead()
	if err != nil {
		t.Fatal(err)
	}
	writeAuditRecords(t, s, 1)
	if err := s.writeAuditHead(head); err != nil {
		t.Fatal(err)
	}
	// Renumber the anchored record so its sequence is gone.
	names := auditRecordNames(t, s)
	if err := s.root.Rename(names[1], strings.Replace(names[1], "audit-000000000001", "audit-000000000000", 1)); err != nil {
		t.Fatal(err)
	}
	if err := s.Audit(Result{Version: "1", AttemptID: "after", PlanID: "plan-1", Status: "denied", StartedAt: time.Now().UTC()}, "intent"); err == nil {
		t.Fatal("Audit must refuse when the record the anchor names is missing")
	}
}

func TestAdoptAuditHeadAnchorsAnOlderStateDirectory(t *testing.T) {
	_, _, s := authority(t)
	writeAuditRecords(t, s, 3)
	// A state directory from before the anchor: records, no anchor.
	if err := s.root.Remove(auditHeadName); err != nil {
		t.Fatal(err)
	}
	ctx := WithRequester(context.Background(), "operator@example-host")
	n, err := s.AdoptAuditHead(ctx, time.Now())
	if err != nil || n != 3 {
		t.Fatalf("adopt: %d %v", n, err)
	}
	if n, err := s.VerifyChain(); err != nil || n != 4 {
		t.Fatalf("an adopted log must verify with its adopt record, got %d %v", n, err)
	}
	names := auditRecordNames(t, s)
	raw, err := s.readAuditRecord(names[len(names)-1])
	if err != nil {
		t.Fatal(err)
	}
	var record Result
	if err := json.Unmarshal(raw, &record); err != nil {
		t.Fatal(err)
	}
	if record.Version != AdminAuditVersion || record.Status != AdoptAuditHeadAction || record.RequestedBy != "operator@example-host" {
		t.Fatalf("the adoption must be an admin record with its actor, got %+v", record)
	}
	if _, err := s.AdoptAuditHead(ctx, time.Now()); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("adopting over an existing anchor must be refused, got %v", err)
	}
}

func TestAdoptAuditHeadRefusesABrokenChain(t *testing.T) {
	_, _, s := authority(t)
	writeAuditRecords(t, s, 3)
	if err := s.root.Remove(auditHeadName); err != nil {
		t.Fatal(err)
	}
	names := auditRecordNames(t, s)
	if err := s.root.Remove(names[1]); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AdoptAuditHead(context.Background(), time.Now()); err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("a broken chain must not be adopted, got %v", err)
	}
	if _, err := s.root.Lstat(auditHeadName); err == nil {
		t.Fatal("no anchor may be written over a broken chain")
	}
}

func TestAuditMarksARecordThatWasNotShipped(t *testing.T) {
	_, _, s := authority(t)
	s.SetAuditSink(func(context.Context, AuditCopy) error { return errors.New("receiver down") })
	err := s.Audit(Result{Version: "1", AttemptID: "a", PlanID: "plan-1", Status: "denied", StartedAt: time.Now().UTC()}, "intent")
	if !errors.Is(err, ErrAuditNotShipped) {
		t.Fatalf("a sink failure must wrap ErrAuditNotShipped, got %v", err)
	}
	s.SetAuditSink(nil)
	if n, err := s.VerifyChain(); err != nil || n != 1 {
		t.Fatalf("the record must be in the local chain, got %d %v", n, err)
	}
}
