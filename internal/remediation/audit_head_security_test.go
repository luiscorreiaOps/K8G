package remediation

import (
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
