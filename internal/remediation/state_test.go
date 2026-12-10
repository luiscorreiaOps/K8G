package remediation

import (
	"encoding/json"
	"io"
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

	f, err := s.root.Open("audit-attempt-1-apply.json")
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

func TestAuditGenesisRecordHasNoPrevHash(t *testing.T) {
	_, _, s := authority(t)
	hash, err := s.lastAuditHash()
	if err != nil || hash != "" {
		t.Fatalf("expected no prior audit record in a fresh state, got %q %v", hash, err)
	}
}
