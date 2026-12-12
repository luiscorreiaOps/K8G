package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeAuditLog(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestGuardianRequiresAtLeastOneInput(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"guardian"}, &out, &errOut)
	if code != 2 {
		t.Fatalf("expected exit 2 with no inputs, got %d: %s", code, errOut.String())
	}
}

func TestGuardianRejectsOneSidedBeforeAfter(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"guardian", "--before", "../../testdata/replay.json"}, &out, &errOut)
	if code != 2 {
		t.Fatalf("expected exit 2 with only --before, got %d: %s", code, errOut.String())
	}
}

func TestGuardianAuditLogEndToEnd(t *testing.T) {
	path := writeAuditLog(t, `{"stage":"ResponseComplete","verb":"create","user":{"username":"mallory"},"objectRef":{"apiGroup":"rbac.authorization.k8s.io","resource":"clusterrolebindings","name":"give-me-admin"},"responseStatus":{"code":201},"requestReceivedTimestamp":"2026-01-01T00:00:00Z"}`+"\n")
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"guardian", "--audit-log", path, "-o", "json"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "rbac-rule-change") {
		t.Fatalf("expected an rbac-rule-change signal, got %s", out.String())
	}
}

func TestGuardianAuditLogRejectsSymlink(t *testing.T) {
	real := writeAuditLog(t, `{"stage":"ResponseComplete","verb":"get","user":{"username":"alice"}}`+"\n")
	link := filepath.Join(t.TempDir(), "link.log")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"guardian", "--audit-log", link}, &out, &errOut)
	if code != 1 {
		t.Fatalf("expected exit 1 for a symlinked audit log, got %d: %s", code, errOut.String())
	}
}

// failingWriter errors on its very first Write, simulating a crash (or any
// hard delivery failure) exactly at the point watch-audit-log encodes the
// tick's first signal -- before this fix, the checkpoint for that tick was
// already persisted by then, so the signal would be gone for good on a
// real restart.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("simulated write failure") }

func TestGuardianWatchAuditLogDoesNotAdvanceCheckpointPastAFailedDelivery(t *testing.T) {
	path := writeAuditLog(t, rbacAuditLineForCLITest("mallory", "create", "give-me-admin", "2026-01-01T00:00:00Z"))
	checkpointPath := filepath.Join(t.TempDir(), "checkpoint")

	var errOut bytes.Buffer
	code := Execute(context.Background(), []string{
		"guardian", "watch-audit-log",
		"--audit-log", path,
		"--checkpoint-file", checkpointPath,
		"--samples", "1",
		"--interval", "1s",
	}, failingWriter{}, &errOut)
	if code != 1 {
		t.Fatalf("expected exit 1 when signal delivery fails, got %d: %s", code, errOut.String())
	}
	if _, err := os.Stat(checkpointPath); !os.IsNotExist(err) {
		t.Fatalf("expected no checkpoint to be persisted after a failed delivery (it must not advance past signals that were never actually delivered), got err=%v", err)
	}

	// Re-running with a working writer must still see (and now actually
	// deliver) the exact same signal -- it was never lost, only deferred.
	var out, errOut2 bytes.Buffer
	code = Execute(context.Background(), []string{
		"guardian", "watch-audit-log",
		"--audit-log", path,
		"--checkpoint-file", checkpointPath,
		"--samples", "1",
		"--interval", "1s",
	}, &out, &errOut2)
	if code != 0 {
		t.Fatalf("expected exit 0 on retry, got %d: %s", code, errOut2.String())
	}
	if !strings.Contains(out.String(), "rbac-rule-change") {
		t.Fatalf("expected the previously-undelivered signal to be re-emitted, got %s", out.String())
	}
	if _, err := os.Stat(checkpointPath); err != nil {
		t.Fatalf("expected a checkpoint to be persisted once delivery actually succeeded: %v", err)
	}
}

// rbacAuditLineForCLITest mirrors internal/guardian's own rbacAuditLine
// helper (unexported there, and this package has no reason to import an
// internal test helper across packages).
func rbacAuditLineForCLITest(user, verb, name, timestamp string) string {
	return `{"stage":"ResponseComplete","verb":"` + verb + `","user":{"username":"` + user + `"},"objectRef":{"apiGroup":"rbac.authorization.k8s.io","resource":"clusterrolebindings","name":"` + name + `"},"requestReceivedTimestamp":"` + timestamp + `","responseStatus":{"code":201}}` + "\n"
}

func TestGuardianCombinesSnapshotAndAuditSignals(t *testing.T) {
	path := writeAuditLog(t, `{"stage":"ResponseComplete","verb":"create","user":{"username":"ops"},"objectRef":{"resource":"pods","subresource":"exec","namespace":"demo","name":"checkout"},"responseStatus":{"code":200},"requestReceivedTimestamp":"2026-01-01T00:00:00Z"}`+"\n")
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"guardian", "--audit-log", path, "-o", "json"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "exec-attach-portforward") {
		t.Fatalf("expected an exec-attach-portforward signal, got %s", out.String())
	}
}
