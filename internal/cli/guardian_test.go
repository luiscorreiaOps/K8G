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

// failingWriter fails on its first Write, simulating a crash while the
// tick's first signal is emitted; the checkpoint must not have advanced.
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

	// A rerun with a working writer must deliver the same signal.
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

// rbacAuditLineForCLITest mirrors internal/guardian's unexported
// rbacAuditLine test helper.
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

func TestLoadAuditLogReadsStandardInput(t *testing.T) {
	export := `{"events":[{"message":"{\"stage\":\"ResponseComplete\",\"verb\":\"create\",\"user\":{\"username\":\"ops\"},\"objectRef\":{\"resource\":\"pods\",\"subresource\":\"exec\",\"namespace\":\"demo\",\"name\":\"web\"},\"responseStatus\":{\"code\":101}}"}]}`
	events, err := loadAuditLog("-", strings.NewReader(export))
	if err != nil || len(events) != 1 || events[0].ObjectRef.Subresource != "exec" {
		t.Fatalf("events=%+v err=%v", events, err)
	}
}
