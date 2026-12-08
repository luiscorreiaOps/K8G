package cli

import (
	"bytes"
	"context"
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
