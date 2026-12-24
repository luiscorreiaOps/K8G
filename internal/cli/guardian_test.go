package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/guardian"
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

func runGuardianWatchOnce(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	t.Setenv("K8G_NO_WELCOME", "1")
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), append([]string{"guardian", "watch-audit-log", "--samples", "1", "--interval", "1s"}, args...), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestGuardianWatchDefaultCheckpointLivesInThePrivateStateDir(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state")
	t.Setenv("K8G_STATE_DIR", state)
	path := writeAuditLog(t, rbacAuditLineForCLITest("mallory", "create", "give-me-admin", "2026-01-01T00:00:00Z"))
	code, out, errOut := runGuardianWatchOnce(t, "--audit-log", path)
	if code != 0 || !strings.Contains(out, "rbac-rule-change") {
		t.Fatalf("expected exit 0 and the signal, got %d: %s %s", code, out, errOut)
	}
	entries, err := os.ReadDir(filepath.Join(state, "guardian-checkpoints"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected exactly one checkpoint in the private state dir, got %v %v", entries, err)
	}
	if _, err := os.Lstat(filepath.Join(filepath.Dir(path), ".audit.log.k8g-checkpoint")); !os.IsNotExist(err) {
		t.Fatalf("expected nothing written beside the log, got %v", err)
	}
	// A second run resumes and re-emits nothing.
	code, out, errOut = runGuardianWatchOnce(t, "--audit-log", path)
	if code != 0 || strings.Contains(out, "rbac-rule-change") {
		t.Fatalf("expected a resumed run with no signal, got %d: %s %s", code, out, errOut)
	}
}

func TestGuardianWatchResumesFromATrustedLegacyCheckpoint(t *testing.T) {
	t.Setenv("K8G_STATE_DIR", filepath.Join(t.TempDir(), "state"))
	path := writeAuditLog(t, rbacAuditLineForCLITest("mallory", "create", "give-me-admin", "2026-01-01T00:00:00Z"))
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(filepath.Dir(path), ".audit.log.k8g-checkpoint")
	if err := os.WriteFile(legacy, []byte(`{"offset":`+strconv.FormatInt(info.Size(), 10)+`}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runGuardianWatchOnce(t, "--audit-log", path)
	if code != 0 || strings.Contains(out, "rbac-rule-change") {
		t.Fatalf("expected the upgrade to resume from the legacy checkpoint, got %d: %s %s", code, out, errOut)
	}
}

func TestGuardianWatchIgnoresAnUntrustedCheckpointAndStillReports(t *testing.T) {
	path := writeAuditLog(t, rbacAuditLineForCLITest("mallory", "create", "give-me-admin", "2026-01-01T00:00:00Z"))
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint := filepath.Join(t.TempDir(), "checkpoint")
	if err := os.WriteFile(checkpoint, []byte(`{"offset":`+strconv.FormatInt(info.Size(), 10)+`}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(checkpoint, 0o666); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runGuardianWatchOnce(t, "--audit-log", path, "--checkpoint-file", checkpoint)
	if code != 0 || !strings.Contains(out, "rbac-rule-change") {
		t.Fatalf("expected the planted checkpoint to be ignored and the signal reported, got %d: %s %s", code, out, errOut)
	}
	if !strings.Contains(errOut, "replaced untrusted checkpoint") {
		t.Fatalf("expected a warning about the ignored checkpoint, got %s", errOut)
	}
	if st, err := os.Lstat(checkpoint); err != nil || st.Mode().Perm()&0o022 != 0 {
		t.Fatalf("expected the untrusted checkpoint to be replaced by a private one, got %v %v", st, err)
	}
}

func TestGuardianWatchRefusesACheckpointInADirectoryOthersCanWrite(t *testing.T) {
	path := writeAuditLog(t, rbacAuditLineForCLITest("mallory", "create", "give-me-admin", "2026-01-01T00:00:00Z"))
	shared := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(shared, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o777); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runGuardianWatchOnce(t, "--audit-log", path, "--checkpoint-file", filepath.Join(shared, "checkpoint"))
	if code != 2 || !strings.Contains(errOut, "sticky") {
		t.Fatalf("expected exit 2 for a checkpoint in a world-writable directory, got %d: %s", code, errOut)
	}
}

func TestGuardianWatchRefusesAnUntrustedCheckpointItCannotReplace(t *testing.T) {
	path := writeAuditLog(t, rbacAuditLineForCLITest("mallory", "create", "give-me-admin", "2026-01-01T00:00:00Z"))
	// A non-empty directory where the checkpoint should be is untrusted
	// (not a regular file) and rename cannot replace it, like another
	// user's file in a sticky shared directory.
	checkpoint := filepath.Join(t.TempDir(), "checkpoint")
	if err := os.MkdirAll(filepath.Join(checkpoint, "occupied"), 0o700); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runGuardianWatchOnce(t, "--audit-log", path, "--checkpoint-file", checkpoint)
	if code != 2 || !strings.Contains(errOut, "is untrusted") {
		t.Fatalf("expected exit 2 naming the unreplaceable checkpoint, got %d: %s", code, errOut)
	}
}

func TestGuardianWatchNamesK8GStateDirWhenTheDefaultIsUnusable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write into a read-only directory")
	}
	ro := filepath.Join(t.TempDir(), "ro")
	if err := os.Mkdir(ro, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Setenv("K8G_STATE_DIR", filepath.Join(ro, "state"))
	path := writeAuditLog(t, rbacAuditLineForCLITest("mallory", "create", "give-me-admin", "2026-01-01T00:00:00Z"))
	code, _, errOut := runGuardianWatchOnce(t, "--audit-log", path)
	if code != 2 || !strings.Contains(errOut, "K8G_STATE_DIR") || !strings.Contains(errOut, "checkpoint file") {
		t.Fatalf("expected exit 2 naming K8G_STATE_DIR and the explicit checkpoint option, got %d: %s", code, errOut)
	}
}

func TestGuardianWatchRuntimeMapsCheckpointConfigErrorsToExit2(t *testing.T) {
	t.Setenv("K8G_NO_WELCOME", "1")
	path := writeAuditLog(t, rbacAuditLineForCLITest("mallory", "create", "give-me-admin", "2026-01-01T00:00:00Z"))
	shared := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(shared, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o777); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"guardian", "watch-runtime", "--audit-log", path, "--audit-checkpoint-file", filepath.Join(shared, "c"), "--samples", "1", "--interval", "1s"}, &out, &errOut)
	if code != 2 {
		t.Fatalf("expected exit 2, got %d: %s", code, errOut.String())
	}
}

// Guardian lists correlated signals first and denied attempts last; then
// by category, newest first and resource.
func TestGuardianRowsOrder(t *testing.T) {
	early, late := time.Unix(100, 0), time.Unix(200, 0)
	pod := func(name string) *domain.ResourceRef {
		return &domain.ResourceRef{Kind: "Pod", Namespace: "ns", Name: name}
	}
	signals := []guardian.Signal{
		{ID: "a", Category: "secret-read-denied", Resource: pod("x")},
		{ID: "b", Category: "scale-to-zero", Resource: pod("z")},
		{ID: "c", Category: "exec-attach-portforward", Resource: pod("old"), DetectedAt: &early},
		{ID: "d", Category: "exec-attach-portforward", Resource: pod("new"), DetectedAt: &late},
		{ID: "e", Category: "correlated-runtime-signal", Resource: pod("y")},
		{ID: "f", Category: "scale-to-zero", Resource: pod("a")},
	}
	got := rowKeys(guardianRows(signals), func(s guardian.Signal) string { return s.ID })
	wantOrder(t, "guardian", got, []string{"e", "d", "c", "f", "b", "a"})
}
