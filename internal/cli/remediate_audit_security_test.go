package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/remediation"
)

// auditRecords returns the audit records of the policy's state directory in
// chain order.
func auditRecords(t *testing.T, policyPath string) []remediation.Result {
	t.Helper()
	var policy remediation.Policy
	if err := remediation.ReadPrivate(policyPath, &policy); err != nil {
		t.Fatal(err)
	}
	names, err := filepath.Glob(filepath.Join(policy.StateDirectory, "audit-[0-9]*.json"))
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(names)
	records := make([]remediation.Result, 0, len(names))
	for _, name := range names {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		var r remediation.Result
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		records = append(records, r)
	}
	return records
}

func TestRemediateResumeWithTheAuditSinkDownKeepsTheIdentitySuspended(t *testing.T) {
	policyPath := remediationAuthorityFixture(t)
	var out, errOut bytes.Buffer
	if code := Execute(context.Background(), []string{"lab-remediate", "suspend", "--policy", policyPath, "--identity", "agent-a", "--reason", "burst of attempts without progress"}, &out, &errOut); code != 0 {
		t.Fatalf("suspend: exit %d: %s", code, errOut.String())
	}
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	defer sink.Close()
	secret := filepath.Join(t.TempDir(), "sink-secret")
	if err := os.WriteFile(secret, []byte("0123456789abcdef0123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	code := Execute(context.Background(), []string{"lab-remediate", "resume", "--policy", policyPath, "--identity", "agent-a", "--audit-sink-url", sink.URL, "--audit-sink-secret-file", secret}, &out, &errOut)
	if code != 3 {
		t.Fatalf("resume with the sink down: want exit 3, got %d: %s", code, errOut.String())
	}
	for _, want := range []string{"stays suspended", "written to the local audit log", "resume-aborted record follows", "run 'resume' again"} {
		if !strings.Contains(errOut.String(), want) {
			t.Fatalf("the error must say %q, got: %s", want, errOut.String())
		}
	}
	out.Reset()
	if code := Execute(context.Background(), []string{"lab-remediate", "suspended", "--policy", policyPath, "--identity", "agent-a"}, &out, &errOut); code != 0 || !strings.Contains(out.String(), `"suspended":true`) {
		t.Fatalf("the identity must stay suspended, got exit %d: %s", code, out.String())
	}
	records := auditRecords(t, policyPath)
	if len(records) < 2 {
		t.Fatalf("want the resume and its abort in the log, got %d records", len(records))
	}
	resume, aborted := records[len(records)-2], records[len(records)-1]
	if resume.Status != "resume" || aborted.Status != "resume-aborted" || aborted.RequestedBy == "" || aborted.RequestedBy != resume.RequestedBy {
		t.Fatalf("want a resume record followed by a resume-aborted one by the same actor, got %+v then %+v", resume, aborted)
	}
	// With the sink back (here: none), the retry resumes and the log verifies.
	out.Reset()
	if code := Execute(context.Background(), []string{"lab-remediate", "resume", "--policy", policyPath, "--identity", "agent-a"}, &out, &errOut); code != 0 {
		t.Fatalf("retry: exit %d: %s", code, errOut.String())
	}
	out.Reset()
	if code := Execute(context.Background(), []string{"lab-remediate", "verify-audit", "--policy", policyPath}, &out, &errOut); code != 0 {
		t.Fatalf("verify-audit: exit %d: %s", code, errOut.String())
	}
}

func TestRemediateAdoptAuditHead(t *testing.T) {
	policyPath := remediationAuthorityFixture(t)
	var out, errOut bytes.Buffer
	if code := Execute(context.Background(), []string{"lab-remediate", "suspend", "--policy", policyPath, "--identity", "agent-a", "--reason", "drill"}, &out, &errOut); code != 0 {
		t.Fatalf("suspend: exit %d: %s", code, errOut.String())
	}
	var policy remediation.Policy
	if err := remediation.ReadPrivate(policyPath, &policy); err != nil {
		t.Fatal(err)
	}
	// A state directory from before the anchor existed.
	if err := os.Remove(filepath.Join(policy.StateDirectory, "audit-head.json")); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	if code := Execute(context.Background(), []string{"lab-remediate", "verify-audit", "--policy", policyPath}, &out, &errOut); code != 5 || !strings.Contains(errOut.String(), "adopt-audit-head") {
		t.Fatalf("verify-audit without an anchor must fail and name the adopt step, got exit %d: %s", code, errOut.String())
	}
	out.Reset()
	if code := Execute(context.Background(), []string{"lab-remediate", "adopt-audit-head"}, &out, &errOut); code != 2 {
		t.Fatalf("adopt-audit-head without --policy: want exit 2, got %d", code)
	}
	out.Reset()
	errOut.Reset()
	if code := Execute(context.Background(), []string{"lab-remediate", "adopt-audit-head", "--policy", policyPath}, &out, &errOut); code != 0 {
		t.Fatalf("adopt-audit-head: exit %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), `"adopted":true`) || !strings.Contains(out.String(), `"anchoredRecords":1`) {
		t.Fatalf("unexpected adopt output: %s", out.String())
	}
	records := auditRecords(t, policyPath)
	last := records[len(records)-1]
	if last.Status != remediation.AdoptAuditHeadAction || last.RequestedBy == "" {
		t.Fatalf("the adoption must be recorded with its actor, got %+v", last)
	}
	out.Reset()
	if code := Execute(context.Background(), []string{"lab-remediate", "verify-audit", "--policy", policyPath}, &out, &errOut); code != 0 || !strings.Contains(out.String(), `"verifiedRecords":2`) {
		t.Fatalf("verify-audit after adopting: exit %d: %s %s", code, out.String(), errOut.String())
	}
	errOut.Reset()
	if code := Execute(context.Background(), []string{"lab-remediate", "adopt-audit-head", "--policy", policyPath}, &out, &errOut); code != 3 || !strings.Contains(errOut.String(), "already exists") {
		t.Fatalf("adopting twice must be refused, got exit %d: %s", code, errOut.String())
	}
}

// verify-audit and doctor's audit-chain check only read: on a 0500 copy
// of the state directory with no lock file they verify without the lock
// and say so.
func TestVerifyAuditOnAReadOnlyStateDirectory(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a directory its owner cannot write")
	}
	policyPath := remediationAuthorityFixture(t)
	var policy remediation.Policy
	if err := remediation.ReadPrivate(policyPath, &policy); err != nil {
		t.Fatal(err)
	}
	dir := policy.StateDirectory
	_ = os.Remove(filepath.Join(dir, "audit-chain.lock"))
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	var out, errOut bytes.Buffer
	if code := Execute(context.Background(), []string{"lab-remediate", "verify-audit", "--policy", policyPath}, &out, &errOut); code != 0 ||
		!strings.Contains(out.String(), `"ok":true`) || !strings.Contains(out.String(), `"note":"verified without the chain lock: `) {
		t.Fatalf("verify-audit on a 0500 copy: exit %d: %s %s", code, out.String(), errOut.String())
	}
	if got := checkAuditChain(policyPath); got.Status != doctorOK || !strings.Contains(got.Detail, "verified without the chain lock: ") {
		t.Fatalf("doctor on a 0500 copy: %s (%s)", got.Status, got.Detail)
	}
}
