package remediation

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/actionplan"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

const testNamespace = "k8g-action-lab"
const testDeploymentName = "scale-demo"

func authority(t *testing.T) (Policy, SigningKey, *State) {
	t.Helper()
	directory := filepath.Join(t.TempDir(), "authority")
	targets := []Target{{Kind: "Deployment", Name: testDeploymentName, TemplateDigest: strings.Repeat("b", 64), Operations: []string{"scale", "restart", "fix-probe", "bump-memory-limit", "bump-cpu-request"}, MinReplicas: 1, MaxReplicas: 9}}
	p, err := Initialize(directory, strings.Repeat("a", 64), testNamespace, "k8g-lab-control-plane", targets, 0, 0, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	var key SigningKey
	if err = ReadPrivate(filepath.Join(directory, "approver-key.json"), &key); err != nil {
		t.Fatal(err)
	}
	s, err := OpenState(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return p, key, s
}
func draft(t *testing.T, p Policy) actionplan.Plan {
	t.Helper()
	now := time.Now().UTC()
	name := p.Targets[0].Name
	ref := domain.ResourceRef{Cluster: p.Cluster, APIVersion: "apps/v1", Kind: "Deployment", Namespace: p.Namespace, Name: name, UID: "uid", ResourceVersion: "1"}
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: p.Cluster, Namespace: p.Namespace, CollectedAt: now.Add(-time.Second), Evidence: []domain.Evidence{evidence.New(domain.Observation{Ref: ref, Desired: 1}, now.Add(-time.Second))}, Coverage: []domain.Coverage{{Resource: "deployments", Namespace: p.Namespace, Status: "complete"}}}
	plan, err := actionplan.Build(b, "Deployment", name, 2, now)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

// draftRestart mirrors draft() but for the "restart" operation.
func draftRestart(t *testing.T, p Policy) actionplan.Plan {
	t.Helper()
	now := time.Now().UTC()
	name := p.Targets[0].Name
	ref := domain.ResourceRef{Cluster: p.Cluster, APIVersion: "apps/v1", Kind: "Deployment", Namespace: p.Namespace, Name: name, UID: "uid", ResourceVersion: "1"}
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: p.Cluster, Namespace: p.Namespace, CollectedAt: now.Add(-time.Second), Evidence: []domain.Evidence{evidence.New(domain.Observation{Ref: ref, Desired: 1}, now.Add(-time.Second))}, Coverage: []domain.Coverage{{Resource: "deployments", Namespace: p.Namespace, Status: "complete"}}}
	plan, err := actionplan.BuildRestart(b, "Deployment", name, now)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

// draftProbeFix mirrors draft() for "fix-probe". The probe values must
// match the scale-demo Deployment in examples/lab/remediation.yaml, which
// the engine precheck compares against.
func draftProbeFix(t *testing.T, p Policy) actionplan.Plan {
	t.Helper()
	now := time.Now().UTC()
	name := p.Targets[0].Name
	ref := domain.ResourceRef{Cluster: p.Cluster, APIVersion: "apps/v1", Kind: "Deployment", Namespace: p.Namespace, Name: name, UID: "uid", ResourceVersion: "1"}
	containers := []domain.Container{{Name: "app", LivenessProbeFailureThreshold: 3, LivenessProbePeriodSeconds: 10, LivenessProbeInitialDelaySeconds: 5}}
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: p.Cluster, Namespace: p.Namespace, CollectedAt: now.Add(-time.Second), Evidence: []domain.Evidence{evidence.New(domain.Observation{Ref: ref, Desired: 1, Containers: containers}, now.Add(-time.Second))}, Coverage: []domain.Coverage{{Resource: "deployments", Namespace: p.Namespace, Status: "complete"}}}
	plan, err := actionplan.BuildProbeFix(b, "Deployment", name, "app", now)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

// draftBumpMemory mirrors draft() for "bump-memory-limit". The memory limit
// must match examples/lab/remediation.yaml.
func draftBumpMemory(t *testing.T, p Policy) actionplan.Plan {
	t.Helper()
	now := time.Now().UTC()
	name := p.Targets[0].Name
	ref := domain.ResourceRef{Cluster: p.Cluster, APIVersion: "apps/v1", Kind: "Deployment", Namespace: p.Namespace, Name: name, UID: "uid", ResourceVersion: "1"}
	containers := []domain.Container{{Name: "app", MemoryLimit: "32Mi"}}
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: p.Cluster, Namespace: p.Namespace, CollectedAt: now.Add(-time.Second), Evidence: []domain.Evidence{evidence.New(domain.Observation{Ref: ref, Desired: 1, Containers: containers}, now.Add(-time.Second))}, Coverage: []domain.Coverage{{Resource: "deployments", Namespace: p.Namespace, Status: "complete"}}}
	plan, err := actionplan.BuildBumpMemoryLimit(b, "Deployment", name, "app", now)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

// draftBumpCPU mirrors draft() for "bump-cpu-request". The CPU request must
// match examples/lab/remediation.yaml.
func draftBumpCPU(t *testing.T, p Policy) actionplan.Plan {
	t.Helper()
	now := time.Now().UTC()
	name := p.Targets[0].Name
	ref := domain.ResourceRef{Cluster: p.Cluster, APIVersion: "apps/v1", Kind: "Deployment", Namespace: p.Namespace, Name: name, UID: "uid", ResourceVersion: "1"}
	containers := []domain.Container{{Name: "app", CPURequest: "10m"}}
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: p.Cluster, Namespace: p.Namespace, CollectedAt: now.Add(-time.Second), Evidence: []domain.Evidence{evidence.New(domain.Observation{Ref: ref, Desired: 1, Containers: containers}, now.Add(-time.Second))}, Coverage: []domain.Coverage{{Resource: "deployments", Namespace: p.Namespace, Status: "complete"}}}
	plan, err := actionplan.BuildBumpCPURequest(b, "Deployment", name, "app", now)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

// draftBumpCPULimit mirrors draftBumpCPU for "bump-cpu-limit". The CPU
// limit must match examples/lab/remediation.yaml.
func draftBumpCPULimit(t *testing.T, p Policy) actionplan.Plan {
	t.Helper()
	now := time.Now().UTC()
	name := p.Targets[0].Name
	ref := domain.ResourceRef{Cluster: p.Cluster, APIVersion: "apps/v1", Kind: "Deployment", Namespace: p.Namespace, Name: name, UID: "uid", ResourceVersion: "1"}
	containers := []domain.Container{{Name: "app", CPURequest: "10m", CPULimit: "100m"}}
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: p.Cluster, Namespace: p.Namespace, CollectedAt: now.Add(-time.Second), Evidence: []domain.Evidence{evidence.New(domain.Observation{Ref: ref, Desired: 1, Containers: containers}, now.Add(-time.Second))}, Coverage: []domain.Coverage{{Resource: "deployments", Namespace: p.Namespace, Status: "complete"}}}
	plan, err := actionplan.BuildBumpCPULimit(b, "Deployment", name, "app", now)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func TestApprovalAuthenticatesExactPlanAndPolicy(t *testing.T) {
	p, key, _ := authority(t)
	plan := draft(t, p)
	now := time.Now().UTC()
	a, err := Sign(plan, p, key, plan.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	if err = VerifyApproval(plan, p, a, now); err != nil {
		t.Fatal(err)
	}
	if _, err = Sign(plan, p, key, "not-confirmed", now); err == nil {
		t.Fatal("missing exact confirmation accepted")
	}
	_, other, _ := authority(t)
	if _, err = Sign(plan, p, other, plan.ID, now); err == nil {
		t.Fatal("untrusted signer")
	}
	for _, mode := range []string{"plan", "policy", "signer", "signature", "nonce", "future", "expired", "ttl", "version", "disabled", "target", "state"} {
		t.Run(mode, func(t *testing.T) {
			approval, policy, changed := a, p, plan
			at := now
			switch mode {
			case "plan":
				approval.PlanID = strings.Repeat("c", 64)
			case "policy":
				policy.Targets = append([]Target{}, policy.Targets...)
				policy.Targets[0].TemplateDigest = strings.Repeat("d", 64)
			case "signer":
				approval.ApproverKeyID = "other"
			case "signature":
				approval.Signature = "AA=="
			case "nonce":
				approval.Nonce = "../escape"
			case "future":
				approval.IssuedAt = now.Add(time.Second)
			case "expired":
				at = a.ExpiresAt
			case "ttl":
				approval.ExpiresAt = approval.IssuedAt.Add(3 * time.Minute)
			case "version":
				approval.Version = "unknown"
			case "disabled":
				policy.Enabled = false
			case "target":
				changed.Target.Name = "other"
			case "state":
				policy.StateDirectory = filepath.Join(t.TempDir(), "other")
			}
			if VerifyApproval(changed, policy, approval, at) == nil {
				t.Fatal("invalid approval accepted")
			}
		})
	}
}
func TestNonceDurableAndConcurrentSingleUse(t *testing.T) {
	p, key, s := authority(t)
	plan := draft(t, p)
	a, err := Sign(plan, p, key, plan.ID, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	var successes atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if s.Consume(a) == nil {
				successes.Add(1)
			}
		}()
	}
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatal("nonce winners", successes.Load())
	}
	reopened, err := OpenState(p)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if reopened.Consume(a) == nil {
		t.Fatal("replayed after reopen")
	}
}
func TestTargetLockAndStateIdentity(t *testing.T) {
	p, _, s := authority(t)
	release, err := s.Lock(p.Cluster, "Deployment", p.Namespace, p.Targets[0].Name)
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenState(p)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if _, err = reopened.Lock(p.Cluster, "Deployment", p.Namespace, p.Targets[0].Name); err == nil {
		t.Fatal("concurrent target lock")
	}
	release()
	release, err = reopened.Lock(p.Cluster, "Deployment", p.Namespace, p.Targets[0].Name)
	if err != nil {
		t.Fatal(err)
	}
	release()
	changed := p
	changed.StateID = strings.Repeat("f", 32)
	if _, err = OpenState(changed); err == nil {
		t.Fatal("different state accepted")
	}
	link := filepath.Join(t.TempDir(), "link")
	if err = os.Symlink(p.StateDirectory, link); err != nil {
		t.Fatal(err)
	}
	changed = p
	changed.StateDirectory = link
	if _, err = OpenState(changed); err == nil {
		t.Fatal("symlink state accepted")
	}
}
func TestPrivateFilesAndStrictInput(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "private.json")
	if err := WritePrivate(path, stateIdentity{"value"}); err != nil {
		t.Fatal(err)
	}
	if err := WritePrivate(path, stateIdentity{"overwrite"}); err == nil {
		t.Fatal("overwritten")
	}
	var value stateIdentity
	if err := ReadPrivate(path, &value); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{`{"id":"a","id":"b"}`, `{"id":"a","shell":"run"}`, `{"id":"a"}{}`, strings.Repeat(" ", 65537)} {
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if ReadPrivate(path, &value) == nil {
			t.Fatal("invalid trusted file accepted")
		}
	}
	os.Chmod(path, 0644)
	if ReadPrivate(path, &value) == nil {
		t.Fatal("public permissions accepted")
	}
}
