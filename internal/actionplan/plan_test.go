package actionplan

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

var update = flag.Bool("update", false, "Update the reviewed draft contract fixture")

func TestContractFixture(t *testing.T) {
	p, now := valid(t)
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	path := "../../testdata/plan.json"
	if *update {
		if err := os.WriteFile(path, raw, 0644); err != nil {
			t.Fatal(err)
		}
	}
	expected, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, expected) {
		t.Fatal("draft fixture drift")
	}
	if _, err := Decode(bytes.NewReader(expected), now); err != nil {
		t.Fatal(err)
	}
}

func fixture(t *testing.T) (domain.Bundle, time.Time) {
	t.Helper()
	b, err := evidence.Load("../../testdata/replay.json")
	if err != nil {
		t.Fatal(err)
	}
	return b, b.CollectedAt.Add(time.Minute)
}
func valid(t *testing.T) (Plan, time.Time) {
	t.Helper()
	b, now := fixture(t)
	p, err := Build(b, "checkout", 3, now)
	if err != nil {
		t.Fatal(err)
	}
	return p, now
}
func TestDraftRoundTrip(t *testing.T) {
	p, now := valid(t)
	raw, _ := json.Marshal(p)
	got, err := Decode(bytes.NewReader(raw), now)
	if err != nil || got.ID != p.ID || got.Execution != "not-authorized" || len(got.Patch) != 4 {
		t.Fatal(got, err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "plan.json")
	if err := Save(path, p, now); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0600 {
		t.Fatal(info.Mode())
	}
	if _, err := Load(path, now); err != nil {
		t.Fatal(err)
	}
	if err := Save(path, p, now); err == nil {
		t.Fatal("overwritten")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(link, now); err == nil {
		t.Fatal("symlink accepted")
	}
}
func TestBuildFlagsGitOpsManagedTarget(t *testing.T) {
	b, now := fixture(t)
	for i := range b.Evidence {
		if b.Evidence[i].Observation.Ref.Kind == "Deployment" && b.Evidence[i].Observation.Ref.Name == "checkout" {
			if b.Evidence[i].Observation.Labels == nil {
				b.Evidence[i].Observation.Labels = map[string]string{}
			}
			b.Evidence[i].Observation.Labels[domain.Hash("app.kubernetes.io/managed-by")] = domain.Hash("Helm")
			b.Evidence[i].ID = evidence.Digest(b.Evidence[i])
		}
	}
	p, err := Build(b, "checkout", 3, now)
	if err != nil {
		t.Fatal(err)
	}
	if !p.GitOpsManaged {
		t.Fatal("expected a target with a GitOps/Helm ownership label key to be flagged GitOpsManaged")
	}
	if Validate(p, now) != nil {
		t.Fatal("GitOpsManaged is advisory only and must not block an otherwise-valid draft")
	}
}

func TestBuildDoesNotFlagOrdinaryTarget(t *testing.T) {
	p, _ := valid(t)
	if p.GitOpsManaged {
		t.Fatal("expected the plain fixture target to not be flagged GitOpsManaged")
	}
}

func TestResignedUnsafePlansStillDenied(t *testing.T) {
	mutations := map[string]func(*Plan){
		"operation": func(p *Plan) { p.Operation = "delete" }, "policy": func(p *Plan) { p.PolicyVersion = "unknown" },
		"zero": func(p *Plan) { p.AfterReplicas = 0 }, "downscale": func(p *Plan) { p.AfterReplicas = 1 }, "large-delta": func(p *Plan) { p.AfterReplicas = 5 },
		"before-mismatch": func(p *Plan) { p.BeforeReplicas = 1 }, "uid": func(p *Plan) { p.Target.UID = "other" }, "version": func(p *Plan) { p.Target.ResourceVersion = "2" },
		"namespace": func(p *Plan) { p.Target.Namespace = "kube-system" }, "default": func(p *Plan) { p.Target.Namespace = "default" }, "kind": func(p *Plan) { p.Target.Kind = "Secret" },
		"patch-op": func(p *Plan) { p.Patch[3].Op = "remove" }, "patch-path": func(p *Plan) { p.Patch[3].Path = "/spec/template" }, "patch-value": func(p *Plan) { p.Patch[3].Value = json.RawMessage(`0`) },
		"missing-precondition": func(p *Plan) { p.Patch = p.Patch[1:] }, "expired": func(p *Plan) { p.CreatedAt = p.CreatedAt.Add(-time.Hour); p.ExpiresAt = p.CreatedAt.Add(Lifetime) },
		"future": func(p *Plan) { p.CreatedAt = p.CreatedAt.Add(time.Hour); p.ExpiresAt = p.CreatedAt.Add(Lifetime) }, "ttl": func(p *Plan) { p.ExpiresAt = p.ExpiresAt.Add(time.Second) },
		"approved": func(p *Plan) { p.Execution = "approved" }, "dryrun": func(p *Plan) { p.DryRun = "passed" }, "checks": func(p *Plan) { p.RequiredChecks = nil }, "low-risk": func(p *Plan) { p.Risk = "safe" },
		"baseline-tamper": func(p *Plan) { p.Baseline.Observation.Desired = 6 }, "digest": func(p *Plan) { p.SourceBundleDigest = "not-a-hash" },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			p, now := valid(t)
			mutate(&p)
			p.ID = Digest(p)
			if Validate(p, now) == nil {
				t.Fatal("unsafe recomputed draft accepted")
			}
		})
	}
}
func TestInvalidSourceAndFreshness(t *testing.T) {
	for _, mode := range []string{"partial", "stale", "future", "missing", "wildcard", "replicas", "uid", "rv"} {
		t.Run(mode, func(t *testing.T) {
			b, now := fixture(t)
			name := "checkout"
			replicas := int64(3)
			switch mode {
			case "partial":
				b.Coverage[0].Status = "partial"
			case "stale":
				now = now.Add(10 * time.Minute)
			case "future":
				now = b.CollectedAt.Add(-time.Second)
			case "missing":
				name = "missing"
			case "wildcard":
				b.Namespace = "*"
				for i := range b.Coverage {
					b.Coverage[i].Namespace = "*"
				}
			case "replicas":
				replicas = 0
			case "uid", "rv":
				for i := range b.Evidence {
					if b.Evidence[i].Observation.Ref.Kind == "Deployment" {
						if mode == "uid" {
							b.Evidence[i].Observation.Ref.UID = ""
						} else {
							b.Evidence[i].Observation.Ref.ResourceVersion = ""
						}
						b.Evidence[i].ID = evidence.Digest(b.Evidence[i])
					}
				}
			}
			if _, err := Build(b, name, replicas, now); err == nil {
				t.Fatal("invalid source accepted")
			}
		})
	}
}
func TestStrictDecode(t *testing.T) {
	p, now := valid(t)
	raw, _ := json.Marshal(p)
	for _, bad := range []string{string(raw) + `{}`, strings.Replace(string(raw), `"operation":`, `"shell":"execute","operation":`, 1), strings.Replace(string(raw), `"operation":`, `"id":"duplicate","operation":`, 1), strings.Repeat(" ", MaxBytes+1)} {
		if _, err := Decode(strings.NewReader(bad), now); err == nil {
			t.Fatal("invalid encoding accepted")
		}
	}
	if Validate(p, p.ExpiresAt) == nil {
		t.Fatal("expiry boundary accepted")
	}
	p.AfterReplicas = 4
	if Validate(p, now) == nil {
		t.Fatal("tampered hash accepted")
	}
}
