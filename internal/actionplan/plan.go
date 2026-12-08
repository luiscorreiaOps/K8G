// Package actionplan creates reviewable drafts, never approvals or API writes.
package actionplan

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"k8s.io/apimachinery/pkg/util/validation"
)

const MaxBytes = 64 << 10
const Policy = "draft-scale-up-v1"
const Lifetime = 5 * time.Minute

type PatchOperation struct {
	Op    string          `json:"op"`
	Path  string          `json:"path"`
	Value json.RawMessage `json:"value"`
}
type Plan struct {
	SchemaVersion      string             `json:"schemaVersion"`
	ID                 string             `json:"id"`
	Operation          string             `json:"operation"`
	PolicyVersion      string             `json:"policyVersion"`
	CreatedAt          time.Time          `json:"createdAt"`
	ExpiresAt          time.Time          `json:"expiresAt"`
	Target             domain.ResourceRef `json:"target"`
	Baseline           domain.Evidence    `json:"baseline"`
	SourceBundleDigest string             `json:"sourceBundleDigest"`
	BeforeReplicas     int64              `json:"beforeReplicas"`
	AfterReplicas      int64              `json:"afterReplicas"`
	Patch              []PatchOperation   `json:"patch"`
	Risk               string             `json:"risk"`
	DryRun             string             `json:"dryRun"`
	Execution          string             `json:"execution"`
	// GitOpsManaged signals the master spec's "prefer GitOps when the
	// workload is GitOps-managed" guidance (section 11.1): detected from the
	// baseline's already-hashed label KEYS (never decoding any value), same
	// as domain.Finding.GitOpsManaged. true does not block this draft plan --
	// it is advisory only, flagging that a direct imperative patch is likely
	// to be reverted by the owning GitOps controller on its next sync, and a
	// Git-side change (commit/PR) is the better path for this target.
	GitOpsManaged  bool     `json:"gitOpsManaged,omitempty"`
	RequiredChecks []string `json:"requiredChecks"`
}

func checks() []string {
	return []string{"authenticated-plan-bound-single-use-approval", "live-UID-resourceVersion-and-replicas", "PDB-HPA-quota-health-and-GitOps-ownership", "server-side-dry-run", "isolated-executor-identity-and-policy", "independent-availability-verification", "separate-authorization-for-recovery"}
}
func patch(ref domain.ResourceRef, before, after int64) []PatchOperation {
	result := []PatchOperation{}
	for _, v := range []struct {
		op, path string
		value    any
	}{{"test", "/metadata/uid", ref.UID}, {"test", "/metadata/resourceVersion", ref.ResourceVersion}, {"test", "/spec/replicas", before}, {"replace", "/spec/replicas", after}} {
		raw, _ := json.Marshal(v.value)
		result = append(result, PatchOperation{Op: v.op, Path: v.path, Value: raw})
	}
	return result
}
func Digest(p Plan) string { p.ID = ""; return domain.Hash(p) }

// gitOpsLabelKeyHashes mirrors internal/analyzers/analyze.go's
// isGitOpsManaged and internal/remediation/engine.go's checkDeployment --
// three independent copies of the same well-known label-key set, kept in
// sync deliberately rather than sharing one exported helper, matching this
// codebase's existing convention for this exact check.
var gitOpsLabelKeyHashes = func() map[string]bool {
	keys := []string{"app.kubernetes.io/managed-by", "argocd.argoproj.io/instance", "kustomize.toolkit.fluxcd.io/name", "helm.toolkit.fluxcd.io/name"}
	out := make(map[string]bool, len(keys))
	for _, k := range keys {
		out[domain.Hash(k)] = true
	}
	return out
}()

func isGitOpsManaged(labels map[string]string) bool {
	for hashedKey := range labels {
		if gitOpsLabelKeyHashes[hashedKey] {
			return true
		}
	}
	return false
}

// Build permits only a bounded +1 draft. Fresh complete coverage is required,
// but never substitutes for admission, operational policy or human approval.
func Build(b domain.Bundle, name string, replicas int64, now time.Time) (Plan, error) {
	var p Plan
	if err := evidence.Validate(b); err != nil {
		return p, err
	}
	if b.Namespace == "*" {
		return p, errors.New("plan requires one explicit namespace")
	}
	if b.CollectedAt.After(now) || now.Sub(b.CollectedAt) > Lifetime {
		return p, errors.New("source snapshot is future-dated or older than five minutes")
	}
	for _, c := range b.Coverage {
		if c.Status != "complete" {
			return p, errors.New("plan requires complete available collection coverage")
		}
	}
	found := false
	for _, e := range b.Evidence {
		if e.Observation.Ref.Kind == "Deployment" && e.Observation.Ref.Name == name {
			if found {
				return Plan{}, errors.New("ambiguous target")
			}
			found = true
			p.Baseline = e
			p.Target = e.Observation.Ref
		}
	}
	if !found {
		return p, errors.New("deployment was not observed")
	}
	p.SchemaVersion = domain.Version
	p.Operation = "deployment.scale-up"
	p.PolicyVersion = Policy
	p.CreatedAt = now.UTC()
	p.ExpiresAt = p.CreatedAt.Add(Lifetime)
	p.SourceBundleDigest = domain.Hash(b)
	p.BeforeReplicas = p.Baseline.Observation.Desired
	p.AfterReplicas = replicas
	p.Patch = patch(p.Target, p.BeforeReplicas, p.AfterReplicas)
	p.GitOpsManaged = isGitOpsManaged(p.Baseline.Observation.Labels)
	p.Risk = "requires-human-review"
	p.DryRun = "not-performed"
	p.Execution = "not-authorized"
	p.RequiredChecks = checks()
	p.ID = Digest(p)
	return p, Validate(p, now)
}

func Validate(p Plan, now time.Time) error {
	if p.SchemaVersion != domain.Version || p.PolicyVersion != Policy || p.Operation != "deployment.scale-up" || p.ID != Digest(p) {
		return errors.New("unsupported or altered plan")
	}
	r := p.Target
	if r.Kind != "Deployment" || r.APIVersion != "apps/v1" || r.Cluster == "" || r.UID == "" || r.ResourceVersion == "" || len(validation.IsDNS1123Label(r.Namespace)) != 0 || len(validation.IsDNS1123Subdomain(r.Name)) != 0 {
		return errors.New("plan target lacks valid identity or version")
	}
	if r.Namespace == "default" || strings.HasPrefix(r.Namespace, "kube-") {
		return errors.New("draft policy denies protected namespaces")
	}
	if p.CreatedAt.IsZero() || p.CreatedAt.After(now) || !p.ExpiresAt.Equal(p.CreatedAt.Add(Lifetime)) || !now.Before(p.ExpiresAt) {
		return errors.New("plan is future-dated, expired or has invalid lifetime")
	}
	e := p.Baseline
	if e.SchemaVersion != domain.Version || e.ID != evidence.Digest(e) || domain.Hash(e.Observation.Ref) != domain.Hash(r) || e.ObservedAt.IsZero() || e.IngestedAt.IsZero() || e.ObservedAt.After(p.CreatedAt) || p.CreatedAt.Sub(e.ObservedAt) > Lifetime {
		return errors.New("baseline evidence is invalid, stale or mismatched")
	}
	if len(p.SourceBundleDigest) != 64 {
		return errors.New("invalid source digest")
	}
	baselineBundle := domain.Bundle{SchemaVersion: domain.Version, Cluster: r.Cluster, Namespace: r.Namespace, CollectedAt: p.CreatedAt, Evidence: []domain.Evidence{e}, Coverage: []domain.Coverage{{Resource: "deployments", Namespace: r.Namespace, Status: "complete"}}}
	if evidence.Validate(baselineBundle) != nil || e.IngestedAt.After(p.CreatedAt) {
		return errors.New("invalid baseline scope or ingestion time")
	}
	for _, c := range p.SourceBundleDigest {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return errors.New("invalid source digest")
		}
	}
	if p.BeforeReplicas < 1 || p.BeforeReplicas >= 10 || p.AfterReplicas != p.BeforeReplicas+1 || p.Baseline.Observation.Desired != p.BeforeReplicas {
		return errors.New("draft permits only +1 replica from 1..9; no zero, downscale or larger delta")
	}
	if domain.Hash(p.Patch) != domain.Hash(patch(r, p.BeforeReplicas, p.AfterReplicas)) {
		return errors.New("patch differs from typed operation or preconditions")
	}
	if p.Execution != "not-authorized" || p.DryRun != "not-performed" || p.Risk != "requires-human-review" || domain.Hash(p.RequiredChecks) != domain.Hash(checks()) {
		return errors.New("draft cannot claim approval, dry-run or completed prechecks")
	}
	raw, err := json.Marshal(p)
	if err != nil || len(raw) > MaxBytes {
		return errors.New("plan exceeds 64 KiB or is invalid")
	}
	return nil
}

func Decode(r io.Reader, now time.Time) (Plan, error) {
	var p Plan
	raw, err := io.ReadAll(io.LimitReader(r, MaxBytes+1))
	if err != nil {
		return p, err
	}
	if len(raw) > MaxBytes {
		return p, errors.New("plan exceeds 64 KiB")
	}
	if err := evidence.RejectDuplicates(raw); err != nil {
		return p, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return p, err
	}
	if dec.Decode(new(any)) != io.EOF {
		return p, errors.New("trailing plan data")
	}
	return p, Validate(p, now)
}
func Load(path string, now time.Time) (Plan, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return Plan{}, err
	}
	if !info.Mode().IsRegular() {
		return Plan{}, errors.New("plan must be a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return Plan{}, err
	}
	defer f.Close()
	return Decode(f, now)
}
func Save(path string, p Plan, now time.Time) error {
	if err := Validate(p, now); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	if len(raw)+1 > MaxBytes {
		return errors.New("formatted plan exceeds 64 KiB")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(raw, '\n'))
	if err == nil {
		err = f.Sync()
	}
	closed := f.Close()
	if err != nil {
		return err
	}
	return closed
}
