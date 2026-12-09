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
const Policy = "draft-v2"
const Lifetime = 5 * time.Minute

// scalableKinds/restartableKinds define which workload Kinds each operation
// is even structurally meaningful for -- a DaemonSet has no spec.replicas
// at all (one Pod per matching Node, not a replica count), so "scale-up"
// is never valid for one; every one of the three supports a rolling
// restart via the same spec.template annotation-bump kubectl itself uses.
var scalableKinds = map[string]bool{"Deployment": true, "StatefulSet": true}
var restartableKinds = map[string]bool{"Deployment": true, "StatefulSet": true, "DaemonSet": true}
var coverageResourceNames = map[string]string{"Deployment": "deployments", "StatefulSet": "statefulsets", "DaemonSet": "daemonsets"}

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
	BeforeReplicas     int64              `json:"beforeReplicas,omitempty"`
	AfterReplicas      int64              `json:"afterReplicas,omitempty"`
	// RestartedAt (RFC3339) is "restart"-only: the new
	// kubectl.kubernetes.io/restartedAt pod-template annotation value this
	// plan sets -- the same mechanism `kubectl rollout restart` itself
	// uses, bound to this plan's own CreatedAt so a stale, reused
	// RestartedAt can never be replayed as a fresh plan.
	RestartedAt string           `json:"restartedAt,omitempty"`
	Patch       []PatchOperation `json:"patch"`
	Risk        string           `json:"risk"`
	DryRun      string           `json:"dryRun"`
	Execution   string           `json:"execution"`
	// GitOpsManaged signals a preference for GitOps when the workload is
	// GitOps-managed: detected from the
	// baseline's already-hashed label KEYS (never decoding any value), same
	// as domain.Finding.GitOpsManaged. true does not block this draft plan --
	// it is advisory only, flagging that a direct imperative draft is likely
	// to be reverted by the owning GitOps controller on its next sync, and a
	// Git-side change (commit/PR, see "k8g plan gitops-pr") is the better
	// path for this target.
	GitOpsManaged  bool     `json:"gitOpsManaged,omitempty"`
	RequiredChecks []string `json:"requiredChecks"`
}

func checks() []string {
	return []string{"authenticated-plan-bound-single-use-approval", "live-UID-resourceVersion-and-replicas", "PDB-HPA-quota-health-and-GitOps-ownership", "server-side-dry-run", "isolated-executor-identity-and-policy", "independent-availability-verification", "separate-authorization-for-recovery"}
}
func rawValue(v any) json.RawMessage { raw, _ := json.Marshal(v); return raw }
func scalePatch(ref domain.ResourceRef, before, after int64) []PatchOperation {
	return []PatchOperation{
		{Op: "test", Path: "/metadata/uid", Value: rawValue(ref.UID)},
		{Op: "test", Path: "/metadata/resourceVersion", Value: rawValue(ref.ResourceVersion)},
		{Op: "test", Path: "/spec/replicas", Value: rawValue(before)},
		{Op: "replace", Path: "/spec/replicas", Value: rawValue(after)},
	}
}

// restartPatch adds (RFC 6902 "add" also replaces an existing member, so
// this works whether or not a restartedAt annotation already exists)
// exactly one pod-template annotation -- it deliberately does NOT "test"
// that annotation's own prior value (restart is idempotent-ish; a
// concurrent restart is still caught by the uid/resourceVersion tests
// below, since any live change bumps resourceVersion) and it requires the
// template's annotations map to already exist (checked against the live
// object at execution time, not here -- Build only ever sees a minimized
// Observation, never the raw template structure).
func restartPatch(ref domain.ResourceRef, restartedAt string) []PatchOperation {
	return []PatchOperation{
		{Op: "test", Path: "/metadata/uid", Value: rawValue(ref.UID)},
		{Op: "test", Path: "/metadata/resourceVersion", Value: rawValue(ref.ResourceVersion)},
		{Op: "add", Path: "/spec/template/metadata/annotations/kubectl.kubernetes.io~1restartedAt", Value: rawValue(restartedAt)},
	}
}
func Digest(p Plan) string { p.ID = ""; return domain.Hash(p) }

func validateSource(b domain.Bundle, now time.Time) error {
	if err := evidence.Validate(b); err != nil {
		return err
	}
	if b.Namespace == "*" {
		return errors.New("plan requires one explicit namespace")
	}
	if b.CollectedAt.After(now) || now.Sub(b.CollectedAt) > Lifetime {
		return errors.New("source snapshot is future-dated or older than five minutes")
	}
	for _, c := range b.Coverage {
		if c.Status != "complete" {
			return errors.New("plan requires complete available collection coverage")
		}
	}
	return nil
}
func findTarget(b domain.Bundle, kind, name string) (domain.Evidence, error) {
	var found *domain.Evidence
	for i := range b.Evidence {
		e := &b.Evidence[i]
		if e.Observation.Ref.Kind == kind && e.Observation.Ref.Name == name {
			if found != nil {
				return domain.Evidence{}, errors.New("ambiguous target")
			}
			found = e
		}
	}
	if found == nil {
		return domain.Evidence{}, errors.New(kind + " " + name + " was not observed")
	}
	return *found, nil
}
func commonFields(e domain.Evidence, b domain.Bundle, now time.Time) Plan {
	var p Plan
	p.Baseline = e
	p.Target = e.Observation.Ref
	p.SchemaVersion = domain.Version
	p.PolicyVersion = Policy
	p.CreatedAt = now.UTC()
	p.ExpiresAt = p.CreatedAt.Add(Lifetime)
	p.SourceBundleDigest = domain.Hash(b)
	p.GitOpsManaged = domain.GitOpsManagedFromHashedLabels(e.Observation.Labels)
	p.Risk = "requires-human-review"
	p.DryRun = "not-performed"
	p.Execution = "not-authorized"
	p.RequiredChecks = checks()
	return p
}

// Build permits only a bounded +1 draft for a Deployment or StatefulSet.
// Fresh complete coverage is required, but never substitutes for
// admission, operational policy or human approval.
func Build(b domain.Bundle, kind, name string, replicas int64, now time.Time) (Plan, error) {
	if !scalableKinds[kind] {
		return Plan{}, errors.New("scale is not a valid operation for kind " + kind + " (only Deployment/StatefulSet have spec.replicas)")
	}
	if err := validateSource(b, now); err != nil {
		return Plan{}, err
	}
	e, err := findTarget(b, kind, name)
	if err != nil {
		return Plan{}, err
	}
	p := commonFields(e, b, now)
	p.Operation = "scale-up"
	p.BeforeReplicas = e.Observation.Desired
	p.AfterReplicas = replicas
	p.Patch = scalePatch(p.Target, p.BeforeReplicas, p.AfterReplicas)
	if p.GitOpsManaged {
		return Plan{}, errors.New("target is GitOps-managed (matches a known GitOps/Helm ownership label key); a direct imperative draft is denied -- update the Git source and let the owning controller reconcile instead (see 'k8g plan gitops-pr')")
	}
	p.ID = Digest(p)
	return p, Validate(p, now)
}

// BuildRestart drafts a rolling restart (the same spec.template
// annotation-bump `kubectl rollout restart` itself uses) for a
// Deployment, StatefulSet or DaemonSet -- never a replica change.
func BuildRestart(b domain.Bundle, kind, name string, now time.Time) (Plan, error) {
	if !restartableKinds[kind] {
		return Plan{}, errors.New("restart is not a valid operation for kind " + kind)
	}
	if err := validateSource(b, now); err != nil {
		return Plan{}, err
	}
	e, err := findTarget(b, kind, name)
	if err != nil {
		return Plan{}, err
	}
	p := commonFields(e, b, now)
	p.Operation = "restart"
	p.RestartedAt = p.CreatedAt.Format(time.RFC3339)
	p.Patch = restartPatch(p.Target, p.RestartedAt)
	if p.GitOpsManaged {
		return Plan{}, errors.New("target is GitOps-managed (matches a known GitOps/Helm ownership label key); a direct imperative draft is denied -- update the Git source and let the owning controller reconcile instead (see 'k8g plan gitops-pr')")
	}
	p.ID = Digest(p)
	return p, Validate(p, now)
}

func Validate(p Plan, now time.Time) error {
	if p.SchemaVersion != domain.Version || p.PolicyVersion != Policy || p.ID != Digest(p) {
		return errors.New("unsupported or altered plan")
	}
	if p.Operation != "scale-up" && p.Operation != "restart" {
		return errors.New("unsupported operation")
	}
	// Defense in depth: Build/BuildRestart already refuse to construct a
	// GitOps-managed draft at all, but Validate re-checks independently --
	// a plan loaded from disk is untrusted input, and this is the same
	// "never trust a single check" discipline this project already
	// applies to every other invariant in this function.
	if p.GitOpsManaged {
		return errors.New("GitOps-managed plans are denied, not just advisory")
	}
	r := p.Target
	operationValidForKind := (p.Operation == "scale-up" && scalableKinds[r.Kind]) || (p.Operation == "restart" && restartableKinds[r.Kind])
	if !operationValidForKind || r.APIVersion != "apps/v1" || r.Cluster == "" || r.UID == "" || r.ResourceVersion == "" || len(validation.IsDNS1123Label(r.Namespace)) != 0 || len(validation.IsDNS1123Subdomain(r.Name)) != 0 {
		return errors.New("plan target lacks a valid identity, kind or version for this operation")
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
	baselineBundle := domain.Bundle{SchemaVersion: domain.Version, Cluster: r.Cluster, Namespace: r.Namespace, CollectedAt: p.CreatedAt, Evidence: []domain.Evidence{e}, Coverage: []domain.Coverage{{Resource: coverageResourceNames[r.Kind], Namespace: r.Namespace, Status: "complete"}}}
	if evidence.Validate(baselineBundle) != nil || e.IngestedAt.After(p.CreatedAt) {
		return errors.New("invalid baseline scope or ingestion time")
	}
	for _, c := range p.SourceBundleDigest {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return errors.New("invalid source digest")
		}
	}
	switch p.Operation {
	case "scale-up":
		if p.RestartedAt != "" {
			return errors.New("scale-up plan must not carry a restart timestamp")
		}
		if p.BeforeReplicas < 1 || p.BeforeReplicas >= 10 || p.AfterReplicas != p.BeforeReplicas+1 || p.Baseline.Observation.Desired != p.BeforeReplicas {
			return errors.New("draft permits only +1 replica from 1..9; no zero, downscale or larger delta")
		}
		if domain.Hash(p.Patch) != domain.Hash(scalePatch(r, p.BeforeReplicas, p.AfterReplicas)) {
			return errors.New("patch differs from typed operation or preconditions")
		}
	case "restart":
		if p.BeforeReplicas != 0 || p.AfterReplicas != 0 {
			return errors.New("restart plan must not carry a replica change")
		}
		restartedAt, err := time.Parse(time.RFC3339, p.RestartedAt)
		if err != nil || restartedAt.Before(p.CreatedAt.Add(-time.Second)) || restartedAt.After(p.CreatedAt.Add(time.Second)) {
			return errors.New("restart timestamp missing or not bound to this plan's own creation time")
		}
		if domain.Hash(p.Patch) != domain.Hash(restartPatch(r, p.RestartedAt)) {
			return errors.New("patch differs from typed operation or preconditions")
		}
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
