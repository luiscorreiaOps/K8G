// Package remediation executes explicitly approved, allowlisted actions in
// a disposable lab namespace. It is not a general Kubernetes executor or an
// admission controller: targets live in one operator-designated namespace,
// are allowlisted by Kind, Name, TemplateDigest and Operations, and every
// request passes a transport guard (client.go) on top of the executor and
// verifier ServiceAccounts' RBAC.
package remediation

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/actionplan"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"k8s.io/apimachinery/pkg/util/validation"
)

const PolicyVersion = "k8g-lab-policy-v3"

// maxReplicaCeiling caps every Target's MaxReplicas to keep the blast
// radius small regardless of configuration.
const maxReplicaCeiling = 50

var validOperations = map[string]bool{"scale": true, "restart": true, "fix-probe": true, "bump-memory-limit": true, "bump-cpu-request": true}
var scalableKinds = map[string]bool{"Deployment": true, "StatefulSet": true}
var restartableKinds = map[string]bool{"Deployment": true, "StatefulSet": true, "DaemonSet": true}
var resourceNames = map[string]string{"Deployment": "deployments", "StatefulSet": "statefulsets", "DaemonSet": "daemonsets"}

// Target is one allowlisted (Kind, Name) in the policy's namespace.
// TemplateDigest pins the pod template the target must still match at
// execution time (see checkWorkload). Operations is the subset of
// {"scale","restart","fix-probe","bump-memory-limit","bump-cpu-request"}
// the target permits.
type Target struct {
	Kind           string   `json:"kind"`
	Name           string   `json:"name"`
	TemplateDigest string   `json:"templateDigest"`
	Operations     []string `json:"operations"`
	// MinReplicas/MaxReplicas bound "scale" and must be zero when scale is
	// not allowed. The requested AfterReplicas must fall within them in
	// addition to actionplan's +1 rule.
	MinReplicas int64 `json:"minReplicas,omitempty"`
	MaxReplicas int64 `json:"maxReplicas,omitempty"`
	// AutoRemediate is the opt-in subset of Operations that may be signed
	// and executed without a human (see AutoApprove), bounded by the
	// policy's AutoCooldown/AutoBudgetWindow/AutoBudgetMax. Empty disables
	// automatic remediation for the target.
	AutoRemediate []string `json:"autoRemediate,omitempty"`
	// SLOs are optional objectives checked against a metrics backend after
	// rollout health is stable (see checkSLOs). When declared, they must
	// hold before Execute reports Verified.
	SLOs []SLO `json:"slos,omitempty"`
}

func (t Target) validate() error {
	if !restartableKinds[t.Kind] {
		return errors.New("target kind must be Deployment, StatefulSet or DaemonSet")
	}
	if len(validation.IsDNS1123Subdomain(t.Name)) != 0 || !hexID(t.TemplateDigest, 64) {
		return errors.New("target name or template digest invalid")
	}
	if len(t.Operations) == 0 {
		return errors.New("target must allow at least one operation")
	}
	seen := map[string]bool{}
	for _, op := range t.Operations {
		if !validOperations[op] || seen[op] {
			return errors.New("target operations must be a non-empty, deduplicated subset of scale/restart/fix-probe/bump-memory-limit/bump-cpu-request")
		}
		seen[op] = true
		if op == "scale" && !scalableKinds[t.Kind] {
			return errors.New("scale is not valid for a DaemonSet target (no spec.replicas)")
		}
	}
	if seen["scale"] {
		if t.MinReplicas < 1 || t.MaxReplicas < t.MinReplicas || t.MaxReplicas > maxReplicaCeiling {
			return errors.New("target scale bounds must satisfy 1 <= min <= max <= " + strconv.Itoa(maxReplicaCeiling))
		}
	} else if t.MinReplicas != 0 || t.MaxReplicas != 0 {
		return errors.New("target without scale must not carry replica bounds")
	}
	seenAuto := map[string]bool{}
	for _, op := range t.AutoRemediate {
		if !seen[op] || seenAuto[op] {
			return errors.New("target autoRemediate must be a deduplicated subset of its own already-allowed operations")
		}
		seenAuto[op] = true
	}
	if len(t.SLOs) > maxSLOsPerTarget {
		return errors.New("target declares too many SLOs")
	}
	seenSLO := map[string]bool{}
	for _, s := range t.SLOs {
		if err := s.validate(); err != nil {
			return err
		}
		if seenSLO[s.Name] {
			return errors.New("duplicate SLO name for target: " + s.Name)
		}
		seenSLO[s.Name] = true
	}
	return nil
}

type Policy struct {
	Revision  string `json:"revision"`
	Version   string `json:"version"`
	Enabled   bool   `json:"enabled"`
	Cluster   string `json:"cluster"`
	Namespace string `json:"namespace"`
	// Node is the operator-designated Node that CheckEnvironment verifies
	// on every call. It is set at "lab-remediate init" and, like
	// Cluster/Namespace, is part of the pinned scope rather than a request
	// parameter.
	Node              string   `json:"node"`
	Targets           []Target `json:"targets"`
	ApproverPublicKey string   `json:"approverPublicKey"`
	StateDirectory    string   `json:"stateDirectory"`
	StateID           string   `json:"stateID"`
	// AutoCooldown/AutoBudgetWindow/AutoBudgetMax bound automatic
	// remediation per target: minimum time between attempts, and maximum
	// attempts within the trailing window. They are enforced from durable
	// State and required only when some target declares AutoRemediate.
	AutoCooldown     time.Duration `json:"autoCooldown,omitempty"`
	AutoBudgetWindow time.Duration `json:"autoBudgetWindow,omitempty"`
	AutoBudgetMax    int           `json:"autoBudgetMax,omitempty"`
	// BreakGlassPublicKey, if set, is a separate Ed25519 key accepted for
	// emergency approvals; empty disables break-glass. Break-glass
	// approvals still pass every CheckPlan check and require a Reason.
	BreakGlassPublicKey string `json:"breakGlassPublicKey,omitempty"`
}

// minBreakGlassReasonLength is the minimum break-glass justification
// length, so the audit trail holds an actual reason.
const minBreakGlassReasonLength = 10

// autoCooldownFloor/autoBudgetWindowCeiling/autoBudgetMaxCeiling limit how
// permissive the automatic-remediation settings may be.
const autoCooldownFloor = time.Minute
const autoBudgetWindowCeiling = 7 * 24 * time.Hour
const autoBudgetMaxCeiling = 20

func (p Policy) Digest() string { return domain.Hash(p) }
func (p Policy) Validate() error {
	if err := p.ValidateIdentity(); err != nil {
		return err
	}
	if !p.Enabled {
		return errors.New("laboratory policy is disabled")
	}
	return nil
}
func (p Policy) ValidateIdentity() error {
	key, err := base64.StdEncoding.DecodeString(p.ApproverPublicKey)
	if p.Version != PolicyVersion || !hexID(p.Revision, 32) || len(validation.IsDNS1123Label(p.Namespace)) != 0 || len(validation.IsDNS1123Subdomain(p.Node)) != 0 || !hexID(p.Cluster, 64) || !hexID(p.StateID, 32) || !filepath.IsAbs(p.StateDirectory) || err != nil || len(key) != ed25519.PublicKeySize {
		return errors.New("lab policy missing, disabled or invalid")
	}
	if p.BreakGlassPublicKey != "" {
		bgKey, bgErr := base64.StdEncoding.DecodeString(p.BreakGlassPublicKey)
		if bgErr != nil || len(bgKey) != ed25519.PublicKeySize || p.BreakGlassPublicKey == p.ApproverPublicKey {
			return errors.New("break-glass public key invalid or identical to the normal approver key")
		}
	}
	if len(p.Targets) == 0 {
		return errors.New("lab policy must allowlist at least one target")
	}
	seen := map[string]bool{}
	anyAuto := false
	for _, t := range p.Targets {
		if err := t.validate(); err != nil {
			return err
		}
		key := t.Kind + "/" + t.Name
		if seen[key] {
			return errors.New("duplicate target in policy: " + key)
		}
		seen[key] = true
		if len(t.AutoRemediate) > 0 {
			anyAuto = true
		}
	}
	if anyAuto {
		if p.AutoCooldown < autoCooldownFloor || p.AutoBudgetWindow <= 0 || p.AutoBudgetWindow > autoBudgetWindowCeiling || p.AutoBudgetMax < 1 || p.AutoBudgetMax > autoBudgetMaxCeiling {
			return errors.New("policy declares autoRemediate targets but has no valid, bounded autoCooldown/autoBudgetWindow/autoBudgetMax")
		}
	} else if p.AutoCooldown != 0 || p.AutoBudgetWindow != 0 || p.AutoBudgetMax != 0 {
		return errors.New("policy must not carry automatic-remediation bounds with no autoRemediate target")
	}
	return nil
}

// find returns the allowlisted Target matching kind/name.
func (p Policy) find(kind, name string) (Target, error) {
	for _, t := range p.Targets {
		if t.Kind == kind && t.Name == name {
			return t, nil
		}
	}
	return Target{}, errors.New("target is outside laboratory policy: " + kind + "/" + name)
}

// CheckPlan checks that plan is valid and within this policy: its
// namespace, an allowlisted target, an operation that target permits, and
// for scale the target's replica bounds.
func (p Policy) CheckPlan(plan actionplan.Plan, now time.Time) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if err := actionplan.Validate(plan, now); err != nil {
		return err
	}
	if plan.Target.Cluster != p.Cluster || plan.Target.Namespace != p.Namespace {
		return errors.New("plan is outside disposable-lab policy")
	}
	t, err := p.find(plan.Target.Kind, plan.Target.Name)
	if err != nil {
		return err
	}
	switch plan.Operation {
	case "scale-up":
		if !containsString(t.Operations, "scale") {
			return errors.New("target does not allow scale")
		}
		if plan.AfterReplicas < t.MinReplicas || plan.AfterReplicas > t.MaxReplicas {
			return errors.New("requested replicas fall outside this target's own policy bounds")
		}
	case "restart":
		if !containsString(t.Operations, "restart") {
			return errors.New("target does not allow restart")
		}
	case "fix-probe":
		if !containsString(t.Operations, "fix-probe") {
			return errors.New("target does not allow fix-probe")
		}
	case "bump-memory-limit":
		if !containsString(t.Operations, "bump-memory-limit") {
			return errors.New("target does not allow bump-memory-limit")
		}
	case "bump-cpu-request":
		if !containsString(t.Operations, "bump-cpu-request") {
			return errors.New("target does not allow bump-cpu-request")
		}
	default:
		return errors.New("unsupported operation")
	}
	return nil
}
func containsString(items []string, want string) bool {
	for _, i := range items {
		if i == want {
			return true
		}
	}
	return false
}
func hexID(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func ReadPrivate(path string, out any) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return errors.New("trusted input must be a private regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) {
		return errors.New("trusted input changed while opening")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil {
		return err
	}
	if len(raw) > 65536 {
		return errors.New("trusted input exceeds 64 KiB")
	}
	if err := evidence.RejectDuplicates(raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if dec.Decode(new(any)) != io.EOF {
		return errors.New("trailing trusted input")
	}
	return nil
}
func WritePrivate(path string, value any) error {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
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
