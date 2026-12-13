// Package remediation implements explicitly approved, allowlisted actions
// against a disposable lab namespace. It is not a general Kubernetes
// executor or an admission controller: every target this policy can ever
// act on lives in exactly one operator-designated namespace, is
// individually allowlisted by Kind/Name/TemplateDigest/Operations, and is
// still bounded by this project's own transport-level guard (see
// client.go) on top of whatever real Kubernetes RBAC the executor/
// verifier ServiceAccounts are actually granted.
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

// maxReplicaCeiling bounds every Target's own MaxReplicas -- independent
// of whatever an operator configures, the disposable-lab executor never
// permits scaling any single target past this, the same "small, bounded
// blast radius" reasoning the original single-fixture policy already
// applied (that one hardcoded a 1..9 range).
const maxReplicaCeiling = 50

var validOperations = map[string]bool{"scale": true, "restart": true, "fix-probe": true, "bump-memory-limit": true, "bump-cpu-request": true}
var scalableKinds = map[string]bool{"Deployment": true, "StatefulSet": true}
var restartableKinds = map[string]bool{"Deployment": true, "StatefulSet": true, "DaemonSet": true}
var resourceNames = map[string]string{"Deployment": "deployments", "StatefulSet": "statefulsets", "DaemonSet": "daemonsets"}

// Target is one allowlisted (Kind, Name) pair within a Policy's own
// single Namespace -- the unit this whole package's safety model is
// scoped to. TemplateDigest pins the exact pod template this target must
// still match at execution time (see engine.go's checkWorkload); Operations
// is the subset of {"scale","restart","fix-probe","bump-memory-limit","bump-cpu-request"} this specific target
// permits.
type Target struct {
	Kind           string   `json:"kind"`
	Name           string   `json:"name"`
	TemplateDigest string   `json:"templateDigest"`
	Operations     []string `json:"operations"`
	// MinReplicas/MaxReplicas bound "scale" only (ignored, and required to
	// be zero, for a target that does not allow it) -- ANY requested
	// AfterReplicas, including the still-enforced "+1 from current only"
	// rule in internal/actionplan, must additionally fall within
	// [MinReplicas, MaxReplicas].
	MinReplicas int64 `json:"minReplicas,omitempty"`
	MaxReplicas int64 `json:"maxReplicas,omitempty"`
	// AutoRemediate is an explicit, operator-configured, opt-in SUBSET of
	// this target's own already-allowlisted Operations that may be
	// signed and executed automatically (see AutoApprove), without a
	// human running `lab-remediate approve` each time. Empty (the
	// default) disables automatic remediation for this target entirely
	// -- every operation still requires the exact same human-signed
	// approval it always has. A target that opts any operation in here
	// is additionally bound by its Policy's own AutoCooldown/
	// AutoBudgetWindow/AutoBudgetMax.
	AutoRemediate []string `json:"autoRemediate,omitempty"`
	// SLOs is an explicit, operator-configured, opt-in set of real
	// service-level objectives checked against a metrics backend after
	// this target's own rollout-health verification already reports
	// stable (see checkSLOs in engine.go) -- empty (the default) leaves
	// post-execution verification exactly as it was: rollout health
	// only. Declaring any SLO here additionally requires it to hold
	// before Execute reports this attempt Verified.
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
	// Node is the operator-designated control-plane (or other
	// representative) Node this policy's CheckEnvironment confirms live on
	// every call, in place of a single fixed literal -- two different
	// disposable clusters, each with their own Node name, can each run
	// their own policy with no code change. Set once at "lab-remediate
	// init" time (see Initialize) and never changed afterward: like
	// Cluster/Namespace, it is part of this policy's own pinned, explicitly
	// authorized scope, not a per-request parameter a caller can vary.
	Node              string   `json:"node"`
	Targets           []Target `json:"targets"`
	ApproverPublicKey string   `json:"approverPublicKey"`
	StateDirectory    string   `json:"stateDirectory"`
	StateID           string   `json:"stateID"`
	// AutoCooldown/AutoBudgetWindow/AutoBudgetMax bound EVERY target's own
	// AutoRemediate, policy-wide: the minimum time between two automatic
	// attempts for the SAME target (AutoCooldown), and the maximum
	// number of automatic attempts any one target may have in the
	// trailing AutoBudgetWindow (AutoBudgetMax) -- both enforced from
	// durable State (see State.autoAttempts), never an in-memory counter
	// a process restart would silently reset. Required (and bounded) only
	// when at least one target actually declares a non-empty
	// AutoRemediate; left zero otherwise.
	AutoCooldown     time.Duration `json:"autoCooldown,omitempty"`
	AutoBudgetWindow time.Duration `json:"autoBudgetWindow,omitempty"`
	AutoBudgetMax    int           `json:"autoBudgetMax,omitempty"`
	// BreakGlassPublicKey, if set, is a SEPARATE Ed25519 public key (never
	// ApproverPublicKey) that BreakGlassSign/VerifyApproval accept for an
	// emergency approval -- empty (the default) disables break-glass for
	// this policy entirely. A break-glass approval is still bound by
	// every other check CheckPlan already applies (the plan's own target/
	// operation must still be allowlisted; this is never a way to act
	// outside the policy, only a differently-authenticated way to get the
	// one Approval any execution already requires), plus a mandatory,
	// audited Reason.
	BreakGlassPublicKey string `json:"breakGlassPublicKey,omitempty"`
}

// minBreakGlassReasonLength bounds how little justification a break-glass
// approval may carry -- "auditable" requires an actual reason, not an
// empty string or a single throwaway character.
const minBreakGlassReasonLength = 10

// autoCooldownFloor/autoBudgetWindowCeiling/autoBudgetMaxCeiling bound
// how permissive an operator's own AutoCooldown/AutoBudgetWindow/
// AutoBudgetMax may ever be -- the same "small, bounded blast radius"
// reasoning maxReplicaCeiling already applies, so a misconfigured policy
// can never grant effectively-unlimited automatic remediation.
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

// find returns the one allowlisted Target matching kind/name, or an error
// if it is not allowlisted at all.
func (p Policy) find(kind, name string) (Target, error) {
	for _, t := range p.Targets {
		if t.Kind == kind && t.Name == name {
			return t, nil
		}
	}
	return Target{}, errors.New("target is outside laboratory policy: " + kind + "/" + name)
}

// CheckPlan confirms plan is both structurally valid on its own terms AND
// within THIS policy's own allowlist -- the policy's own namespace, one
// of its allowlisted targets, an operation that target actually permits,
// and (for scale) within that target's own replica bounds.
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
