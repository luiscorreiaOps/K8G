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
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	"k8s.io/apimachinery/pkg/util/validation"
)

const PolicyVersion = "k8g-lab-policy-v3"

// maxReplicaCeiling caps every Target's MaxReplicas to keep the blast
// radius small regardless of configuration.
const maxReplicaCeiling = 50

var validOperations = map[string]bool{"scale": true, "restart": true, "fix-probe": true, "bump-memory-limit": true, "bump-cpu-limit": true, "bump-cpu-request": true, "bump-memory-request": true, "raise-hpa-max": true}
var scalableKinds = map[string]bool{"Deployment": true, "StatefulSet": true}
var restartableKinds = map[string]bool{"Deployment": true, "StatefulSet": true, "DaemonSet": true}

const hpaKind = "HorizontalPodAutoscaler"

// resourcePaths is the API group/version path and plural resource of each
// target Kind.
var resourcePaths = map[string][2]string{
	"Deployment":  {"/apis/apps/v1", "deployments"},
	"StatefulSet": {"/apis/apps/v1", "statefulsets"},
	"DaemonSet":   {"/apis/apps/v1", "daemonsets"},
	hpaKind:       {"/apis/autoscaling/v2", "horizontalpodautoscalers"},
}

// Target is one allowlisted (Kind, Name) in the policy's namespace.
// TemplateDigest pins the pod template the target must still match at
// execution time (for a HorizontalPodAutoscaler, HPASpecDigest of its spec).
// Operations is the subset of {"scale","restart","fix-probe",
// "bump-memory-limit","bump-cpu-limit","bump-cpu-request",
// "bump-memory-request"} a workload target permits, or {"raise-hpa-max"}
// for a HorizontalPodAutoscaler.
type Target struct {
	Kind           string   `json:"kind"`
	Name           string   `json:"name"`
	TemplateDigest string   `json:"templateDigest"`
	Operations     []string `json:"operations"`
	// MinReplicas/MaxReplicas bound "scale" (spec.replicas) or
	// "raise-hpa-max" (the HPA's new spec.maxReplicas) and must be zero when
	// neither is allowed. The requested value must fall within them in
	// addition to actionplan's own step rule.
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
	if !restartableKinds[t.Kind] && t.Kind != hpaKind {
		return errors.New("target kind must be Deployment, StatefulSet, DaemonSet or HorizontalPodAutoscaler")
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
			return errors.New("target operations must be a non-empty, deduplicated subset of scale/restart/fix-probe/bump-memory-limit/bump-cpu-limit/bump-cpu-request/bump-memory-request/raise-hpa-max")
		}
		seen[op] = true
		if op == "scale" && !scalableKinds[t.Kind] {
			return errors.New("scale is valid only for a Deployment or StatefulSet target (spec.replicas)")
		}
		if (op == "raise-hpa-max") != (t.Kind == hpaKind) {
			return errors.New("raise-hpa-max is the only operation for, and valid only on, a HorizontalPodAutoscaler target")
		}
	}
	if seen["scale"] || seen["raise-hpa-max"] {
		if t.MinReplicas < 1 || t.MaxReplicas < t.MinReplicas || t.MaxReplicas > maxReplicaCeiling {
			return errors.New("target replica bounds must satisfy 1 <= min <= max <= " + strconv.Itoa(maxReplicaCeiling))
		}
	} else if t.MinReplicas != 0 || t.MaxReplicas != 0 {
		return errors.New("target without scale or raise-hpa-max must not carry replica bounds")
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
	// ApproverPublicKeys are further trusted approver keys besides
	// ApproverPublicKey. RequiredApprovals (0 means 1) is how many distinct
	// keys of that set must sign the same approval payload (see Cosign).
	ApproverPublicKeys []string `json:"approverPublicKeys,omitempty"`
	RequiredApprovals  int      `json:"requiredApprovals,omitempty"`
	// BreakGlassBypassesQuorum lets a break-glass signature alone authorize
	// an execution under a quorum policy. Without it, a break-glass approval
	// counts as one signature and still needs RequiredApprovals-1 approver
	// co-signatures.
	BreakGlassBypassesQuorum bool `json:"breakGlassBypassesQuorum,omitempty"`
	// IdentityScopes, when present, narrows what each authenticated
	// identity of an execution gateway may do: only a listed identity may
	// execute at all, and only the targets and operations its entry names.
	// It can only narrow -- every target must be one the policy already
	// allowlists, and every operation one that target already allows -- so
	// reading the policy's targets still tells you the whole blast radius.
	// Empty keeps the previous behaviour, where any authenticated identity
	// may request any allowlisted target.
	IdentityScopes []IdentityScope `json:"identityScopes,omitempty"`
}

// IdentityScope is one gateway identity's slice of the policy.
type IdentityScope struct {
	// Identity is the authenticated name the gateway reports (the bearer
	// token's identity, or the reviewed ServiceAccount).
	Identity string `json:"identity"`
	// Targets are the kind/name pairs this identity may act on. Empty
	// means every target the policy allowlists.
	Targets []IdentityTarget `json:"targets,omitempty"`
	// Operations are the operations this identity may request. Empty means
	// every operation the chosen target already allows.
	Operations []string `json:"operations,omitempty"`
}

// IdentityTarget names one allowlisted target by kind and name.
type IdentityTarget struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

// maxIdentityScopes caps the per-identity table, like maxApprovers caps
// the approver set.
const maxIdentityScopes = 64

// maxApprovers caps the trusted approver set, and so the co-signatures an
// approval can carry.
const maxApprovers = 10

// singleApprovalLifetime is how long a one-signature approval stays valid.
// An approval that needs several signatures may live until its plan
// expires, so co-signers have time to review.
const singleApprovalLifetime = 2 * time.Minute

func (p Policy) approverKeys() []string {
	return append([]string{p.ApproverPublicKey}, p.ApproverPublicKeys...)
}

// approverKey returns the trusted approver public key whose key ID is id.
func (p Policy) approverKey(id string) (string, bool) {
	for _, k := range p.approverKeys() {
		if domain.Hash(k) == id {
			return k, true
		}
	}
	return "", false
}

func (p Policy) quorum() int {
	if p.RequiredApprovals < 1 {
		return 1
	}
	return p.RequiredApprovals
}

// requiredSignatures is the number of distinct signatures an approval of
// the given kind needs.
func (p Policy) requiredSignatures(breakGlass bool) int {
	if breakGlass && p.BreakGlassBypassesQuorum {
		return 1
	}
	return p.quorum()
}

func (p Policy) approvalLifetime(breakGlass bool) time.Duration {
	if p.requiredSignatures(breakGlass) > 1 {
		return actionplan.Lifetime
	}
	return singleApprovalLifetime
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
	if len(p.ApproverPublicKeys) > maxApprovers-1 {
		return errors.New("policy trusts more than " + strconv.Itoa(maxApprovers) + " approver keys")
	}
	// Keys are compared decoded: two spellings of one key (non-zero base64
	// padding bits) would otherwise count as two approvers.
	trusted := map[string]bool{string(key): true}
	for _, k := range p.ApproverPublicKeys {
		raw, keyErr := base64.StdEncoding.DecodeString(k)
		if keyErr != nil || len(raw) != ed25519.PublicKeySize || trusted[string(raw)] {
			return errors.New("approver public keys must be distinct base64 Ed25519 public keys")
		}
		trusted[string(raw)] = true
	}
	if p.RequiredApprovals < 0 || p.RequiredApprovals > len(trusted) {
		return errors.New("requiredApprovals must be between 1 and the number of trusted approver keys")
	}
	if p.BreakGlassPublicKey != "" {
		bgKey, bgErr := base64.StdEncoding.DecodeString(p.BreakGlassPublicKey)
		if bgErr != nil || len(bgKey) != ed25519.PublicKeySize || trusted[string(bgKey)] {
			return errors.New("break-glass public key invalid or identical to the normal approver key")
		}
	}
	if p.BreakGlassBypassesQuorum && (p.BreakGlassPublicKey == "" || p.quorum() < 2) {
		return errors.New("breakGlassBypassesQuorum requires a break-glass key and requiredApprovals of at least 2")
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
	if err := p.validateIdentityScopes(); err != nil {
		return err
	}
	if anyAuto && p.quorum() > 1 {
		return errors.New("a policy that requires more than one approver cannot opt targets into automatic remediation")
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

// validateIdentityScopes checks that the per-identity table only narrows
// the policy: every identity distinct, every target already allowlisted,
// and every operation already allowed by that target. A scope that named
// something the policy does not allow would read like a grant.
func (p Policy) validateIdentityScopes() error {
	if len(p.IdentityScopes) == 0 {
		return nil
	}
	if len(p.IdentityScopes) > maxIdentityScopes {
		return errors.New("policy declares more than " + strconv.Itoa(maxIdentityScopes) + " identity scopes")
	}
	seen := map[string]bool{}
	for _, s := range p.IdentityScopes {
		if s.Identity == "" || len(s.Identity) > 253 {
			return errors.New("every identity scope needs an identity of 1 to 253 characters")
		}
		if seen[s.Identity] {
			return errors.New("duplicate identity scope: " + s.Identity)
		}
		seen[s.Identity] = true
		scoped := p.Targets
		if len(s.Targets) > 0 {
			scoped = nil
			for _, ref := range s.Targets {
				target, err := p.find(ref.Kind, ref.Name)
				if err != nil {
					return errors.New("identity scope " + s.Identity + " names a target the policy does not allowlist: " + ref.Kind + "/" + ref.Name)
				}
				scoped = append(scoped, target)
			}
		}
		for _, op := range s.Operations {
			allowed := false
			for _, target := range scoped {
				for _, t := range target.Operations {
					allowed = allowed || t == op
				}
			}
			if !allowed {
				return errors.New("identity scope " + s.Identity + " names operation " + op + ", which none of its targets allows")
			}
		}
	}
	return nil
}

// AllowsIdentity reports whether identity may execute kind/name with
// operation. With no IdentityScopes it allows what the policy already
// allows; with them it is an allowlist, so an identity with no entry is
// refused. It is a narrowing check only: the plan still has to pass every
// other policy check.
func (p Policy) AllowsIdentity(identity, kind, name, operation string) error {
	if len(p.IdentityScopes) == 0 {
		return nil
	}
	// A plan names its operation "scale-up" where a policy names it
	// "scale" (see CheckPlan); scopes are written in policy terms.
	if operation == "scale-up" {
		operation = "scale"
	}
	for _, s := range p.IdentityScopes {
		if s.Identity != identity {
			continue
		}
		if len(s.Targets) > 0 {
			match := false
			for _, ref := range s.Targets {
				match = match || (ref.Kind == kind && ref.Name == name)
			}
			if !match {
				return errors.New("this identity may not act on " + kind + "/" + name)
			}
		}
		if len(s.Operations) > 0 {
			match := false
			for _, op := range s.Operations {
				match = match || op == operation
			}
			if !match {
				return errors.New("this identity may not request " + operation)
			}
		}
		return nil
	}
	return errors.New("this identity has no scope in the policy")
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
// for scale and raise-hpa-max the target's replica bounds.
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
	case "bump-cpu-limit":
		if !containsString(t.Operations, "bump-cpu-limit") {
			return errors.New("target does not allow bump-cpu-limit")
		}
	case "bump-cpu-request":
		if !containsString(t.Operations, "bump-cpu-request") {
			return errors.New("target does not allow bump-cpu-request")
		}
	case "bump-memory-request":
		if !containsString(t.Operations, "bump-memory-request") {
			return errors.New("target does not allow bump-memory-request")
		}
	case "raise-hpa-max":
		if !containsString(t.Operations, "raise-hpa-max") {
			return errors.New("target does not allow raise-hpa-max")
		}
		if plan.AfterMaxReplicas < t.MinReplicas || plan.AfterMaxReplicas > t.MaxReplicas {
			return errors.New("requested maxReplicas falls outside this target's own policy bounds")
		}
	default:
		return errors.New("unsupported operation")
	}
	return nil
}

// HPASpecDigest is the TemplateDigest of a HorizontalPodAutoscaler target:
// its spec without maxReplicas, so the pin survives the raise-hpa-max it
// authorizes but not a change to its scale target, minReplicas, metrics or
// behavior.
func HPASpecDigest(spec autoscalingv2.HorizontalPodAutoscalerSpec) string {
	spec.MaxReplicas = 0
	return domain.Hash(spec)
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
