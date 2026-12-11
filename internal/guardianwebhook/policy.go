package guardianwebhook

import (
	"errors"
	"fmt"
	"os"
	"sort"

	admissionv1 "k8s.io/api/admission/v1"
	"sigs.k8s.io/yaml"
)

// Rule is one declarative deny rule. A request matches a Rule when its
// group/resource/operation (and, if set, namespace/name) all match --
// wildcard "*" entries and empty Namespaces/Names both mean "any". The
// first matching Rule (in file order) wins and its Reason is returned as
// the denial message; everything not matched by any Rule is allowed, same
// as the hardcoded version this replaces.
type Rule struct {
	Name       string   `json:"name"`
	APIGroups  []string `json:"apiGroups"`
	Resources  []string `json:"resources"`
	Operations []string `json:"operations"`
	Namespaces []string `json:"namespaces,omitempty"`
	Names      []string `json:"names,omitempty"`
	Reason     string   `json:"reason"`
}

// Policy is the full declarative, versioned, configurable rule set this
// webhook enforces, replacing two previously hardcoded lab rules.
type Policy struct {
	// Version is an operator-supplied free-form label (e.g. a date or a Git
	// SHA) carried through to log lines and CLI validation output so a
	// deployed policy's provenance is visible -- it has no effect on
	// matching.
	Version string `json:"version,omitempty"`
	Rules   []Rule `json:"rules"`
}

var validOperations = map[string]bool{"CREATE": true, "UPDATE": true, "DELETE": true, "CONNECT": true, "*": true}

// ValidatePolicy returns every problem found, so a validator can report all
// of them at once rather than stopping at the first. An empty result means
// the policy is well-formed (not that it is a GOOD policy -- an empty rule
// list is valid and simply denies nothing).
func ValidatePolicy(p Policy) []string {
	var problems []string
	seen := map[string]bool{}
	for i, r := range p.Rules {
		label := r.Name
		if label == "" {
			label = fmt.Sprintf("rules[%d]", i)
		}
		if r.Name == "" {
			problems = append(problems, label+": name is required")
		} else if seen[r.Name] {
			problems = append(problems, label+": duplicate rule name")
		}
		seen[r.Name] = true
		if len(r.Resources) == 0 {
			problems = append(problems, label+": resources must not be empty")
		}
		if len(r.Operations) == 0 {
			problems = append(problems, label+": operations must not be empty")
		}
		for _, op := range r.Operations {
			if !validOperations[op] {
				problems = append(problems, label+": invalid operation "+fmt.Sprintf("%q", op)+" (want CREATE, UPDATE, DELETE, CONNECT or *)")
			}
		}
		if r.Reason == "" {
			problems = append(problems, label+": reason is required (shown to the denied caller)")
		}
	}
	return problems
}

// LoadPolicy reads and strictly decodes a YAML policy file, then validates
// it. Unlike evidence.Load/loadAuditLog (which reject ANY symlink in a
// path an operator points a flag at directly), this follows symlinks via
// os.Stat and only requires that whatever the chain ultimately resolves
// to is a regular file -- a directory, device, FIFO or similar is still
// rejected. This specifically has to tolerate symlinks because PolicyFile
// is, in this project's own Helm chart, always a Kubernetes ConfigMap
// volume mount: kubelet represents every key in it as a symlink chain
// (key -> "..data/key" -> a timestamped directory's real file) so that
// updates land atomically, by design, not as an attack surface -- that
// mechanism IS this policy's entire "helm upgrade rolls out a new policy
// with no restart" story (see package doc), so rejecting it here would
// make every real deployment's custom policy silently never load at all.
func LoadPolicy(path string) (Policy, error) {
	var p Policy
	st, err := os.Stat(path)
	if err != nil {
		return p, err
	}
	if !st.Mode().IsRegular() {
		return p, errors.New("policy file must resolve to a regular file")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return p, err
	}
	if err := yaml.UnmarshalStrict(raw, &p); err != nil {
		return p, fmt.Errorf("invalid policy YAML: %w", err)
	}
	if problems := ValidatePolicy(p); len(problems) > 0 {
		sort.Strings(problems)
		return p, fmt.Errorf("invalid policy: %v", problems)
	}
	return p, nil
}

// DefaultPolicy reproduces, rule for rule, the exact protection this webhook
// enforced before Policy existed (the two hardcoded k8g-action-lab checks).
// It is used whenever no --policy-file is configured, and as the fail-safe
// fallback when one IS configured but fails to load -- a broken or
// unreadable policy file must never silently widen what is protected to
// "nothing," since this remains a fail-closed enforcement point for its
// covered scope (see package doc).
func DefaultPolicy() Policy {
	return Policy{Version: "built-in-default", Rules: []Rule{
		{Name: "protect-lab-namespace", APIGroups: []string{""}, Resources: []string{"namespaces"}, Operations: []string{"DELETE"}, Names: []string{protectedNamespace}, Reason: "k8g guardian: deleting the disposable-lab namespace k8g-action-lab is denied by this scoped enforcement webhook"},
		{Name: "protect-lab-scale-demo", APIGroups: []string{"apps"}, Resources: []string{"deployments"}, Operations: []string{"DELETE"}, Namespaces: []string{protectedNamespace}, Names: []string{protectedDeployment}, Reason: "k8g guardian: deleting k8g-action-lab/scale-demo is denied by this scoped enforcement webhook"},
	}}
}

func matches(allowed []string, value string) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, a := range allowed {
		if a == "*" || a == value {
			return true
		}
	}
	return false
}

// EvaluatePolicy is the generalized replacement for the old hardcoded
// evaluate(): the first Rule (in Policy.Rules order) whose group, resource,
// operation, namespace and name all match the request denies it; anything
// not matched by any Rule is allowed.
func EvaluatePolicy(req *admissionv1.AdmissionRequest, p Policy) *admissionv1.AdmissionResponse {
	for _, r := range p.Rules {
		if matches(r.APIGroups, req.Resource.Group) && matches(r.Resources, req.Resource.Resource) && matches(r.Operations, string(req.Operation)) && matches(r.Namespaces, req.Namespace) && matches(r.Names, req.Name) {
			return deny(r.Reason)
		}
	}
	return &admissionv1.AdmissionResponse{Allowed: true}
}
