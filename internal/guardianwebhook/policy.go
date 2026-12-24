package guardianwebhook

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"

	admissionv1 "k8s.io/api/admission/v1"
	"sigs.k8s.io/yaml"
)

// Rule is one declarative deny rule. A request matches when every field
// matches; "*" and an empty list both mean "any".
//
// Users and Groups match the authenticated AdmissionRequest.UserInfo:
// Users compares Username exactly, Groups matches if any of the user's
// groups is listed. Subresources matches AdmissionRequest.SubResource
// (e.g. "scale", "status"); empty matches the main resource and every
// subresource. DiffPredicates (diffpredicates.go) restricts the rule to
// UPDATEs whose old and new objects decode and trip at least one named
// check; other operations never match such a rule.
//
// The first matching Rule wins and its Reason is the denial message.
type Rule struct {
	Name           string   `json:"name"`
	APIGroups      []string `json:"apiGroups"`
	Resources      []string `json:"resources"`
	Operations     []string `json:"operations"`
	Namespaces     []string `json:"namespaces,omitempty"`
	Names          []string `json:"names,omitempty"`
	Subresources   []string `json:"subresources,omitempty"`
	Users          []string `json:"users,omitempty"`
	Groups         []string `json:"groups,omitempty"`
	DiffPredicates []string `json:"diffPredicates,omitempty"`
	Reason         string   `json:"reason"`
}

// Policy is the versioned rule set this webhook enforces.
type Policy struct {
	// Version is a free-form label (e.g. a date or Git SHA) shown in logs,
	// /status and CLI output. It does not affect matching.
	Version string `json:"version,omitempty"`
	Rules   []Rule `json:"rules"`
	// AllowEmpty must be true for a policy file with no rules to load.
	// Without it, an empty or rule-less file (a truncated ConfigMap, a
	// half-written mount) is rejected and the webhook keeps enforcing its
	// last good policy instead of silently denying nothing.
	AllowEmpty bool `json:"allowEmpty,omitempty"`
}

// maxPolicyBytes caps a policy file. Real policies are a few KiB; the file
// is re-read on every refresh, so an unbounded read would let one huge
// file pin memory and CPU on every request.
const maxPolicyBytes = 1 << 20

var validOperations = map[string]bool{"CREATE": true, "UPDATE": true, "DELETE": true, "CONNECT": true, "*": true}

// ValidatePolicy returns every problem found rather than stopping at the
// first. An empty result means well-formed; an empty rule list is valid
// and denies nothing.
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
		for _, name := range r.DiffPredicates {
			if diffPredicates[name] == nil {
				problems = append(problems, label+": unknown diff predicate "+fmt.Sprintf("%q", name))
			}
		}
	}
	return problems
}

// LoadPolicy reads, strictly decodes and validates a YAML policy file of
// at most maxPolicyBytes. A file that is empty (or only whitespace and
// comments) is an error, and so is one with no rules unless it sets
// allowEmpty: true, so a truncated file never replaces a working policy
// with one that denies nothing.
// Unlike evidence.Load, it follows symlinks and only requires the target
// to be a regular file: kubelet mounts ConfigMap keys as a symlink chain
// (key -> ..data/key -> timestamped dir) to make updates atomic, and that
// is how a new policy rolls out without a restart.
func LoadPolicy(path string) (Policy, error) {
	var p Policy
	st, err := os.Stat(path)
	if err != nil {
		return p, err
	}
	if !st.Mode().IsRegular() {
		return p, errors.New("policy file must resolve to a regular file")
	}
	if st.Size() > maxPolicyBytes {
		return p, fmt.Errorf("policy file is %d bytes, over the %d-byte limit", st.Size(), maxPolicyBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return p, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxPolicyBytes+1))
	if err != nil {
		return p, err
	}
	if len(raw) > maxPolicyBytes {
		return p, fmt.Errorf("policy file is over the %d-byte limit", maxPolicyBytes)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return p, errors.New("policy file is empty; write at least one rule, or rules: [] with allowEmpty: true to deny nothing on purpose")
	}
	if err := yaml.UnmarshalStrict(raw, &p); err != nil {
		return p, fmt.Errorf("invalid policy YAML: %w", err)
	}
	if len(p.Rules) == 0 && !p.AllowEmpty {
		return p, errors.New("policy has no rules; set allowEmpty: true to declare a policy that denies nothing on purpose")
	}
	if problems := ValidatePolicy(p); len(problems) > 0 {
		sort.Strings(problems)
		return p, fmt.Errorf("invalid policy: %v", problems)
	}
	return p, nil
}

// DefaultPolicy denies deleting the k8g-action-lab Namespace and its
// scale-demo Deployment. It applies when no policy source is configured,
// or when a configured source has never loaded, so a broken source never
// means "protect nothing".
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

// matchesAny reports whether any of values is in allowed (empty or "*"
// matches anything). Used for UserInfo.Groups.
func matchesAny(allowed []string, values []string) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, a := range allowed {
		if a == "*" {
			return true
		}
		for _, v := range values {
			if a == v {
				return true
			}
		}
	}
	return false
}

// EvaluatePolicy denies req with the Reason of the first matching Rule in
// Policy.Rules order and allows anything no Rule matches.
func EvaluatePolicy(req *admissionv1.AdmissionRequest, p Policy) *admissionv1.AdmissionResponse {
	for _, r := range p.Rules {
		if matches(r.APIGroups, req.Resource.Group) && matches(r.Resources, req.Resource.Resource) && matches(r.Operations, string(req.Operation)) && matches(r.Namespaces, req.Namespace) && matches(r.Names, req.Name) && matches(r.Subresources, req.SubResource) && matches(r.Users, req.UserInfo.Username) && matchesAny(r.Groups, req.UserInfo.Groups) && matchesDiffPredicates(r.DiffPredicates, req) {
			return deny(r.Reason)
		}
	}
	return &admissionv1.AdmissionResponse{Allowed: true}
}
