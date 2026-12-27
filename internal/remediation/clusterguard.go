package remediation

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/yaml"
)

// The cluster guard is the boundary a lab policy cannot give itself: the
// policy file and the approver key live on the same host as the executor
// credential, so whoever holds them can widen the policy, and the executor
// token can PATCH a target without K8G at all. BuildClusterGuard derives
// from a policy the objects a cluster administrator applies once:
//
//   - a Role for the executor that can only patch the named targets;
//   - a ValidatingAdmissionPolicy and its binding, matched on the
//     executor's username, that let it update only those targets and only
//     in the ways its declared operations change them;
//   - a ClusterRole that lets the verifier read that policy and binding,
//     so Execute can check that the guard in the cluster is the one this
//     policy needs (VerifyClusterGuard).
//
// The API server enforces the Role and the admission policy whatever the
// caller; VerifyClusterGuard only refuses early, with a clear message.

// ClusterGuardDigestAnnotation carries the digest of the guard on every
// object it consists of.
const ClusterGuardDigestAnnotation = "k8g.io/cluster-guard-digest"

// ClusterGuardFile is the name 'lab-remediate init' writes the guard to.
const ClusterGuardFile = "cluster-guard.yaml"

// restartedAtAnnotation is the pod-template annotation "restart" sets.
const restartedAtAnnotation = "kubectl.kubernetes.io/restartedAt"

// Ceilings of the container operations, the same as actionplan's.
const (
	guardMaxFailureThreshold = 10
	guardMaxMemory           = "4Gi"
	guardMaxCPU              = "8"
)

// ClusterGuardName is the name of the admission policy, its binding and
// the verifier's reader ClusterRole for a lab namespace. They are cluster
// scoped, so the namespace keeps two labs apart.
func ClusterGuardName(namespace string) string { return "k8g-executor-guard-" + namespace }

// clusterGuardReaderName names the verifier's ClusterRole and binding.
func clusterGuardReaderName(namespace string) string {
	return ClusterGuardName(namespace) + "-reader"
}

const (
	vapPath        = "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/"
	vapBindingPath = "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings/"
)

// ClusterGuard is the set of objects BuildClusterGuard derives.
type ClusterGuard struct {
	Role          rbacv1.Role
	RoleBinding   rbacv1.RoleBinding
	ReaderRole    rbacv1.ClusterRole
	ReaderBinding rbacv1.ClusterRoleBinding
	Policy        admissionregistrationv1.ValidatingAdmissionPolicy
	Binding       admissionregistrationv1.ValidatingAdmissionPolicyBinding
	// Digest is the SHA-256 of the guard's enforcing content (guardShape),
	// also set as ClusterGuardDigestAnnotation on every object.
	Digest string
}

// BuildClusterGuard derives the cluster guard of a policy. The result
// depends only on the namespace and the targets' kinds, names, operations
// and replica bounds, so it is the same for every policy that allows the
// same changes.
func BuildClusterGuard(p Policy) (ClusterGuard, error) {
	if err := p.ValidateIdentity(); err != nil {
		return ClusterGuard{}, err
	}
	if len(p.Targets) == 0 {
		return ClusterGuard{}, errors.New("policy has no targets")
	}
	ns := p.Namespace
	name := ClusterGuardName(ns)
	executor := executorIdentity(ns)
	var g ClusterGuard

	// Role: patch on each target, by name. Rules are sorted so the guard
	// does not depend on the order of --target flags.
	names := map[[2]string][]string{}
	for _, t := range p.Targets {
		if err := t.validate(); err != nil {
			return ClusterGuard{}, err
		}
		gr, ok := resourcePaths[t.Kind]
		if !ok {
			return ClusterGuard{}, errors.New("unsupported target kind " + t.Kind)
		}
		key := [2]string{apiGroup(gr[0]), gr[1]}
		names[key] = append(names[key], t.Name)
	}
	keys := make([][2]string, 0, len(names))
	for k := range names {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i][0]+"/"+keys[i][1] < keys[j][0]+"/"+keys[j][1] })
	for _, k := range keys {
		list := append([]string(nil), names[k]...)
		sort.Strings(list)
		g.Role.Rules = append(g.Role.Rules, rbacv1.PolicyRule{APIGroups: []string{k[0]}, Resources: []string{k[1]}, ResourceNames: list, Verbs: []string{"patch"}})
	}
	g.Role.TypeMeta = metav1.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "Role"}
	g.Role.ObjectMeta = metav1.ObjectMeta{Name: "executor", Namespace: ns}
	g.RoleBinding = rbacv1.RoleBinding{
		TypeMeta:   metav1.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "RoleBinding"},
		ObjectMeta: metav1.ObjectMeta{Name: "executor", Namespace: ns},
		Subjects:   []rbacv1.Subject{{Kind: "ServiceAccount", Name: "executor", Namespace: ns}},
		RoleRef:    rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: "executor"},
	}
	g.ReaderRole = rbacv1.ClusterRole{
		TypeMeta:   metav1.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRole"},
		ObjectMeta: metav1.ObjectMeta{Name: clusterGuardReaderName(ns)},
		Rules: []rbacv1.PolicyRule{{
			APIGroups:     []string{"admissionregistration.k8s.io"},
			Resources:     []string{"validatingadmissionpolicies", "validatingadmissionpolicybindings"},
			ResourceNames: []string{name},
			Verbs:         []string{"get"},
		}},
	}
	g.ReaderBinding = rbacv1.ClusterRoleBinding{
		TypeMeta:   metav1.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRoleBinding"},
		ObjectMeta: metav1.ObjectMeta{Name: clusterGuardReaderName(ns)},
		Subjects:   []rbacv1.Subject{{Kind: "ServiceAccount", Name: "verifier", Namespace: ns}},
		RoleRef:    rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: clusterGuardReaderName(ns)},
	}

	validations, err := guardValidations(p)
	if err != nil {
		return ClusterGuard{}, err
	}
	fail := admissionregistrationv1.Fail
	equivalent := admissionregistrationv1.Equivalent
	anyScope := admissionregistrationv1.AllScopes
	g.Policy = admissionregistrationv1.ValidatingAdmissionPolicy{
		TypeMeta:   metav1.TypeMeta{APIVersion: "admissionregistration.k8s.io/v1", Kind: "ValidatingAdmissionPolicy"},
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: admissionregistrationv1.ValidatingAdmissionPolicySpec{
			FailurePolicy: &fail,
			MatchConstraints: &admissionregistrationv1.MatchResources{
				NamespaceSelector: &metav1.LabelSelector{},
				ObjectSelector:    &metav1.LabelSelector{},
				MatchPolicy:       &equivalent,
				// Every write the executor makes is matched, so it can
				// change nothing but its targets even if it holds more RBAC
				// than the Role above. Only the review APIs it uses to
				// prove its identity are left out.
				ResourceRules: []admissionregistrationv1.NamedRuleWithOperations{{RuleWithOperations: admissionregistrationv1.RuleWithOperations{
					Operations: []admissionregistrationv1.OperationType{admissionregistrationv1.OperationAll},
					Rule:       admissionregistrationv1.Rule{APIGroups: []string{"*"}, APIVersions: []string{"*"}, Resources: []string{"*/*"}, Scope: &anyScope},
				}}},
				ExcludeResourceRules: []admissionregistrationv1.NamedRuleWithOperations{{RuleWithOperations: admissionregistrationv1.RuleWithOperations{
					Operations: []admissionregistrationv1.OperationType{admissionregistrationv1.Create},
					Rule:       admissionregistrationv1.Rule{APIGroups: []string{"authentication.k8s.io", "authorization.k8s.io"}, APIVersions: []string{"*"}, Resources: []string{"*"}, Scope: &anyScope},
				}}},
			},
			MatchConditions: []admissionregistrationv1.MatchCondition{{Name: "k8g-executor", Expression: "request.userInfo.username == " + celString(executor)}},
			Variables: []admissionregistrationv1.Variable{
				{Name: "o", Expression: "dyn(object)"},
				{Name: "p", Expression: "dyn(oldObject)"},
			},
			Validations: validations,
		},
	}
	g.Binding = admissionregistrationv1.ValidatingAdmissionPolicyBinding{
		TypeMeta:   metav1.TypeMeta{APIVersion: "admissionregistration.k8s.io/v1", Kind: "ValidatingAdmissionPolicyBinding"},
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: admissionregistrationv1.ValidatingAdmissionPolicyBindingSpec{
			PolicyName:        name,
			ValidationActions: []admissionregistrationv1.ValidationAction{admissionregistrationv1.Deny},
		},
	}
	g.Digest = domain.Hash(struct {
		Shape         guardShape
		Role          []rbacv1.PolicyRule
		ReaderRules   []rbacv1.PolicyRule
		Subjects      []rbacv1.Subject
		ReaderSubject []rbacv1.Subject
	}{policyShape(g.Policy, g.Binding), g.Role.Rules, g.ReaderRole.Rules, g.RoleBinding.Subjects, g.ReaderBinding.Subjects})
	for _, meta := range []*metav1.ObjectMeta{&g.Role.ObjectMeta, &g.RoleBinding.ObjectMeta, &g.ReaderRole.ObjectMeta, &g.ReaderBinding.ObjectMeta, &g.Policy.ObjectMeta, &g.Binding.ObjectMeta} {
		meta.Labels = map[string]string{"app.kubernetes.io/part-of": "k8g", "k8g.io/cluster-guard": ns}
		meta.Annotations = map[string]string{ClusterGuardDigestAnnotation: g.Digest}
	}
	return g, nil
}

// YAML renders the guard as one multi-document manifest for kubectl apply.
func (g ClusterGuard) YAML() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString("# K8G cluster guard for the lab namespace " + g.Role.Namespace + ".\n")
	buf.WriteString("# Generated by 'k8g lab-remediate' from the lab policy; a cluster\n")
	buf.WriteString("# administrator applies it once: kubectl apply -f " + ClusterGuardFile + "\n")
	buf.WriteString("# The API server then refuses any change by the executor that the policy\n")
	buf.WriteString("# does not declare, whoever holds the policy, the keys or the token.\n")
	for i, obj := range []any{g.Role, g.RoleBinding, g.ReaderRole, g.ReaderBinding, g.Policy, g.Binding} {
		raw, err := yaml.Marshal(obj)
		if err != nil {
			return nil, err
		}
		if i > 0 {
			buf.WriteString("---\n")
		}
		buf.Write(stripCreationTimestamp(raw))
	}
	return buf.Bytes(), nil
}

// stripCreationTimestamp drops the "creationTimestamp: null" lines that
// marshalling an empty ObjectMeta produces.
func stripCreationTimestamp(raw []byte) []byte {
	lines := strings.SplitAfter(string(raw), "\n")
	var out strings.Builder
	for _, l := range lines {
		if strings.TrimSpace(l) == "creationTimestamp: null" {
			continue
		}
		out.WriteString(l)
	}
	return []byte(out.String())
}

// WriteClusterGuard writes the guard of p to a new private file (0600,
// never overwritten).
func WriteClusterGuard(path string, p Policy) (ClusterGuard, error) {
	g, err := BuildClusterGuard(p)
	if err != nil {
		return ClusterGuard{}, err
	}
	raw, err := g.YAML()
	if err != nil {
		return ClusterGuard{}, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return ClusterGuard{}, err
	}
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	closed := f.Close()
	if err != nil {
		return ClusterGuard{}, err
	}
	return g, closed
}

// ClusterGuardRequired reports whether Execute must find the cluster guard
// before acting. declaration is "on" (always), "off" (never: an explicit
// declaration that the lab does without it) or "" (only when remediation
// reaches a non-loopback API server, remote true).
func ClusterGuardRequired(declaration string, remote bool) (bool, error) {
	switch declaration {
	case "on":
		return true, nil
	case "off":
		return false, nil
	case "":
		return remote, nil
	}
	return false, errors.New(`the cluster guard requirement must be "on" or "off"`)
}

// CheckClusterGuard runs VerifyClusterGuard through c.Verifier when
// c.RequireClusterGuard is set, and does nothing otherwise. Execute calls it
// before consuming the approval nonce; automatic paths call it before
// AutoApprove, so a guard that is not applied yet costs neither a nonce nor
// automatic-remediation budget.
func CheckClusterGuard(ctx context.Context, c Clients, p Policy) error {
	if !c.RequireClusterGuard {
		return nil
	}
	if c.Verifier == nil {
		return errors.New("the cluster guard check needs the verifier client")
	}
	return VerifyClusterGuard(ctx, c.Verifier, p)
}

// ErrClusterGuardMissing is wrapped by VerifyClusterGuard when the
// admission policy or its binding is not in the cluster.
var ErrClusterGuardMissing = errors.New("cluster guard is not applied")

// VerifyClusterGuard checks, through the read-only verifier, that the
// admission policy and binding of p's guard are in the cluster and enforce
// exactly what BuildClusterGuard derives from p. It is a check before
// acting, not the boundary: the API server enforces the guard whether or
// not anyone calls this.
func VerifyClusterGuard(ctx context.Context, verifier kubernetes.Interface, p Policy) error {
	want, err := BuildClusterGuard(p)
	if err != nil {
		return err
	}
	name := want.Policy.Name
	fix := "a cluster administrator must apply the cluster-guard.yaml that 'lab-remediate init' wrote with this policy (kubectl apply -f cluster-guard.yaml)"
	live, err := verifier.AdmissionregistrationV1().ValidatingAdmissionPolicies().Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return guardReadError(err, "ValidatingAdmissionPolicy "+name, fix)
	}
	binding, err := verifier.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return guardReadError(err, "ValidatingAdmissionPolicyBinding "+name, fix)
	}
	if live.Annotations[ClusterGuardDigestAnnotation] != want.Digest || binding.Annotations[ClusterGuardDigestAnnotation] != want.Digest {
		return fmt.Errorf("cluster guard %s was generated for a different policy (digest %s, this policy needs %s): %s", name, shortDigest(live.Annotations[ClusterGuardDigestAnnotation]), shortDigest(want.Digest), fix)
	}
	if domain.Hash(policyShape(*live, *binding)) != domain.Hash(policyShape(want.Policy, want.Binding)) {
		return fmt.Errorf("cluster guard %s carries the right digest but its rules were changed in the cluster: %s", name, fix)
	}
	return nil
}

func guardReadError(err error, what, fix string) error {
	switch {
	case apierrors.IsNotFound(err):
		return fmt.Errorf("%w: %s not found; %s", ErrClusterGuardMissing, what, fix)
	case apierrors.IsForbidden(err):
		return fmt.Errorf("%w: the verifier may not read %s; %s (it also grants that read)", ErrClusterGuardMissing, what, fix)
	}
	return fmt.Errorf("cannot read %s: %w", what, err)
}

func shortDigest(d string) string {
	if d == "" {
		return "none"
	}
	if len(d) > 12 {
		return d[:12]
	}
	return d
}

// guardShape is the enforcing content of an admission policy and its
// binding, with the API server's defaults made explicit, so a live object
// compares equal to the generated one exactly when it enforces the same.
type guardShape struct {
	FailurePolicy     string
	MatchPolicy       string
	SelectorsEmpty    bool
	ResourceRules     []admissionregistrationv1.NamedRuleWithOperations
	ExcludeRules      []admissionregistrationv1.NamedRuleWithOperations
	MatchConditions   []admissionregistrationv1.MatchCondition
	Variables         []admissionregistrationv1.Variable
	Expressions       []string
	ParamKind         bool
	BindingPolicy     string
	BindingActions    []admissionregistrationv1.ValidationAction
	BindingParamRef   bool
	BindingNarrowed   bool
	AuditAnnotations  int
	ValidationsLength int
}

func policyShape(vap admissionregistrationv1.ValidatingAdmissionPolicy, b admissionregistrationv1.ValidatingAdmissionPolicyBinding) guardShape {
	s := guardShape{FailurePolicy: string(admissionregistrationv1.Fail), MatchPolicy: string(admissionregistrationv1.Equivalent), SelectorsEmpty: true}
	spec := vap.Spec
	if spec.FailurePolicy != nil {
		s.FailurePolicy = string(*spec.FailurePolicy)
	}
	if mc := spec.MatchConstraints; mc != nil {
		if mc.MatchPolicy != nil {
			s.MatchPolicy = string(*mc.MatchPolicy)
		}
		s.SelectorsEmpty = emptySelector(mc.NamespaceSelector) && emptySelector(mc.ObjectSelector)
		s.ResourceRules = normalizeRules(mc.ResourceRules)
		s.ExcludeRules = normalizeRules(mc.ExcludeResourceRules)
	}
	s.MatchConditions = spec.MatchConditions
	s.Variables = spec.Variables
	for _, v := range spec.Validations {
		s.Expressions = append(s.Expressions, v.Expression)
	}
	s.ValidationsLength = len(spec.Validations)
	s.ParamKind = spec.ParamKind != nil
	s.AuditAnnotations = len(spec.AuditAnnotations)
	s.BindingPolicy = b.Spec.PolicyName
	s.BindingActions = b.Spec.ValidationActions
	s.BindingParamRef = b.Spec.ParamRef != nil
	if mr := b.Spec.MatchResources; mr != nil {
		s.BindingNarrowed = !emptySelector(mr.NamespaceSelector) || !emptySelector(mr.ObjectSelector) || len(mr.ResourceRules) > 0 || len(mr.ExcludeResourceRules) > 0
	}
	return s
}

func emptySelector(s *metav1.LabelSelector) bool {
	return s == nil || (len(s.MatchLabels) == 0 && len(s.MatchExpressions) == 0)
}

// normalizeRules makes the defaulted rule scope explicit.
func normalizeRules(in []admissionregistrationv1.NamedRuleWithOperations) []admissionregistrationv1.NamedRuleWithOperations {
	out := make([]admissionregistrationv1.NamedRuleWithOperations, 0, len(in))
	for _, r := range in {
		r = *r.DeepCopy()
		if r.Scope == nil {
			all := admissionregistrationv1.AllScopes
			r.Scope = &all
		}
		out = append(out, r)
	}
	return out
}

// apiGroup turns "/apis/apps/v1" into "apps".
func apiGroup(path string) string {
	parts := strings.Split(strings.TrimPrefix(path, "/apis/"), "/")
	return parts[0]
}

// celString quotes s as a CEL string literal. Kubernetes names are DNS
// labels or subdomains, but quote defensively anyway.
func celString(s string) string { return strconv.Quote(s) }

func celList(items []string) string {
	quoted := make([]string, len(items))
	for i, s := range items {
		quoted[i] = celString(s)
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

// sameExcept is a CEL expression true when the maps a and b have the same
// keys and values, ignoring the keys in except. a and b must be dyn.
func sameExcept(a, b string, except ...string) string {
	if len(except) == 0 {
		return "(" + a + " == " + b + ")"
	}
	keys := celList(except)
	return "(" + a + ".all(k, k in " + keys + " || (k in " + b + " && " + a + "[k] == " + b + "[k])) && " + b + ".all(k, k in " + keys + " || k in " + a + "))"
}

// targetMatch is a CEL expression true when the request is for target t.
func targetMatch(t Target) string {
	gr := resourcePaths[t.Kind]
	return "(request.resource.group == " + celString(apiGroup(gr[0])) + " && request.resource.resource == " + celString(gr[1]) + " && request.name == " + celString(t.Name) + ")"
}

// guardValidations returns the admission policy's validations: the first
// confines the executor to updating its targets; then one per target
// allows only the changes of that target's operations.
func guardValidations(p Policy) ([]admissionregistrationv1.Validation, error) {
	targets := append([]Target(nil), p.Targets...)
	sort.Slice(targets, func(i, j int) bool { return targets[i].Kind+"/"+targets[i].Name < targets[j].Kind+"/"+targets[j].Name })
	matches := make([]string, len(targets))
	for i, t := range targets {
		matches[i] = targetMatch(t)
	}
	out := []admissionregistrationv1.Validation{{
		Expression: "has(request.namespace) && request.namespace == " + celString(p.Namespace) + " && request.operation == 'UPDATE' && (!has(request.subResource) || request.subResource == '') && (" + strings.Join(matches, " || ") + ")",
		Message:    guardMessagePrefix + "the executor may only update the targets of its lab policy",
		Reason:     reasonPtr(metav1.StatusReasonForbidden),
	}}
	for i, t := range targets {
		ops := append([]string(nil), t.Operations...)
		sort.Strings(ops)
		allowed := make([]string, 0, len(ops))
		for _, op := range ops {
			e, err := OperationGuardExpression(t, op)
			if err != nil {
				return nil, err
			}
			allowed = append(allowed, e)
		}
		out = append(out, admissionregistrationv1.Validation{
			Expression: "request.operation != 'UPDATE' || !" + matches[i] + " || (" + objectUnchangedOutsideSpec(t.Kind) + " && (" + strings.Join(allowed, " || ") + "))",
			Message:    guardMessagePrefix + t.Kind + "/" + t.Name + " allows only " + strings.Join(ops, ", ") + " within its declared bounds",
			Reason:     reasonPtr(metav1.StatusReasonForbidden),
		})
	}
	return out, nil
}

func reasonPtr(r metav1.StatusReason) *metav1.StatusReason { return &r }

// daemonSetTemplateGeneration is the annotation the API server itself
// bumps on a DaemonSet whose pod template changes.
const daemonSetTemplateGeneration = "deprecated.daemonset.template.generation"

// objectUnchangedOutsideSpec allows no change outside spec except the
// metadata the API server itself maintains on every update.
func objectUnchangedOutsideSpec(kind string) string {
	e := sameExcept("variables.o", "variables.p", "metadata", "spec") + " && "
	if kind != "DaemonSet" {
		return e + sameExcept("variables.o.metadata", "variables.p.metadata", "resourceVersion", "generation", "managedFields")
	}
	return e + sameExcept("variables.o.metadata", "variables.p.metadata", "resourceVersion", "generation", "managedFields", "annotations") + " && " +
		sameExcept("variables.o.metadata.?annotations.orValue({})", "variables.p.metadata.?annotations.orValue({})", daemonSetTemplateGeneration)
}

// containersOnly allows changes only inside the pod template's spec, and
// there only inside containers, keeping their names and order.
var containersOnly = sameExcept("variables.o.spec", "variables.p.spec", "template") + " && " +
	sameExcept("variables.o.spec.template", "variables.p.spec.template", "spec") + " && " +
	sameExcept("variables.o.spec.template.spec", "variables.p.spec.template.spec", "containers") + " && " +
	"variables.o.spec.template.spec.containers.map(c, c.name) == variables.p.spec.template.spec.containers.map(c, c.name)"

// containerFieldOnly allows each container to differ from its old self
// only in the field at path, whose new value bound accepts (a CEL
// expression over v). The field may not be added or removed.
func containerFieldOnly(path []string, bound string) string {
	var conds []string
	newPath, oldPath := "c", "q"
	for i, key := range path {
		if i == len(path)-1 {
			break
		}
		conds = append(conds, sameExcept(newPath, oldPath, key))
		newPath += ".?" + key
		oldPath += ".?" + key
		newPath = "(" + newPath + ".orValue({}))"
		oldPath = "(" + oldPath + ".orValue({}))"
	}
	leaf := path[len(path)-1]
	conds = append(conds, sameExcept(newPath, oldPath, leaf))
	nv, ov := newPath+".?"+leaf, oldPath+".?"+leaf
	value := "((!" + nv + ".hasValue() && !" + ov + ".hasValue()) || (" + nv + ".hasValue() && " + ov + ".hasValue() && (" + nv + ".value() == " + ov + ".value() || " + strings.ReplaceAll(bound, "{v}", nv+".value()") + ")))"
	conds = append(conds, value)
	return "variables.o.spec.template.spec.containers.all(c, variables.p.spec.template.spec.containers.exists(q, q.name == c.name && " + strings.Join(conds, " && ") + "))"
}

// replicasWithin allows only field (an integer in spec) to change, to a
// value within the target's declared bounds.
func replicasWithin(field string, min, max int64) string {
	nv, ov := "variables.o.spec.?"+field, "variables.p.spec.?"+field
	return "(" + sameExcept("variables.o.spec", "variables.p.spec", field) + " && (" + nv + ".orValue(-1) == " + ov + ".orValue(-1) || (" +
		nv + ".hasValue() && " + nv + ".value() >= " + strconv.FormatInt(min, 10) + " && " + nv + ".value() <= " + strconv.FormatInt(max, 10) + ")))"
}

// OperationGuardExpression is the CEL expression, over variables.o (the
// new object) and variables.p (the old one), that is true when the update
// changes the target's spec only the way op does.
func OperationGuardExpression(t Target, op string) (string, error) {
	switch op {
	case "scale":
		if !scalableKinds[t.Kind] {
			break
		}
		return replicasWithin("replicas", t.MinReplicas, t.MaxReplicas), nil
	case "raise-hpa-max":
		if t.Kind != hpaKind {
			break
		}
		return replicasWithin("maxReplicas", t.MinReplicas, t.MaxReplicas), nil
	case "restart":
		if !restartableKinds[t.Kind] {
			break
		}
		meta := "variables.o.spec.template.?metadata.orValue({})"
		oldMeta := "variables.p.spec.template.?metadata.orValue({})"
		ann := "variables.o.spec.template.?metadata.?annotations.orValue({})"
		oldAnn := "variables.p.spec.template.?metadata.?annotations.orValue({})"
		key := celString(restartedAtAnnotation)
		return "(" + sameExcept("variables.o.spec", "variables.p.spec", "template") + " && " +
			sameExcept("variables.o.spec.template", "variables.p.spec.template", "metadata") + " && " +
			sameExcept(meta, oldMeta, "annotations") + " && " +
			sameExcept(ann, oldAnn, restartedAtAnnotation) + " && " +
			"(" + key + " in " + ann + " || !(" + key + " in " + oldAnn + ")))", nil
	case "fix-probe":
		if !restartableKinds[t.Kind] {
			break
		}
		return "(" + containersOnly + " && " + containerFieldOnly([]string{"livenessProbe", "failureThreshold"}, "({v} >= 1 && {v} <= "+strconv.Itoa(guardMaxFailureThreshold)+")") + ")", nil
	case "bump-memory-limit":
		if !restartableKinds[t.Kind] {
			break
		}
		return "(" + containersOnly + " && " + containerFieldOnly([]string{"resources", "limits", "memory"}, quantityBound(guardMaxMemory)) + ")", nil
	case "bump-memory-request":
		if !restartableKinds[t.Kind] {
			break
		}
		return "(" + containersOnly + " && " + containerFieldOnly([]string{"resources", "requests", "memory"}, quantityBound(guardMaxMemory)) + ")", nil
	case "bump-cpu-limit":
		if !restartableKinds[t.Kind] {
			break
		}
		return "(" + containersOnly + " && " + containerFieldOnly([]string{"resources", "limits", "cpu"}, quantityBound(guardMaxCPU)) + ")", nil
	case "bump-cpu-request":
		if !restartableKinds[t.Kind] {
			break
		}
		return "(" + containersOnly + " && " + containerFieldOnly([]string{"resources", "requests", "cpu"}, quantityBound(guardMaxCPU)) + ")", nil
	}
	return "", fmt.Errorf("operation %q has no cluster guard rule for kind %s", op, t.Kind)
}

// quantityBound accepts a positive quantity v no larger than ceiling.
func quantityBound(ceiling string) string {
	return "(quantity(string({v})).isGreaterThan(quantity('0')) && !quantity(string({v})).isGreaterThan(quantity(" + celString(ceiling) + ")))"
}

// guardMessagePrefix starts every message of the guard's validations.
const guardMessagePrefix = "k8g cluster guard: "

// dryRunFailure is the detail of a failed server-side dry-run. When the
// cluster guard refused it, its own message is quoted (it names the
// target and what the guard allows); any other API error stays generic.
func dryRunFailure(err error) string {
	const generic = "server dry-run failed or returned an unexpected change"
	if err == nil {
		return generic
	}
	msg := err.Error()
	i := strings.Index(msg, guardMessagePrefix)
	if i < 0 {
		return generic
	}
	msg = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, msg[i:])
	if len(msg) > 300 {
		msg = msg[:300]
	}
	return "server dry-run refused by the cluster guard (" + msg + "): the policy allows more than the guard applied in the cluster; apply this policy's cluster-guard.yaml if the change is intended"
}
