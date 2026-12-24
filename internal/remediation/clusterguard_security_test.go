package remediation

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"sigs.k8s.io/yaml"
)

func guardPolicy(t *testing.T, targets ...Target) Policy {
	t.Helper()
	p, _, _ := authority(t)
	if len(targets) > 0 {
		p.Targets = targets
	}
	return p
}

func guardTargets() []Target {
	digest := strings.Repeat("b", 64)
	return []Target{
		{Kind: "Deployment", Name: "checkout", TemplateDigest: digest, Operations: []string{"restart", "scale"}, MinReplicas: 1, MaxReplicas: 3},
		{Kind: "StatefulSet", Name: "db", TemplateDigest: digest, Operations: []string{"bump-memory-limit"}},
		{Kind: "DaemonSet", Name: "agent", TemplateDigest: digest, Operations: []string{"restart", "fix-probe"}},
		{Kind: "HorizontalPodAutoscaler", Name: "web", TemplateDigest: digest, Operations: []string{"raise-hpa-max"}, MinReplicas: 2, MaxReplicas: 6},
	}
}

func TestClusterGuardRoleOnlyPatchesTheNamedTargets(t *testing.T) {
	g, err := BuildClusterGuard(guardPolicy(t, guardTargets()...))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{"apps/daemonsets": {"agent"}, "apps/deployments": {"checkout"}, "apps/statefulsets": {"db"}, "autoscaling/horizontalpodautoscalers": {"web"}}
	if len(g.Role.Rules) != len(want) {
		t.Fatalf("rules: %+v", g.Role.Rules)
	}
	for _, r := range g.Role.Rules {
		key := r.APIGroups[0] + "/" + r.Resources[0]
		if !reflect.DeepEqual(r.Verbs, []string{"patch"}) || !reflect.DeepEqual(r.ResourceNames, want[key]) || len(r.APIGroups) != 1 || len(r.Resources) != 1 {
			t.Fatalf("rule %s grants more than patch on its named targets: %+v", key, r)
		}
	}
	if g.Role.Namespace != testNamespace || g.RoleBinding.Subjects[0].Name != "executor" || g.RoleBinding.Subjects[0].Namespace != testNamespace {
		t.Fatalf("role binding is not for the lab executor: %+v", g.RoleBinding)
	}
	reader := g.ReaderRole.Rules
	if len(reader) != 1 || !reflect.DeepEqual(reader[0].Verbs, []string{"get"}) || !reflect.DeepEqual(reader[0].ResourceNames, []string{ClusterGuardName(testNamespace)}) {
		t.Fatalf("verifier may read more than the guard: %+v", reader)
	}
	if g.ReaderBinding.Subjects[0].Name != "verifier" {
		t.Fatalf("reader bound to %+v", g.ReaderBinding.Subjects)
	}
}

func TestClusterGuardMatchesTheExecutorAndFailsClosed(t *testing.T) {
	g, err := BuildClusterGuard(guardPolicy(t, guardTargets()...))
	if err != nil {
		t.Fatal(err)
	}
	spec := g.Policy.Spec
	if spec.FailurePolicy == nil || *spec.FailurePolicy != admissionregistrationv1.Fail {
		t.Fatal("the guard must fail closed")
	}
	if len(spec.MatchConditions) != 1 || spec.MatchConditions[0].Expression != `request.userInfo.username == "system:serviceaccount:`+testNamespace+`:executor"` {
		t.Fatalf("match condition: %+v", spec.MatchConditions)
	}
	rule := spec.MatchConstraints.ResourceRules[0]
	if !reflect.DeepEqual(rule.Resources, []string{"*/*"}) || rule.Operations[0] != admissionregistrationv1.OperationAll {
		t.Fatalf("the guard must see every write of the executor: %+v", rule)
	}
	if !reflect.DeepEqual(g.Binding.Spec.ValidationActions, []admissionregistrationv1.ValidationAction{admissionregistrationv1.Deny}) || g.Binding.Spec.PolicyName != g.Policy.Name || g.Binding.Spec.MatchResources != nil {
		t.Fatalf("binding must deny, unnarrowed: %+v", g.Binding.Spec)
	}
	if len(spec.Validations) != 1+len(guardTargets()) {
		t.Fatalf("want one validation for membership and one per target, got %d", len(spec.Validations))
	}
	first := spec.Validations[0].Expression
	if !strings.Contains(first, `request.namespace == "`+testNamespace+`"`) || !strings.Contains(first, "request.operation == 'UPDATE'") || !strings.Contains(first, "request.subResource == ''") {
		t.Fatalf("membership validation: %s", first)
	}
	for _, v := range spec.Validations {
		if !strings.HasPrefix(v.Message, guardMessagePrefix) {
			t.Fatalf("message %q does not identify the guard", v.Message)
		}
	}
}

func TestClusterGuardDependsOnlyOnWhatThePolicyAllows(t *testing.T) {
	a := guardPolicy(t, guardTargets()...)
	reversed := guardTargets()
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	b := guardPolicy(t, reversed...)
	b.Cluster = strings.Repeat("c", 64)
	ga, err := BuildClusterGuard(a)
	if err != nil {
		t.Fatal(err)
	}
	gb, err := BuildClusterGuard(b)
	if err != nil {
		t.Fatal(err)
	}
	ya, _ := ga.YAML()
	yb, _ := gb.YAML()
	if ga.Digest != gb.Digest || string(ya) != string(yb) {
		t.Fatal("target order, keys or cluster changed the guard")
	}
}

func TestClusterGuardDigestChangesWhenThePolicyWidens(t *testing.T) {
	base, err := BuildClusterGuard(guardPolicy(t, guardTargets()...))
	if err != nil {
		t.Fatal(err)
	}
	widen := map[string]func([]Target) []Target{
		"operation added": func(ts []Target) []Target { ts[1].Operations = append(ts[1].Operations, "restart"); return ts },
		"maximum raised":  func(ts []Target) []Target { ts[0].MaxReplicas = 4; return ts },
		"minimum lowered": func(ts []Target) []Target { ts[3].MinReplicas = 1; return ts },
		"target added": func(ts []Target) []Target {
			return append(ts, Target{Kind: "Deployment", Name: "other", TemplateDigest: strings.Repeat("b", 64), Operations: []string{"restart"}})
		},
		"target renamed": func(ts []Target) []Target { ts[0].Name = "checkout2"; return ts },
	}
	for name, change := range widen {
		t.Run(name, func(t *testing.T) {
			g, err := BuildClusterGuard(guardPolicy(t, change(guardTargets())...))
			if err != nil {
				t.Fatal(err)
			}
			if g.Digest == base.Digest {
				t.Fatal("a wider policy produced the same guard digest")
			}
		})
	}
}

func TestEveryOperationHasAGuardRuleOnlyForItsKinds(t *testing.T) {
	digest := strings.Repeat("b", 64)
	for op := range validOperations {
		for _, kind := range []string{"Deployment", "StatefulSet", "DaemonSet", "HorizontalPodAutoscaler"} {
			target := Target{Kind: kind, Name: "x", TemplateDigest: digest, Operations: []string{op}, MinReplicas: 1, MaxReplicas: 2}
			valid := target.validate() == nil
			if !valid {
				target.MinReplicas, target.MaxReplicas = 0, 0
				valid = target.validate() == nil
			}
			expr, err := OperationGuardExpression(target, op)
			if valid && (err != nil || expr == "") {
				t.Fatalf("%s on %s is a valid policy operation without a guard rule: %v", op, kind, err)
			}
			if !valid && err == nil {
				t.Fatalf("%s on %s is not a valid operation but got a guard rule", op, kind)
			}
		}
	}
}

func TestGuardRulesCarryTheDeclaredBounds(t *testing.T) {
	targets := guardTargets()
	scale, _ := OperationGuardExpression(targets[0], "scale")
	if !strings.Contains(scale, ">= 1") || !strings.Contains(scale, "<= 3") || !strings.Contains(scale, `"replicas"`) {
		t.Fatalf("scale rule: %s", scale)
	}
	hpa, _ := OperationGuardExpression(targets[3], "raise-hpa-max")
	if !strings.Contains(hpa, ">= 2") || !strings.Contains(hpa, "<= 6") || !strings.Contains(hpa, `"maxReplicas"`) {
		t.Fatalf("raise-hpa-max rule: %s", hpa)
	}
	memory, _ := OperationGuardExpression(targets[1], "bump-memory-limit")
	if !strings.Contains(memory, `quantity("4Gi")`) || strings.Contains(memory, "{v}") {
		t.Fatalf("memory rule: %s", memory)
	}
	probe, _ := OperationGuardExpression(targets[2], "fix-probe")
	if !strings.Contains(probe, "<= 10") || strings.Contains(probe, "{v}") {
		t.Fatalf("probe rule: %s", probe)
	}
	restart, _ := OperationGuardExpression(targets[2], "restart")
	if !strings.Contains(restart, `"kubectl.kubernetes.io/restartedAt"`) {
		t.Fatalf("restart rule: %s", restart)
	}
	g, _ := BuildClusterGuard(guardPolicy(t, targets...))
	for _, v := range g.Policy.Spec.Validations[1:] {
		if strings.Contains(v.Expression, `"agent"`) && !strings.Contains(v.Expression, daemonSetTemplateGeneration) {
			t.Fatal("DaemonSet rule must tolerate the API server's template generation annotation")
		}
	}
}

func TestCELStringQuotesItsInput(t *testing.T) {
	if got := celString(`a"b\c`); got != `"a\"b\\c"` {
		t.Fatalf("celString = %s", got)
	}
}

func TestClusterGuardManifestHasEveryObject(t *testing.T) {
	g, err := BuildClusterGuard(guardPolicy(t, guardTargets()...))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := g.YAML()
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, doc := range strings.Split(string(raw), "\n---\n") {
		var meta struct {
			Kind     string `json:"kind"`
			Metadata struct {
				Annotations map[string]string `json:"annotations"`
			} `json:"metadata"`
		}
		if err := yaml.Unmarshal([]byte(doc), &meta); err != nil {
			t.Fatal(err)
		}
		if meta.Metadata.Annotations[ClusterGuardDigestAnnotation] != g.Digest {
			t.Fatalf("%s lacks the guard digest", meta.Kind)
		}
		kinds = append(kinds, meta.Kind)
	}
	want := []string{"Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding", "ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"}
	if !reflect.DeepEqual(kinds, want) {
		t.Fatalf("manifest kinds %v, want %v", kinds, want)
	}
	if strings.Contains(string(raw), "creationTimestamp") {
		t.Fatal("manifest carries creationTimestamp")
	}
}

func TestWriteClusterGuardIsPrivateAndNeverOverwrites(t *testing.T) {
	p := guardPolicy(t)
	path := filepath.Join(t.TempDir(), ClusterGuardFile)
	if _, err := WriteClusterGuard(path, p); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, %v", st.Mode(), err)
	}
	if _, err := WriteClusterGuard(path, p); err == nil {
		t.Fatal("an existing file was overwritten")
	}
}

func TestClusterGuardRequirementDeclarations(t *testing.T) {
	cases := []struct {
		declaration string
		remote      bool
		want        bool
		wantErr     bool
	}{
		{"", false, false, false},
		{"", true, true, false},
		{"on", false, true, false},
		{"off", true, false, false},
		{"sometimes", true, false, true},
	}
	for _, c := range cases {
		got, err := ClusterGuardRequired(c.declaration, c.remote)
		if got != c.want || (err != nil) != c.wantErr {
			t.Fatalf("ClusterGuardRequired(%q, %v) = %v, %v", c.declaration, c.remote, got, err)
		}
	}
}

// appliedGuard returns the guard's policy and binding as an API server
// returns them: with its defaults filled in.
func appliedGuard(t *testing.T, g ClusterGuard) (*admissionregistrationv1.ValidatingAdmissionPolicy, *admissionregistrationv1.ValidatingAdmissionPolicyBinding) {
	t.Helper()
	vap := g.Policy.DeepCopy()
	vap.Generation = 1
	vap.Spec.MatchConstraints.ResourceRules[0].Scope = nil
	b := g.Binding.DeepCopy()
	equivalent := admissionregistrationv1.Equivalent
	b.Spec.MatchResources = &admissionregistrationv1.MatchResources{NamespaceSelector: &metav1.LabelSelector{}, ObjectSelector: &metav1.LabelSelector{}, MatchPolicy: &equivalent}
	return vap, b
}

func TestVerifyClusterGuard(t *testing.T) {
	p := guardPolicy(t, guardTargets()...)
	g, err := BuildClusterGuard(p)
	if err != nil {
		t.Fatal(err)
	}
	widened := guardTargets()
	widened[1].Operations = append(widened[1].Operations, "restart")
	other, err := BuildClusterGuard(guardPolicy(t, widened...))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		objects func() []runtime.Object
		wantErr string
	}{
		{name: "applied", objects: func() []runtime.Object { v, b := appliedGuard(t, g); return []runtime.Object{v, b} }},
		{name: "missing", objects: func() []runtime.Object { return nil }, wantErr: "not found"},
		{name: "binding missing", objects: func() []runtime.Object { v, _ := appliedGuard(t, g); return []runtime.Object{v} }, wantErr: "ValidatingAdmissionPolicyBinding"},
		{name: "guard of another policy", objects: func() []runtime.Object { v, b := appliedGuard(t, other); return []runtime.Object{v, b} }, wantErr: "different policy"},
		{name: "validation edited", objects: func() []runtime.Object {
			v, b := appliedGuard(t, g)
			v.Spec.Validations[1].Expression = "true"
			return []runtime.Object{v, b}
		}, wantErr: "changed in the cluster"},
		{name: "validation removed", objects: func() []runtime.Object {
			v, b := appliedGuard(t, g)
			v.Spec.Validations = v.Spec.Validations[:1]
			return []runtime.Object{v, b}
		}, wantErr: "changed in the cluster"},
		{name: "fails open", objects: func() []runtime.Object {
			v, b := appliedGuard(t, g)
			ignore := admissionregistrationv1.Ignore
			v.Spec.FailurePolicy = &ignore
			return []runtime.Object{v, b}
		}, wantErr: "changed in the cluster"},
		{name: "match condition edited", objects: func() []runtime.Object {
			v, b := appliedGuard(t, g)
			v.Spec.MatchConditions[0].Expression = "false"
			return []runtime.Object{v, b}
		}, wantErr: "changed in the cluster"},
		{name: "binding audits only", objects: func() []runtime.Object {
			v, b := appliedGuard(t, g)
			b.Spec.ValidationActions = []admissionregistrationv1.ValidationAction{admissionregistrationv1.Audit}
			return []runtime.Object{v, b}
		}, wantErr: "changed in the cluster"},
		{name: "binding narrowed to another namespace", objects: func() []runtime.Object {
			v, b := appliedGuard(t, g)
			b.Spec.MatchResources.NamespaceSelector = &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "elsewhere"}}
			return []runtime.Object{v, b}
		}, wantErr: "changed in the cluster"},
		{name: "objects narrowed by label", objects: func() []runtime.Object {
			v, b := appliedGuard(t, g)
			v.Spec.MatchConstraints.ObjectSelector = &metav1.LabelSelector{MatchLabels: map[string]string{"guarded": "yes"}}
			return []runtime.Object{v, b}
		}, wantErr: "changed in the cluster"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := VerifyClusterGuard(context.Background(), fake.NewSimpleClientset(c.objects()...), p)
			if c.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.wantErr) || !strings.Contains(err.Error(), "kubectl apply -f cluster-guard.yaml") {
				t.Fatalf("want error containing %q and the fix, got %v", c.wantErr, err)
			}
		})
	}
}

func TestVerifyClusterGuardNamesTheFixWhenTheVerifierCannotReadIt(t *testing.T) {
	p := guardPolicy(t)
	client := fake.NewSimpleClientset()
	client.PrependReactor("get", "validatingadmissionpolicies", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "admissionregistration.k8s.io", Resource: "validatingadmissionpolicies"}, ClusterGuardName(testNamespace), errors.New("denied"))
	})
	err := VerifyClusterGuard(context.Background(), client, p)
	if !errors.Is(err, ErrClusterGuardMissing) || !strings.Contains(err.Error(), "may not read") {
		t.Fatalf("got %v", err)
	}
}

func TestTransportLetsTheVerifierReadOnlyItsOwnClusterGuard(t *testing.T) {
	host := "127.0.0.1:6443"
	scope := TargetScope{Namespace: testNamespace}
	base := "https://" + host
	name := ClusterGuardName(testNamespace)
	allowed := []string{vapPath + name, vapBindingPath + name}
	denied := []string{vapPath + ClusterGuardName("other"), vapBindingPath + ClusterGuardName("other"), vapPath, vapPath + name + "?watch=true", vapBindingPath + name + "/status"}
	for _, path := range allowed {
		g := &guard{next: fakeNext(t, []byte("{}"), 2), host: host, scope: scope}
		if _, err := g.RoundTrip(newRequest(t, http.MethodGet, base+path, nil)); err != nil {
			t.Fatalf("verifier GET %s refused: %v", path, err)
		}
		ge := &guard{next: fakeNext(t, []byte("{}"), 2), host: host, executor: true, scope: scope}
		if _, err := ge.RoundTrip(newRequest(t, http.MethodGet, base+path, nil)); err == nil {
			t.Fatalf("executor GET %s accepted", path)
		}
	}
	for _, path := range denied {
		g := &guard{next: fakeNext(t, []byte("{}"), 2), host: host, scope: scope}
		if _, err := g.RoundTrip(newRequest(t, http.MethodGet, base+path, nil)); err == nil {
			t.Fatalf("verifier GET %s accepted", path)
		}
	}
}

func TestDryRunFailureQuotesOnlyTheGuardMessage(t *testing.T) {
	if got := dryRunFailure(errors.New("Internal error: token abc123 rejected")); strings.Contains(got, "abc123") {
		t.Fatalf("an arbitrary API error leaked: %s", got)
	}
	got := dryRunFailure(errors.New(`deployments.apps "x" is forbidden: ValidatingAdmissionPolicy 'g' with binding 'g' denied request: k8g cluster guard: Deployment/x allows only restart` + "\x1b[2J\n" + strings.Repeat("y", 500)))
	if !strings.Contains(got, "k8g cluster guard: Deployment/x allows only restart") || strings.ContainsAny(got, "\x1b\n") || len(got) > 500 {
		t.Fatalf("guard refusal not quoted safely: %q", got)
	}
}

func TestExecuteChecksTheClusterGuardBeforeAnyWrite(t *testing.T) {
	for _, applied := range []bool{false, true} {
		name := map[bool]string{false: "missing guard refuses", true: "applied guard proceeds"}[applied]
		t.Run(name, func(t *testing.T) {
			p, key, state := authority(t)
			d := deploymentFixture(t)
			p.Targets[0].TemplateDigest = domain.Hash(d.Spec.Template)
			plan := draftProbeFix(t, p)
			approval, err := Sign(plan, p, key, plan.ID, time.Now().UTC())
			if err != nil {
				t.Fatal(err)
			}
			objects := append([]runtime.Object{d}, labNamespaceAndNode()...)
			if applied {
				g, err := BuildClusterGuard(p)
				if err != nil {
					t.Fatal(err)
				}
				v, b := appliedGuard(t, g)
				objects = append(objects, v, b)
			}
			verifier := fake.NewSimpleClientset(objects...)
			executor := fake.NewSimpleClientset()
			identity(executor, executorIdentity(testNamespace))
			identity(verifier, verifierIdentity(testNamespace))
			var writes atomic.Int32
			executor.PrependReactor("patch", "deployments", func(action ktesting.Action) (bool, runtime.Object, error) {
				writes.Add(1)
				options := action.(interface{ GetPatchOptions() metav1.PatchOptions }).GetPatchOptions()
				after := d.DeepCopy()
				after.Spec.Template.Spec.Containers[0].LivenessProbe.FailureThreshold = 5
				after.Generation, after.ResourceVersion = 2, "2"
				if len(options.DryRun) == 0 {
					after.Status = appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1}
					if err := verifier.Tracker().Update(appsv1.SchemeGroupVersion.WithResource("deployments"), after.DeepCopy(), testNamespace); err != nil {
						t.Fatal(err)
					}
				}
				return true, after, nil
			})
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			clients := Clients{Executor: executor, Verifier: verifier, Cluster: p.Cluster, RequireClusterGuard: true}
			result, err := Execute(ctx, plan, p, approval, clients, state, func() (Policy, error) { return p, nil }, false)
			if !applied {
				if err == nil || result.Status != "denied" || result.Stage != "cluster-guard" || result.ClusterGuardVerified || writes.Load() != 0 {
					t.Fatalf("missing guard: status %s stage %s writes %d err %v", result.Status, result.Stage, writes.Load(), err)
				}
				return
			}
			if err != nil || result.Status != "verified" || !result.ClusterGuardVerified {
				t.Fatalf("applied guard: %+v %v", result, err)
			}
		})
	}
}

func TestAMissingClusterGuardLeavesTheApprovalUsable(t *testing.T) {
	p, key, state := authority(t)
	d := deploymentFixture(t)
	p.Targets[0].TemplateDigest = domain.Hash(d.Spec.Template)
	plan := draftProbeFix(t, p)
	approval, err := Sign(plan, p, key, plan.ID, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	verifier := fake.NewSimpleClientset(append([]runtime.Object{d}, labNamespaceAndNode()...)...)
	executor := fake.NewSimpleClientset()
	identity(executor, executorIdentity(testNamespace))
	identity(verifier, verifierIdentity(testNamespace))
	var writes atomic.Int32
	executor.PrependReactor("patch", "deployments", func(action ktesting.Action) (bool, runtime.Object, error) {
		writes.Add(1)
		options := action.(interface{ GetPatchOptions() metav1.PatchOptions }).GetPatchOptions()
		after := d.DeepCopy()
		after.Spec.Template.Spec.Containers[0].LivenessProbe.FailureThreshold = 5
		after.Generation, after.ResourceVersion = 2, "2"
		if len(options.DryRun) == 0 {
			after.Status = appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1}
			if err := verifier.Tracker().Update(appsv1.SchemeGroupVersion.WithResource("deployments"), after.DeepCopy(), testNamespace); err != nil {
				t.Fatal(err)
			}
		}
		return true, after, nil
	})
	clients := Clients{Executor: executor, Verifier: verifier, Cluster: p.Cluster, RequireClusterGuard: true}
	reload := func() (Policy, error) { return p, nil }
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	result, err := Execute(ctx, plan, p, approval, clients, state, reload, false)
	if err == nil || result.Status != "denied" || result.Stage != "cluster-guard" || writes.Load() != 0 {
		t.Fatalf("missing guard: status %s stage %s writes %d err %v", result.Status, result.Stage, writes.Load(), err)
	}
	// The administrator applies the guard; the same approval now runs.
	g, err := BuildClusterGuard(p)
	if err != nil {
		t.Fatal(err)
	}
	v, b := appliedGuard(t, g)
	if err := verifier.Tracker().Add(v); err != nil {
		t.Fatal(err)
	}
	if err := verifier.Tracker().Add(b); err != nil {
		t.Fatal(err)
	}
	result, err = Execute(ctx, plan, p, approval, clients, state, reload, false)
	if err != nil || result.Status != "verified" || !result.ClusterGuardVerified {
		t.Fatalf("the approval must still be usable after a cluster-guard denial: status %s stage %s err %v", result.Status, result.Stage, err)
	}
	// Once it ran, the nonce is spent.
	if result, err = Execute(ctx, plan, p, approval, clients, state, reload, false); err == nil || result.Stage != "nonce" {
		t.Fatalf("a used approval must not run twice: stage %s err %v", result.Stage, err)
	}
}

func TestCheckClusterGuardIsOffUnlessRequired(t *testing.T) {
	p, _, _ := authority(t)
	if err := CheckClusterGuard(context.Background(), Clients{}, p); err != nil {
		t.Fatalf("an unrequired guard must not be checked: %v", err)
	}
	if err := CheckClusterGuard(context.Background(), Clients{RequireClusterGuard: true}, p); err == nil {
		t.Fatal("a required guard without a verifier must be refused")
	}
	err := CheckClusterGuard(context.Background(), Clients{RequireClusterGuard: true, Verifier: fake.NewSimpleClientset()}, p)
	if !errors.Is(err, ErrClusterGuardMissing) {
		t.Fatalf("a required guard that is not applied must be reported missing, got %v", err)
	}
}
