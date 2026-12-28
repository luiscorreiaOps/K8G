package guardianwebhook

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	admissionv1 "k8s.io/api/admission/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

func writePolicy(t *testing.T, dir, content string) string {
	t.Helper()
	path := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadPolicyValidMinimal(t *testing.T) {
	path := writePolicy(t, t.TempDir(), `
version: "test-1"
rules:
  - name: deny-all-secrets-delete
    apiGroups: [""]
    resources: ["secrets"]
    operations: ["DELETE"]
    reason: "secrets may not be deleted"
`)
	p, err := LoadPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	if p.Version != "test-1" || len(p.Rules) != 1 {
		t.Fatalf("unexpected policy: %+v", p)
	}
}

// TestLoadPolicyFollowsASymlinkChainToARegularFile: kubelet mounts
// ConfigMap keys as a two-level symlink chain, so rejecting symlinks would
// mean a chart-deployed policy never loads.
func TestLoadPolicyFollowsASymlinkChainToARegularFile(t *testing.T) {
	dir := t.TempDir()
	real := writePolicy(t, dir, `
version: "via-symlink"
rules:
  - name: deny-all-secrets-delete
    apiGroups: [""]
    resources: ["secrets"]
    operations: ["DELETE"]
    reason: "secrets may not be deleted"
`)
	// Mirror kubelet's chain: link1 -> dataDir/real-file, link2 -> link1.
	dataDir := filepath.Join(dir, "..data")
	if err := os.Mkdir(dataDir, 0700); err != nil {
		t.Fatal(err)
	}
	inner := filepath.Join(dataDir, "policy.yaml")
	if err := os.Rename(real, inner); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "policy.yaml")
	if err := os.Symlink(inner, link); err != nil {
		t.Fatal(err)
	}
	p, err := LoadPolicy(link)
	if err != nil {
		t.Fatalf("expected a symlink chain resolving to a real regular file to load, got %v", err)
	}
	if p.Version != "via-symlink" || len(p.Rules) != 1 {
		t.Fatalf("unexpected policy: %+v", p)
	}
}

func TestLoadPolicyRejectsADirectory(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadPolicy(dir); err == nil {
		t.Fatal("expected a directory to be rejected")
	}
}

func TestLoadPolicyRejectsABrokenSymlink(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "broken.yaml")
	if err := os.Symlink(filepath.Join(dir, "does-not-exist"), link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPolicy(link); err == nil {
		t.Fatal("expected a broken symlink to be rejected")
	}
}

func TestLoadPolicyRejectsUnknownFields(t *testing.T) {
	path := writePolicy(t, t.TempDir(), "rules: []\nnotAField: true\n")
	if _, err := LoadPolicy(path); err == nil {
		t.Fatal("expected strict decoding to reject an unknown top-level field")
	}
}

func TestLoadPolicyRejectsMissingFile(t *testing.T) {
	if _, err := LoadPolicy(filepath.Join(t.TempDir(), "does-not-exist.yaml")); err == nil {
		t.Fatal("expected a missing file to error")
	}
}

func TestValidatePolicyCatchesEveryProblem(t *testing.T) {
	p := Policy{Rules: []Rule{
		{Name: "", Resources: nil, Operations: nil, Reason: ""},
		{Name: "bad-op", Resources: []string{"pods"}, Operations: []string{"BOGUS"}, Reason: "x"},
		{Name: "dup", Resources: []string{"pods"}, Operations: []string{"DELETE"}, Reason: "x"},
		{Name: "dup", Resources: []string{"pods"}, Operations: []string{"DELETE"}, Reason: "x"},
	}}
	problems := ValidatePolicy(p)
	if len(problems) == 0 {
		t.Fatal("expected problems to be reported")
	}
	joined := ""
	for _, pr := range problems {
		joined += pr + "\n"
	}
	for _, want := range []string{"name is required", "resources must not be empty", "operations must not be empty", "invalid operation", "reason is required", "duplicate rule name"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected problems to mention %q, got:\n%s", want, joined)
		}
	}
}

func TestEvaluatePolicyWildcardsAndFirstMatchWins(t *testing.T) {
	p := Policy{Rules: []Rule{
		{Name: "specific", APIGroups: []string{""}, Resources: []string{"pods"}, Operations: []string{"DELETE"}, Namespaces: []string{"prod"}, Reason: "specific wins"},
		{Name: "catch-all", APIGroups: []string{"*"}, Resources: []string{"*"}, Operations: []string{"*"}, Reason: "catch all"},
	}}
	req := &admissionv1.AdmissionRequest{Operation: admissionv1.Delete, Namespace: "prod", Resource: metav1.GroupVersionResource{Resource: "pods"}}
	resp := EvaluatePolicy(req, p)
	if resp.Allowed || resp.Result.Message != "specific wins" {
		t.Fatalf("expected the first matching rule to win, got %+v", resp)
	}
	req2 := &admissionv1.AdmissionRequest{Operation: admissionv1.Create, Namespace: "anything", Resource: metav1.GroupVersionResource{Resource: "configmaps"}}
	resp2 := EvaluatePolicy(req2, p)
	if resp2.Allowed || resp2.Result.Message != "catch all" {
		t.Fatalf("expected the wildcard catch-all rule to match, got %+v", resp2)
	}
}

func TestEvaluatePolicyEmptyRulesAllowsEverything(t *testing.T) {
	req := &admissionv1.AdmissionRequest{Operation: admissionv1.Delete, Resource: metav1.GroupVersionResource{Resource: "namespaces"}}
	resp := EvaluatePolicy(req, Policy{})
	if !resp.Allowed {
		t.Fatalf("expected an empty rule set to allow everything, got %+v", resp)
	}
}

// TestEvaluatePolicyMatchesOnSubresource: a rule requiring a subresource
// must not match a request on the main resource.
func TestEvaluatePolicyMatchesOnSubresource(t *testing.T) {
	p := Policy{Rules: []Rule{
		{Name: "deny-scale", APIGroups: []string{"apps"}, Resources: []string{"deployments"}, Operations: []string{"UPDATE"}, Subresources: []string{"scale"}, Reason: "scaling is denied"},
	}}
	scaleReq := &admissionv1.AdmissionRequest{Operation: admissionv1.Update, Resource: metav1.GroupVersionResource{Group: "apps", Resource: "deployments"}, SubResource: "scale"}
	if resp := EvaluatePolicy(scaleReq, p); resp.Allowed {
		t.Fatal("expected the scale subresource request to be denied")
	}
	mainReq := &admissionv1.AdmissionRequest{Operation: admissionv1.Update, Resource: metav1.GroupVersionResource{Group: "apps", Resource: "deployments"}}
	if resp := EvaluatePolicy(mainReq, p); !resp.Allowed {
		t.Fatal("expected an ordinary (non-subresource) update NOT to match a rule scoped to the scale subresource")
	}
}

// TestEvaluatePolicyMatchesOnUserAndGroup: Users matches Username exactly;
// Groups matches if any of the requester's groups is listed.
func TestEvaluatePolicyMatchesOnUserAndGroup(t *testing.T) {
	p := Policy{Rules: []Rule{
		{Name: "deny-for-group", APIGroups: []string{""}, Resources: []string{"secrets"}, Operations: []string{"DELETE"}, Groups: []string{"system:masters"}, Reason: "only masters may delete secrets"},
	}}
	masterReq := &admissionv1.AdmissionRequest{Operation: admissionv1.Delete, Resource: metav1.GroupVersionResource{Resource: "secrets"}, UserInfo: authenticationv1.UserInfo{Username: "alice", Groups: []string{"developers", "system:masters"}}}
	if resp := EvaluatePolicy(masterReq, p); resp.Allowed {
		t.Fatal("expected a requester who IS in system:masters (among other groups) to match")
	}
	otherReq := &admissionv1.AdmissionRequest{Operation: admissionv1.Delete, Resource: metav1.GroupVersionResource{Resource: "secrets"}, UserInfo: authenticationv1.UserInfo{Username: "bob", Groups: []string{"developers"}}}
	if resp := EvaluatePolicy(otherReq, p); !resp.Allowed {
		t.Fatal("expected a requester who is NOT in system:masters to be allowed (rule does not match)")
	}

	userScoped := Policy{Rules: []Rule{
		{Name: "deny-for-user", APIGroups: []string{""}, Resources: []string{"secrets"}, Operations: []string{"DELETE"}, Users: []string{"carol"}, Reason: "carol may not delete secrets"},
	}}
	carolReq := &admissionv1.AdmissionRequest{Operation: admissionv1.Delete, Resource: metav1.GroupVersionResource{Resource: "secrets"}, UserInfo: authenticationv1.UserInfo{Username: "carol"}}
	if resp := EvaluatePolicy(carolReq, userScoped); resp.Allowed {
		t.Fatal("expected an exact Username match to deny")
	}
	daveReq := &admissionv1.AdmissionRequest{Operation: admissionv1.Delete, Resource: metav1.GroupVersionResource{Resource: "secrets"}, UserInfo: authenticationv1.UserInfo{Username: "dave"}}
	if resp := EvaluatePolicy(daveReq, userScoped); !resp.Allowed {
		t.Fatal("expected a different Username not to match")
	}
}

func updateReq(gvr metav1.GroupVersionResource, oldJSON, newJSON string) *admissionv1.AdmissionRequest {
	return &admissionv1.AdmissionRequest{
		Operation: admissionv1.Update,
		Resource:  gvr,
		OldObject: runtime.RawExtension{Raw: []byte(oldJSON)},
		Object:    runtime.RawExtension{Raw: []byte(newJSON)},
	}
}

// TestEvaluatePolicyScaleToZeroDiffPredicate: other replica changes and a
// CREATE with zero replicas (nothing to diff) must be allowed.
func TestEvaluatePolicyScaleToZeroDiffPredicate(t *testing.T) {
	p := Policy{Rules: []Rule{
		{Name: "review-scale-to-zero", APIGroups: []string{"apps"}, Resources: []string{"deployments"}, Operations: []string{"UPDATE"}, DiffPredicates: []string{"scale-to-zero"}, Reason: "scaling to zero requires review"},
	}}
	gvr := metav1.GroupVersionResource{Group: "apps", Resource: "deployments"}

	toZero := updateReq(gvr, `{"spec":{"replicas":3}}`, `{"spec":{"replicas":0}}`)
	if resp := EvaluatePolicy(toZero, p); resp.Allowed {
		t.Fatal("expected a 3->0 replica update to be denied")
	}

	unrelated := updateReq(gvr, `{"spec":{"replicas":3}}`, `{"spec":{"replicas":5}}`)
	if resp := EvaluatePolicy(unrelated, p); !resp.Allowed {
		t.Fatal("expected a 3->5 replica update NOT to match a scale-to-zero rule")
	}

	create := &admissionv1.AdmissionRequest{Operation: admissionv1.Create, Resource: gvr, Object: runtime.RawExtension{Raw: []byte(`{"spec":{"replicas":0}}`)}}
	if resp := EvaluatePolicy(create, p); !resp.Allowed {
		t.Fatal("expected a CREATE (no old object to diff) NOT to match a DiffPredicates rule")
	}
}

// TestEvaluatePolicyRBACAndSecretAndNetworkPolicyAndPVCDiffPredicates: each
// predicate fires on its change and allows a metadata-only update.
func TestEvaluatePolicyRBACAndSecretAndNetworkPolicyAndPVCDiffPredicates(t *testing.T) {
	cases := []struct {
		name          string
		predicate     string
		gvr           metav1.GroupVersionResource
		oldJSON       string
		riskyNewJSON  string
		benignNewJSON string
	}{
		{
			name:          "rbac-changed",
			predicate:     "rbac-changed",
			gvr:           metav1.GroupVersionResource{Group: "rbac.authorization.k8s.io", Resource: "roles"},
			oldJSON:       `{"metadata":{"labels":{"a":"1"}},"rules":[{"apiGroups":[""],"resources":["pods"],"verbs":["get"]}]}`,
			riskyNewJSON:  `{"metadata":{"labels":{"a":"1"}},"rules":[{"apiGroups":[""],"resources":["secrets"],"verbs":["get","list"]}]}`,
			benignNewJSON: `{"metadata":{"labels":{"a":"2"}},"rules":[{"apiGroups":[""],"resources":["pods"],"verbs":["get"]}]}`,
		},
		{
			name:          "rbac-changed: subjects added to a binding that had none",
			predicate:     "rbac-changed",
			gvr:           metav1.GroupVersionResource{Group: "rbac.authorization.k8s.io", Resource: "rolebindings"},
			oldJSON:       `{"metadata":{"labels":{"a":"1"}},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"view"}}`,
			riskyNewJSON:  `{"metadata":{"labels":{"a":"1"}},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"view"},"subjects":[{"kind":"User","name":"mallory"}]}`,
			benignNewJSON: `{"metadata":{"labels":{"a":"2"}},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"view"}}`,
		},
		{
			name:          "rbac-changed: roleRef of a binding without subjects",
			predicate:     "rbac-changed",
			gvr:           metav1.GroupVersionResource{Group: "rbac.authorization.k8s.io", Resource: "clusterrolebindings"},
			oldJSON:       `{"metadata":{},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"view"}}`,
			riskyNewJSON:  `{"metadata":{},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"cluster-admin"}}`,
			benignNewJSON: `{"metadata":{"annotations":{"x":"y"}},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"view"}}`,
		},
		{
			name:          "rbac-changed: rules added to a role that had none",
			predicate:     "rbac-changed",
			gvr:           metav1.GroupVersionResource{Group: "rbac.authorization.k8s.io", Resource: "clusterroles"},
			oldJSON:       `{"metadata":{}}`,
			riskyNewJSON:  `{"metadata":{},"rules":[{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}]}`,
			benignNewJSON: `{"metadata":{"labels":{"b":"1"}}}`,
		},
		{
			name:          "rbac-changed: aggregationRule of a ClusterRole",
			predicate:     "rbac-changed",
			gvr:           metav1.GroupVersionResource{Group: "rbac.authorization.k8s.io", Resource: "clusterroles"},
			oldJSON:       `{"metadata":{},"rules":null,"aggregationRule":{"clusterRoleSelectors":[{"matchLabels":{"a":"view"}}]}}`,
			riskyNewJSON:  `{"metadata":{},"rules":null,"aggregationRule":{"clusterRoleSelectors":[{"matchLabels":{"a":"admin"}}]}}`,
			benignNewJSON: `{"metadata":{"labels":{"b":"1"}},"rules":null,"aggregationRule":{"clusterRoleSelectors":[{"matchLabels":{"a":"view"}}]}}`,
		},
		{
			name:          "pvc-storage-changed: a numeric quantity",
			predicate:     "pvc-storage-changed",
			gvr:           metav1.GroupVersionResource{Resource: "persistentvolumeclaims"},
			oldJSON:       `{"metadata":{},"spec":{"resources":{"requests":{"storage":10737418240}}}}`,
			riskyNewJSON:  `{"metadata":{},"spec":{"resources":{"requests":{"storage":21474836480}}}}`,
			benignNewJSON: `{"metadata":{"labels":{"a":"2"}},"spec":{"resources":{"requests":{"storage":10737418240}}}}`,
		},
		{
			name:          "pvc-storage-changed: a request added",
			predicate:     "pvc-storage-changed",
			gvr:           metav1.GroupVersionResource{Resource: "persistentvolumeclaims"},
			oldJSON:       `{"metadata":{},"spec":{"resources":{}}}`,
			riskyNewJSON:  `{"metadata":{},"spec":{"resources":{"requests":{"storage":"1Ti"}}}}`,
			benignNewJSON: `{"metadata":{"labels":{"a":"2"}},"spec":{"resources":{}}}`,
		},
		{
			name:          "networkpolicy-changed",
			predicate:     "networkpolicy-changed",
			gvr:           metav1.GroupVersionResource{Group: "networking.k8s.io", Resource: "networkpolicies"},
			oldJSON:       `{"metadata":{"labels":{"a":"1"}},"spec":{"podSelector":{}}}`,
			riskyNewJSON:  `{"metadata":{"labels":{"a":"1"}},"spec":{"podSelector":{},"ingress":[{}]}}`,
			benignNewJSON: `{"metadata":{"labels":{"a":"2"}},"spec":{"podSelector":{}}}`,
		},
		{
			name:          "secret-data-changed",
			predicate:     "secret-data-changed",
			gvr:           metav1.GroupVersionResource{Resource: "secrets"},
			oldJSON:       `{"metadata":{"labels":{"a":"1"}},"data":{"k":"v1"}}`,
			riskyNewJSON:  `{"metadata":{"labels":{"a":"1"}},"data":{"k":"v2"}}`,
			benignNewJSON: `{"metadata":{"labels":{"a":"2"}},"data":{"k":"v1"}}`,
		},
		{
			name:          "pvc-storage-changed",
			predicate:     "pvc-storage-changed",
			gvr:           metav1.GroupVersionResource{Resource: "persistentvolumeclaims"},
			oldJSON:       `{"metadata":{"labels":{"a":"1"}},"spec":{"resources":{"requests":{"storage":"10Gi"}}}}`,
			riskyNewJSON:  `{"metadata":{"labels":{"a":"1"}},"spec":{"resources":{"requests":{"storage":"20Gi"}}}}`,
			benignNewJSON: `{"metadata":{"labels":{"a":"2"}},"spec":{"resources":{"requests":{"storage":"10Gi"}}}}`,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := Policy{Rules: []Rule{
				{Name: "review-" + c.name, APIGroups: []string{c.gvr.Group}, Resources: []string{c.gvr.Resource}, Operations: []string{"UPDATE"}, DiffPredicates: []string{c.predicate}, Reason: "risky change requires review"},
			}}
			risky := updateReq(c.gvr, c.oldJSON, c.riskyNewJSON)
			if resp := EvaluatePolicy(risky, p); resp.Allowed {
				t.Fatalf("%s: expected the risky change to be denied", c.name)
			}
			benign := updateReq(c.gvr, c.oldJSON, c.benignNewJSON)
			if resp := EvaluatePolicy(benign, p); !resp.Allowed {
				t.Fatalf("%s: expected the unrelated/metadata-only change to be allowed", c.name)
			}
		})
	}
}

func TestValidatePolicyRejectsUnknownDiffPredicate(t *testing.T) {
	p := Policy{Rules: []Rule{
		{Name: "bad", Resources: []string{"secrets"}, Operations: []string{"UPDATE"}, DiffPredicates: []string{"not-a-real-predicate"}, Reason: "x"},
	}}
	problems := ValidatePolicy(p)
	if len(problems) == 0 {
		t.Fatal("expected an unknown diff predicate name to be a validation problem")
	}
}

func TestDefaultPolicyIsValid(t *testing.T) {
	if problems := ValidatePolicy(DefaultPolicy()); len(problems) != 0 {
		t.Fatalf("DefaultPolicy must itself be valid, got problems: %v", problems)
	}
}

func TestHandlerUsesCustomPolicyFile(t *testing.T) {
	path := writePolicy(t, t.TempDir(), `
rules:
  - name: deny-configmap-delete
    apiGroups: [""]
    resources: ["configmaps"]
    operations: ["DELETE"]
    reason: "configmaps are protected by custom policy"
`)
	h := &Handler{PolicyFile: path}
	out := post(t, h, review("p1", "", "configmaps", "DELETE", "demo", "anything"))
	if out.Response.Allowed {
		t.Fatal("expected the custom policy to deny deleting configmaps")
	}
	// A configured policy replaces the default rather than merging with it.
	out2 := post(t, h, review("p2", "", "namespaces", "DELETE", "", "k8g-action-lab"))
	if !out2.Response.Allowed {
		t.Fatal("expected the custom policy (which never mentions namespaces) to allow deleting k8g-action-lab")
	}
}

// TestHandlerFallsBackToDefaultPolicyOnInvalidFile: a policy file that
// never loads falls back to DefaultPolicy, not to erroring or allowing
// everything.
func TestHandlerFallsBackToDefaultPolicyOnInvalidFile(t *testing.T) {
	h := &Handler{PolicyFile: filepath.Join(t.TempDir(), "does-not-exist.yaml")}
	out := post(t, h, review("p3", "", "namespaces", "DELETE", "", "k8g-action-lab"))
	if out.Response.Allowed {
		t.Fatal("a missing policy file must fall back to the default policy, not allow everything")
	}

	dir := t.TempDir()
	badPath := writePolicy(t, dir, "this: is: not: valid: policy: yaml: [[[")
	h2 := &Handler{PolicyFile: badPath}
	out2 := post(t, h2, review("p4", "", "namespaces", "DELETE", "", "k8g-action-lab"))
	if out2.Response.Allowed {
		t.Fatal("an unparsable policy file must fall back to the default policy, not allow everything")
	}
}
