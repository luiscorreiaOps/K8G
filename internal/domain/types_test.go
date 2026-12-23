package domain

import (
	"strings"
	"testing"
)

func TestGitOpsManagedFromHashedLabelsDetectsKnownKeyByHashOnly(t *testing.T) {
	labels := map[string]string{Hash("app.kubernetes.io/managed-by"): Hash("Helm")}
	if !GitOpsManagedFromHashedLabels(labels) {
		t.Fatal("expected a known GitOps/Helm ownership label key to be detected")
	}
}

func TestGitOpsManagedFromHashedLabelsIgnoresUnknownKeys(t *testing.T) {
	labels := map[string]string{Hash("app"): Hash("checkout"), Hash("tier"): Hash("backend")}
	if GitOpsManagedFromHashedLabels(labels) {
		t.Fatal("expected ordinary, non-GitOps labels to not be flagged")
	}
}

func TestGitOpsManagedFromHashedLabelsHandlesNilAndEmpty(t *testing.T) {
	if GitOpsManagedFromHashedLabels(nil) {
		t.Fatal("nil labels must never be flagged")
	}
	if GitOpsManagedFromHashedLabels(map[string]string{}) {
		t.Fatal("empty labels must never be flagged")
	}
}

func TestGitOpsLabelKeysCoversEveryKeyUsedByGitOpsManagedFromHashedLabels(t *testing.T) {
	for _, key := range GitOpsLabelKeys {
		labels := map[string]string{Hash(key): Hash("some-value")}
		if !GitOpsManagedFromHashedLabels(labels) {
			t.Fatalf("key %q is in GitOpsLabelKeys but GitOpsManagedFromHashedLabels did not detect it", key)
		}
	}
}

func TestParseTargetAndInScope(t *testing.T) {
	for in, want := range map[string][3]string{"deployment/api": {"", "deployment", "api"}, "shop/deployment/api": {"shop", "deployment", "api"}} {
		ns, kind, name, err := ParseTarget(in)
		if err != nil || [3]string{ns, kind, name} != want {
			t.Errorf("%q: %q %q %q %v", in, ns, kind, name, err)
		}
	}
	for _, bad := range []string{"", "api", "/deployment/api", "a/b/c/d", "deployment/", strings.Repeat("x", 299) + "/y"} {
		if _, _, _, err := ParseTarget(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if !InScope("*", "x") || !InScope("a,b", "b") || InScope("a,b", "c") || InScope("ab", "a") {
		t.Fatal("InScope")
	}
}
