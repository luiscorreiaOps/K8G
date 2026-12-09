package domain

import "testing"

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
