package evidence

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

func sample() domain.Bundle {
	now := time.Now().UTC()
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "test", Namespace: "demo", CollectedAt: now, Coverage: []domain.Coverage{{Resource: "pods", Namespace: "demo", Status: "complete"}}}
	b.Evidence = []domain.Evidence{New(domain.Observation{Ref: domain.ResourceRef{Cluster: "test", APIVersion: "v1", Kind: "Pod", Namespace: "demo", Name: "test"}}, now)}
	return b
}
func TestIntegrityScopeAndExports(t *testing.T) {
	b := sample()
	path := filepath.Join(t.TempDir(), "bundle.json")
	if err := Save(path, b); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(path)
	if st.Mode().Perm() != 0600 {
		t.Fatal("insecure file mode")
	}
	if err := Save(path, b); err == nil {
		t.Fatal("overwrote existing file")
	}
	if _, err := Load(path); err != nil {
		t.Fatal(err)
	}
	b.Evidence[0].Observation.Phase = "tampered"
	if err := Validate(b); err == nil {
		t.Fatal("accepted tamper")
	}
	b.Evidence[0].ID = Digest(b.Evidence[0])
	b.Evidence[0].Observation.Ref.Cluster = "other"
	b.Evidence[0].ID = Digest(b.Evidence[0])
	if err := Validate(b); err == nil {
		t.Fatal("accepted cross-cluster")
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(link); err == nil {
		t.Fatal("followed symlink")
	}
}
func TestStrictDecodeAndTerminal(t *testing.T) {
	for _, s := range []string{`{"x":1,"x":2}`, `{} {}`, `{"a":{"b":1,"b":2}}`} {
		if err := RejectDuplicates([]byte(s)); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
	if s := Safe("hello\x1b[31m\n\u202eworld"); strings.ContainsAny(s, "\x1b\n\u202e") {
		t.Fatal(s)
	}
	b := sample()
	raw, _ := json.Marshal(b)
	raw = append(raw[:len(raw)-1], []byte(`,"unknown":1}`)...)
	if _, err := Decode(strings.NewReader(string(raw))); err == nil {
		t.Fatal("accepted unknown field")
	}
	if _, err := Decode(strings.NewReader(strings.Repeat("x", MaxBundleBytes+1))); err == nil {
		t.Fatal("accepted oversized bundle")
	}
}
func FuzzDecode(f *testing.F) {
	f.Add(`{}`)
	f.Add(`{"schemaVersion":"k8g.io/v1alpha1"}`)
	f.Add(strings.Repeat("[", MaxJSONDepth+1) + strings.Repeat("]", MaxJSONDepth+1))
	f.Add(strings.Repeat(`{"a":`, 5000) + "1" + strings.Repeat("}", 5000))
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 65536 {
			t.Skip()
		}
		_, _ = Decode(strings.NewReader(s))
	})
}

func TestDeclaredNodeEventAndCrossNamespaceEvent(t *testing.T) {
	b := sample()
	e := &b.Evidence[0]
	e.Observation.Regarding = &domain.ResourceRef{Cluster: b.Cluster, APIVersion: "v1", Kind: "Node", Name: "node"}
	e.ID = Digest(*e)
	if err := Validate(b); err != nil {
		t.Fatal("valid namespace Event referring to a Node rejected:", err)
	}
	e.Observation.Regarding.Kind = "Pod"
	e.Observation.Regarding.Namespace = "other"
	e.ID = Digest(*e)
	if err := Validate(b); err == nil {
		t.Fatal("accepted cross namespace Event")
	}
}

// TestEventRegardingClusterScopedCustomResource: a namespaced Event may
// regard a cluster-scoped custom resource (e.g. a Karpenter NodeClaim).
func TestEventRegardingClusterScopedCustomResource(t *testing.T) {
	for _, ref := range []domain.ResourceRef{
		{APIVersion: "karpenter.sh/v1", Kind: "NodeClaim", Name: "apps-abcde"},
		{APIVersion: "external-secrets.io/v1", Kind: "ClusterSecretStore", Name: "vault"},
	} {
		b := sample()
		e := &b.Evidence[0]
		ref.Cluster = b.Cluster
		e.Observation.Regarding = &ref
		e.ID = Digest(*e)
		if err := Validate(b); err != nil {
			t.Fatalf("Event regarding cluster-scoped %s rejected: %v", ref.Kind, err)
		}
		e.Observation.Regarding.Namespace = "other"
		e.ID = Digest(*e)
		if err := Validate(b); err == nil {
			t.Fatalf("accepted %s Event regarding another namespace", ref.Kind)
		}
		e.Observation.Regarding.Namespace = ""
		e.Observation.Regarding.Cluster = "another-cluster"
		e.ID = Digest(*e)
		if err := Validate(b); err == nil {
			t.Fatalf("accepted %s Event regarding another cluster", ref.Kind)
		}
	}
}

// TestClusterScopedNodeRefAcceptedRegardlessOfBundleNamespace: a Node is
// accepted in a single-namespace bundle, while a namespaced Kind such as
// ConfigMap with an empty namespace is still rejected.
func TestClusterScopedNodeRefAcceptedRegardlessOfBundleNamespace(t *testing.T) {
	b := sample() // Namespace: "demo", not "*"
	node := New(domain.Observation{Ref: domain.ResourceRef{Cluster: "test", APIVersion: "v1", Kind: "Node", Name: "node-1"}}, time.Now().UTC())
	b.Evidence = append(b.Evidence, node)
	b.Coverage = append(b.Coverage, domain.Coverage{Resource: "nodes", Namespace: "demo", Status: "complete"})
	if err := Validate(b); err != nil {
		t.Fatal("a Node's empty namespace must be accepted even in a single-namespace-scoped bundle:", err)
	}
	bogus := New(domain.Observation{Ref: domain.ResourceRef{Cluster: "test", APIVersion: "v1", Kind: "ConfigMap", Name: "bogus"}}, time.Now().UTC())
	b2 := sample()
	b2.Evidence = append(b2.Evidence, bogus)
	b2.Coverage = append(b2.Coverage, domain.Coverage{Resource: "configmaps", Namespace: "demo", Status: "complete"})
	if err := Validate(b2); err == nil {
		t.Fatal("the empty-namespace carve-out must be Node-specific, not a general exemption")
	}
}

// TestAllClusterScopedKindsAcceptedRegardlessOfBundleNamespace: every Kind
// in ClusterScopedResources is accepted in a single-namespace bundle.
func TestAllClusterScopedKindsAcceptedRegardlessOfBundleNamespace(t *testing.T) {
	for _, kind := range []string{"Node", "PersistentVolume", "StorageClass", "ClusterRole", "ClusterRoleBinding"} {
		t.Run(kind, func(t *testing.T) {
			b := sample() // Namespace: "demo", not "*"
			e := New(domain.Observation{Ref: domain.ResourceRef{Cluster: "test", APIVersion: "v1", Kind: kind, Name: "x"}}, time.Now().UTC())
			b.Evidence = append(b.Evidence, e)
			b.Coverage = append(b.Coverage, domain.Coverage{Resource: kind, Namespace: "demo", Status: "complete"})
			if err := Validate(b); err != nil {
				t.Fatalf("%s's empty namespace must be accepted even in a single-namespace-scoped bundle: %v", kind, err)
			}
		})
	}
}

// TestValidateNamespaceListScope: a list scope admits evidence from its
// namespaces only, and must be written exactly as the collector writes it.
func TestValidateNamespaceListScope(t *testing.T) {
	now := time.Now().UTC()
	make := func(scope, ns string) domain.Bundle {
		e := New(domain.Observation{Ref: domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Pod", Namespace: ns, Name: "p"}}, now)
		return domain.Bundle{SchemaVersion: domain.Version, Cluster: "c", Namespace: scope, CollectedAt: now, Evidence: []domain.Evidence{e}, Coverage: []domain.Coverage{{Resource: "/v1, Resource=pods", Namespace: scope, Status: "complete"}}}
	}
	if err := Validate(make("a,b", "b")); err != nil {
		t.Fatalf("listed namespace rejected: %v", err)
	}
	for _, bad := range []domain.Bundle{make("a,b", "c"), make("a, b", "a"), make("a,a", "a"), make("a,../b", "a"), make("a,", "a")} {
		if Validate(bad) == nil {
			t.Errorf("scope %q with evidence in %q must be rejected", bad.Namespace, bad.Evidence[0].Observation.Ref.Namespace)
		}
	}
}

// A hostile document nested far beyond any real one must fail fast with an
// error, not exhaust the stack.
func TestRejectDuplicatesCapsNesting(t *testing.T) {
	for _, doc := range []string{
		strings.Repeat("[", 100000) + strings.Repeat("]", 100000),
		strings.Repeat(`{"a":`, 100000) + "1" + strings.Repeat("}", 100000),
		strings.Repeat("[", 5<<20),
	} {
		start := time.Now()
		err := RejectDuplicates([]byte(doc))
		if err == nil || !strings.Contains(err.Error(), "nested deeper") {
			t.Fatalf("want a nesting error, got %v", err)
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("took %s", d)
		}
	}
	ok := strings.Repeat("[", MaxJSONDepth) + strings.Repeat("]", MaxJSONDepth)
	if err := RejectDuplicates([]byte(ok)); err != nil {
		t.Fatalf("rejected nesting at the limit: %v", err)
	}
	if _, err := Decode(strings.NewReader(strings.Repeat("[", 1<<20))); err == nil {
		t.Fatal("Decode accepted a deeply nested bundle")
	}
}

// A write that fails midway (a full disk) must leave nothing at the path,
// so the retry is not blocked, and no temporary file behind.
func TestSaveLeavesNothingWhenTheWriteFails(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out.json")
	orig := writeData
	t.Cleanup(func() { writeData = orig })
	writeData = func(f *os.File, b []byte) (int, error) {
		n, _ := f.Write(b[:len(b)/2])
		return n, syscall.ENOSPC
	}
	if err := Save(path, sample()); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("want ENOSPC, got %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("left files behind: %v", entries)
	}
	writeData = orig
	if err := Save(path, sample()); err != nil {
		t.Fatalf("retry after the failure: %v", err)
	}
	if _, err := Load(path); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("want only the bundle, got %v", entries)
	}
}
