package evidence

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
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
