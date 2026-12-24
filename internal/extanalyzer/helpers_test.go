package extanalyzer

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/analyzers"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

var testNow = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

func ref(apiVersion, kind, name string) domain.ResourceRef {
	return domain.ResourceRef{Cluster: "c", APIVersion: apiVersion, Kind: kind, Namespace: "demo", Name: name, UID: name + "-uid", ResourceVersion: "1"}
}

// testBundle has a Deployment with an "owner" label, one without, a Pod
// and a LoadBalancer Service.
func testBundle() domain.Bundle {
	obs := []domain.Observation{
		{Ref: ref("apps/v1", "Deployment", "checkout"), Desired: 2, Available: 2},
		{Ref: ref("apps/v1", "Deployment", "billing"), Labels: map[string]string{domain.Hash("owner"): domain.Hash("payments")}, Desired: 1, Available: 1},
		{Ref: ref("v1", "Pod", "checkout-1"), Phase: "Running", ServiceAccountName: "default", Labels: map[string]string{domain.Hash("app"): domain.Hash("checkout")}},
		{Ref: ref("v1", "Service", "public"), ServiceType: "LoadBalancer", ServicePorts: []domain.ServicePort{{Port: 443, Protocol: "TCP"}, {Port: 8080, Protocol: "TCP"}}},
	}
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "c", ClusterIdentity: "synthetic", Namespace: "demo", CollectedAt: testNow,
		Coverage: []domain.Coverage{
			{Resource: "/v1, Resource=pods", Namespace: "demo", Status: "complete", Objects: 1, Pages: 1},
			{Resource: "apps/v1, Resource=deployments", Namespace: "demo", Status: "complete", Objects: 2, Pages: 1},
			{Resource: "/v1, Resource=services", Namespace: "demo", Status: "complete", Objects: 1, Pages: 1},
		}}
	for _, o := range obs {
		b.Evidence = append(b.Evidence, evidence.New(o, testNow))
	}
	return b
}

// trustedDir returns a fresh 0700 directory where exec analyzers may live
// (it passes CheckExecDir): t.TempDir when it does, else one under the
// runtime, cache or home directory. It skips the test when the machine has
// no such place.
func trustedDir(t *testing.T) string {
	t.Helper()
	bases := []string{t.TempDir()}
	if d := os.Getenv("XDG_RUNTIME_DIR"); d != "" {
		bases = append(bases, d)
	}
	if d, err := os.UserCacheDir(); err == nil {
		bases = append(bases, d)
	}
	if d, err := os.UserHomeDir(); err == nil {
		bases = append(bases, d)
	}
	for _, base := range bases {
		base, err := filepath.EvalSymlinks(base)
		if err != nil || CheckExecDir(base) != nil {
			continue
		}
		dir, err := os.MkdirTemp(base, "k8g-extanalyzer-test-")
		if err != nil {
			continue
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		return dir
	}
	t.Skip("no directory whose ancestors are all owned by this user or root and not group- or world-writable")
	return ""
}

// writeScript writes an executable script into a fresh 0700 directory
// with trusted ancestors.
func writeScript(t *testing.T, body string) string {
	t.Helper()
	dir := filepath.Join(trustedDir(t), "bin")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "analyzer")
	if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func analyze(t *testing.T, r *Runner, b domain.Bundle) domain.Report {
	t.Helper()
	rep := analyzers.Analyze(b)
	r.Apply(t.Context(), b, &rep)
	return rep
}

func extFindings(rep domain.Report) []domain.Finding {
	var out []domain.Finding
	for _, f := range rep.Findings {
		if len(f.Analyzer) > len(RulePrefix) && f.Analyzer[:len(RulePrefix)] == RulePrefix {
			out = append(out, f)
		}
	}
	return out
}

func coverageFor(rep domain.Report, name string) *domain.Coverage {
	for i, c := range rep.Coverage {
		if c.Resource == "external-analyzer/"+name {
			return &rep.Coverage[i]
		}
	}
	return nil
}
