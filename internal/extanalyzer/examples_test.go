//go:build unix

package extanalyzer

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/analyzers"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// exampleBundle is testdata/replay.json plus the objects the examples
// look for: a LoadBalancer Service with an extra port, one serving only
// 443, and a Pod running as the default ServiceAccount.
func exampleBundle(t *testing.T) domain.Bundle {
	t.Helper()
	b, err := evidence.Load(filepath.Join("..", "..", "testdata", "replay.json"))
	if err != nil {
		t.Fatal(err)
	}
	at := b.CollectedAt
	r := func(apiVersion, kind, name string) domain.ResourceRef {
		return domain.ResourceRef{Cluster: b.Cluster, APIVersion: apiVersion, Kind: kind, Namespace: b.Namespace, Name: name, UID: name + "-uid", ResourceVersion: "1"}
	}
	for _, o := range []domain.Observation{
		{Ref: r("v1", "Service", "public-api"), ServiceType: "LoadBalancer", ServicePorts: []domain.ServicePort{{Port: 443, Protocol: "TCP"}, {Port: 9090, Protocol: "TCP"}}},
		{Ref: r("v1", "Service", "web"), ServiceType: "LoadBalancer", ServicePorts: []domain.ServicePort{{Port: 443, Protocol: "TCP"}}},
		{Ref: r("v1", "Pod", "batch-runner"), Phase: "Running", ServiceAccountName: "default"},
		{Ref: r("v1", "Pod", "worker"), Phase: "Running", ServiceAccountName: "worker"},
	} {
		b.Evidence = append(b.Evidence, evidence.New(o, at))
	}
	if err := evidence.Validate(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// installExample copies an example program into a fresh 0700 directory
// with trusted ancestors, since a checkout may be group-writable.
func installExample(t *testing.T, rel string) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("..", "..", "examples", "analyzers", rel))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(trustedDir(t), "bin")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, filepath.Base(rel))
	if err := os.WriteFile(path, body, 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func requireTools(t *testing.T, tools ...string) {
	t.Helper()
	for _, tool := range tools {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed", tool)
		}
	}
}

func runExample(t *testing.T, spec Spec, b domain.Bundle) []domain.Finding {
	t.Helper()
	r := newRunner(t, Options{}, spec)
	rep := analyzers.Analyze(b)
	r.Apply(t.Context(), b, &rep)
	if c := coverageFor(rep, spec.Name); c != nil {
		t.Fatalf("example failed: %+v %v", c, rep.Limitations)
	}
	return extFindings(rep)
}

func TestExecBashExample(t *testing.T) {
	requireTools(t, "bash", "jq")
	got := runExample(t, execSpec("lb-ports", installExample(t, "exec-bash/analyzer.sh")), exampleBundle(t))
	if len(got) != 1 || got[0].Analyzer != "ext.lb-ports.loadbalancer-unexpected-port" || got[0].Resource.Name != "public-api" || !strings.Contains(got[0].Explanation, "9090") {
		t.Fatalf("findings %+v", got)
	}
	// The unmodified fixture has no LoadBalancer Service: no finding.
	plain, err := evidence.Load(filepath.Join("..", "..", "testdata", "replay.json"))
	if err != nil {
		t.Fatal(err)
	}
	if got := runExample(t, execSpec("lb-ports", installExample(t, "exec-bash/analyzer.sh")), plain); len(got) != 0 {
		t.Fatalf("unexpected findings %+v", got)
	}
}

func TestExecPythonExample(t *testing.T) {
	requireTools(t, "python3")
	got := runExample(t, execSpec("default-sa", installExample(t, "exec-python/analyzer.py")), exampleBundle(t))
	if len(got) != 1 || got[0].Analyzer != "ext.default-sa.pod-default-serviceaccount" || got[0].Resource.Name != "batch-runner" || got[0].Severity != "info" {
		t.Fatalf("findings %+v", got)
	}
}

// TestPythonGRPCExample runs the gRPC example when a Python with grpcio and
// grpcio-tools is available (K8G_TEST_PYTHON, default python3).
func TestPythonGRPCExample(t *testing.T) {
	python := os.Getenv("K8G_TEST_PYTHON")
	if python == "" {
		python = "python3"
	}
	if err := exec.Command(python, "-c", "import grpc, grpc_tools").Run(); err != nil {
		t.Skip("grpcio and grpcio-tools not installed")
	}
	dir := t.TempDir()
	gen := exec.Command(python, "-m", "grpc_tools.protoc", "-I", filepath.Join("..", "..", "proto"), "--python_out="+dir, "--grpc_python_out="+dir, filepath.Join("..", "..", "proto", "k8g", "analyzer", "v1alpha1", "analyzer.proto"))
	if out, err := gen.CombinedOutput(); err != nil {
		t.Fatalf("protoc: %v %s", err, out)
	}
	for _, pkg := range []string{"k8g", "k8g/analyzer", "k8g/analyzer/v1alpha1"} {
		if err := os.WriteFile(filepath.Join(dir, pkg, "__init__.py"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sockDir, err := os.MkdirTemp("", "k8g-ext")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)
	sock := filepath.Join(sockDir, "owner.sock")
	server := exec.Command(python, filepath.Join("..", "..", "examples", "analyzers", "python-grpc", "server.py"))
	server.Env = append(os.Environ(), "PYTHONPATH="+dir, "ANALYZER_SOCKET="+sock)
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Process.Kill(); _ = server.Wait() }()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if _, err := os.Stat(sock); err == nil {
			break
		}
	}
	got := runExample(t, Spec{Name: "owner-label", Transport: TransportGRPC, Target: "unix://" + sock}, exampleBundle(t))
	if len(got) != 1 || got[0].Analyzer != "ext.owner-label.deployment-missing-owner" || got[0].Resource.Name != "checkout" || got[0].AnalyzerVersion != "0.1.0" {
		t.Fatalf("findings %+v", got)
	}
}
