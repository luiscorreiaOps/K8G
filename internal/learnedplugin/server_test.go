package learnedplugin

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/extanalyzer"
	pb "github.com/luiscorreiaOps/K8G/internal/extanalyzer/analyzerpb"
	"github.com/luiscorreiaOps/K8G/internal/learn"
	"github.com/luiscorreiaOps/K8G/internal/learnedpack"
	"github.com/luiscorreiaOps/K8G/internal/routine"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/local"
)

// Monday 7:30 UTC, inside the learned 07:00 workday routine.
var now = time.Date(2026, 12, 21, 7, 30, 0, 0, time.UTC)

const rules = `{"schemaVersion":"k8g.io/local-rules/v1alpha1","rules":[{"id":"local.payments-config","description":"Payments Pods wait on config","severity":"warning","created":"2026-12-01T00:00:00Z","expires":"2027-03-01T00:00:00Z","match":{"kind":"Pod","namespaces":["payments"]},"when":[{"field":"phase","op":"eq","value":"Pending"}],"explanation":"The release job renders this config.","nextSteps":["Check the release job."]}]}`

func writePack(t *testing.T, root string, withRules bool) {
	t.Helper()
	start := now.AddDate(0, 0, -42)
	var pts []routine.Point
	for at := start; at.Before(now); at = at.Add(time.Hour) {
		v := 0.0
		if at.Hour() == 7 && routine.ClassOf(at) == routine.Workday {
			v = 3
		}
		pts = append(pts, routine.Point{At: at, Value: v})
	}
	s, err := routine.Learn("restarts", pts, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	s.Explains = []string{"pod.crash"}
	dir, n, err := learn.NextDir(root)
	if err != nil {
		t.Fatal(err)
	}
	c := learnedpack.Contents{Generation: n, CreatedAt: now, K8GVersion: "t",
		Routines: &routine.File{SchemaVersion: routine.SchemaVersion, TimeZone: "UTC", LearnedAt: now, From: start, To: now, Series: []routine.Series{s}}}
	if withRules {
		c.Rules = []byte(rules)
	}
	if err := learnedpack.Write(dir, c); err != nil {
		t.Fatal(err)
	}
}

func serve(t *testing.T, s *Server) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "lp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "learned.sock")
	ln, err := Listen("unix://" + sock)
	if err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(sock); err != nil || st.Mode().Perm()&0o007 != 0 {
		t.Fatalf("socket mode %v %v", st.Mode(), err)
	}
	gs := grpc.NewServer(grpc.Creds(local.NewCredentials()))
	pb.RegisterAnalyzerServer(gs, s)
	go func() { _ = gs.Serve(ln) }()
	t.Cleanup(gs.Stop)
	return "unix://" + sock
}

func bundle() domain.Bundle {
	pod := func(ns, name, phase string) domain.Evidence {
		return evidence.New(domain.Observation{Ref: domain.ResourceRef{Cluster: "c", APIVersion: "v1", Kind: "Pod", Namespace: ns, Name: name, UID: name + "-uid"}, Phase: phase}, now)
	}
	return domain.Bundle{SchemaVersion: domain.Version, Cluster: "c", Namespace: "*", CollectedAt: now,
		Coverage: []domain.Coverage{{Resource: "/v1, Resource=pods", Status: "complete", Objects: 2, Pages: 1}},
		Evidence: []domain.Evidence{pod("payments", "api-1", "Pending"), pod("shop", "web-1", "Pending")}}
}

func runner(t *testing.T, target string, skip bool) *extanalyzer.Runner {
	t.Helper()
	spec, err := extanalyzer.ParseSpec(extanalyzer.TransportGRPC, Name+"="+target)
	if err != nil {
		t.Fatal(err)
	}
	r, err := extanalyzer.New([]extanalyzer.Spec{spec}, extanalyzer.Options{Timeout: 5 * time.Second, SkipLearned: skip})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func TestPluginServesRulesAndRoutinesToTheCore(t *testing.T) {
	root := filepath.Join(t.TempDir(), "pack")
	writePack(t, root, true)
	s, err := New(Options{Dirs: []string{root}, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	target := serve(t, s)
	b := bundle()
	rep := domain.Report{Status: "complete", Findings: []domain.Finding{{Analyzer: "pod.crash-loop", Severity: "critical", Resource: b.Evidence[1].Observation.Ref}}}
	runner(t, target, false).Apply(context.Background(), b, &rep)
	var local, crash *domain.Finding
	for i, f := range rep.Findings {
		switch f.Analyzer {
		case "ext.learned.local.payments-config":
			local = &rep.Findings[i]
		case "pod.crash-loop":
			crash = &rep.Findings[i]
		}
	}
	if local == nil || local.Resource.Namespace != "payments" || len(rep.Findings) != 2 {
		t.Fatalf("findings %+v", rep.Findings)
	}
	if crash == nil || crash.Severity != "critical" || crash.Learned == nil || !strings.HasPrefix(crash.Learned.Pack, "learned/") || crash.Learned.Entry != "routine:restarts" {
		t.Fatalf("routine context %+v", crash)
	}

	// Learning turned off: the plugin is not called at all.
	rep = domain.Report{Status: "complete", Findings: []domain.Finding{{Analyzer: "pod.crash-loop", Severity: "critical", Resource: b.Evidence[1].Observation.Ref}}}
	runner(t, target, true).Apply(context.Background(), b, &rep)
	if len(rep.Findings) != 1 || rep.Findings[0].Learned != nil || rep.Status != "complete" {
		t.Fatalf("--learned off still used the plugin: %+v", rep)
	}
}

func TestPluginPicksUpNewGenerationsAndKeepsServingOnErrors(t *testing.T) {
	root := filepath.Join(t.TempDir(), "pack")
	writePack(t, root, false)
	clock := now
	s, err := New(Options{Dirs: []string{root}, Reload: time.Minute, Now: func() time.Time { return clock }})
	if err != nil {
		t.Fatal(err)
	}
	d, _ := s.Describe(context.Background(), &pb.DescribeRequest{})
	if d.GetVersion() != "gen-1" || d.GetKinds()[0].GetKind() != "Namespace" {
		t.Fatalf("describe %+v", d)
	}
	writePack(t, root, true)
	clock = clock.Add(2 * time.Minute)
	d, _ = s.Describe(context.Background(), &pb.DescribeRequest{})
	if d.GetVersion() != "gen-2" || d.GetKinds()[0].GetKind() != "Pod" {
		t.Fatalf("new generation not picked up: %+v", d)
	}
	// A damaged newest generation is skipped; generation 2 stays in use.
	writePack(t, root, true)
	if err := os.WriteFile(filepath.Join(root, "gen-000003", learnedpack.RulesFile), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(2 * time.Minute)
	d, _ = s.Describe(context.Background(), &pb.DescribeRequest{})
	if d.GetVersion() != "gen-2" {
		t.Fatalf("damaged generation served: %+v", d)
	}
}

func TestRoutinesRequestsAreBounded(t *testing.T) {
	root := filepath.Join(t.TempDir(), "pack")
	writePack(t, root, false)
	s, err := New(Options{Dirs: []string{root}, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	many := make([]string, 300)
	for i := range many {
		many[i] = "pod.crash-loop"
	}
	for name, req := range map[string]*pb.RoutinesRequest{
		"wrong protocol": {ProtocolVersion: "v9", Rules: []string{"pod.crash-loop"}},
		"no time":        {ProtocolVersion: extanalyzer.ProtocolVersion, Rules: []string{"pod.crash-loop"}},
		"too many rules": {ProtocolVersion: extanalyzer.ProtocolVersion, Rules: many},
	} {
		if resp, _ := s.Routines(context.Background(), req); len(resp.GetContexts()) != 0 {
			t.Fatalf("%s answered", name)
		}
	}
}

func TestListenRefusesUnsafeAddresses(t *testing.T) {
	dir, err := os.MkdirTemp("", "lp")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, "not-a-socket")
	if err := os.WriteFile(file, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	open := filepath.Join(dir, "open")
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(open, 0o777)
	for _, addr := range []string{"0.0.0.0:7070", "10.0.0.5:7070", "example.com:7070", "unix://relative.sock", "unix://" + file, "unix://" + filepath.Join(open, "s.sock"), "7070"} {
		if ln, err := Listen(addr); err == nil {
			_ = ln.Close()
			t.Fatalf("%s accepted", addr)
		}
	}
	if raw, _ := os.ReadFile(file); string(raw) != "keep" {
		t.Fatal("a regular file was replaced")
	}
	// In a world-writable directory (a Pod's emptyDir) the socket goes in
	// a directory of its own.
	own := filepath.Join(open, "learned", "s.sock")
	sl, err := Listen("unix://" + own)
	if err != nil {
		t.Fatal(err)
	}
	_ = sl.Close()
	if st, err := os.Stat(filepath.Dir(own)); err != nil || st.Mode().Perm() != 0o750 {
		t.Fatalf("socket directory %v %v", st.Mode(), err)
	}

	ln, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if !ln.Addr().(*net.TCPAddr).IP.IsLoopback() {
		t.Fatal("not loopback")
	}
	_ = ln.Close()
}
