package learn

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/learnedpack"
)

func TestAnnotateMarksOnlyRoutineHours(t *testing.T) {
	f := byQuery{"restarts": history(0, 3, 7, func(int) bool { return true })}
	p := plan("restarts")
	p.Queries[0].Explains = []string{"behavior.restart"}
	res, err := Run(context.Background(), f.fetch, p)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "gen-000001")
	if err := learnedpack.Write(dir, learnedpack.Contents{Generation: 1, CreatedAt: now, K8GVersion: "t", Routines: res.Routines, Provenance: res.Provenance}); err != nil {
		t.Fatal(err)
	}
	pack, err := learnedpack.Read(dir, now)
	if err != nil {
		t.Fatal(err)
	}
	report := func() *domain.Report {
		return &domain.Report{Findings: []domain.Finding{
			{Analyzer: "behavior.restart-count-anomalous", Severity: "warning"},
			{Analyzer: "pod.crash-loop", Severity: "critical"},
		}}
	}
	monday7 := time.Date(2026, 12, 21, 7, 30, 0, 0, time.UTC)
	r := report()
	if n := Annotate(r, []*learnedpack.Pack{pack}, nil, monday7); n != 1 || r.Findings[0].Learned == nil || r.Findings[1].Learned != nil {
		t.Fatalf("marked %d: %+v", n, r.Findings)
	}
	if r.Findings[0].Severity != "warning" || len(r.Findings) != 2 || len(r.Limitations) != 1 {
		t.Fatal("annotation changed severity, findings or limitations unexpectedly")
	}
	for name, at := range map[string]time.Time{"other hour": monday7.Add(3 * time.Hour), "weekend": time.Date(2026, 12, 20, 7, 30, 0, 0, time.UTC)} {
		r := report()
		if Annotate(r, []*learnedpack.Pack{pack}, nil, at) != 0 {
			t.Fatalf("%s marked", name)
		}
	}
	r = report()
	if Annotate(r, []*learnedpack.Pack{pack}, []string{"routine:restarts"}, monday7) != 0 {
		t.Fatal("--learned-disable ignored")
	}
	pack.Manifest.Paused = []string{"routine:restarts"}
	r = report()
	if Annotate(r, []*learnedpack.Pack{pack}, nil, monday7) != 0 {
		t.Fatal("paused routine used")
	}
}
