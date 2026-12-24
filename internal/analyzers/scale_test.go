package analyzers

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// TestAnalyzeScalesWithManyWorkloads analyzes the replay fixture copied
// into many namespaces: each Service, Ingress and failing workload looks
// only at its own namespace and scope, so the work grows with the bundle,
// not with its square. Before, a bundle like this took minutes.
func TestAnalyzeScalesWithManyWorkloads(t *testing.T) {
	if testing.Short() {
		t.Skip("scale run")
	}
	b, err := evidence.Load("../../testdata/replay.json")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(b.Evidence)
	if err != nil {
		t.Fatal(err)
	}
	copies := 600
	out := b
	out.Namespace = "*"
	out.Evidence = nil
	out.Coverage = append([]domain.Coverage(nil), b.Coverage...)
	for k := range copies {
		s := strings.ReplaceAll(string(raw), `"namespace":"`+b.Namespace+`"`, fmt.Sprintf(`"namespace":"team-%04d"`, k))
		s = strings.ReplaceAll(s, `-uid"`, fmt.Sprintf(`-uid-%d"`, k))
		var es []domain.Evidence
		if err := json.Unmarshal([]byte(s), &es); err != nil {
			t.Fatal(err)
		}
		for _, e := range es {
			e.ID = evidence.Digest(e)
			out.Evidence = append(out.Evidence, e)
		}
	}
	for i := range out.Coverage {
		out.Coverage[i].Namespace = "*"
	}
	if err := evidence.Validate(out); err != nil {
		t.Fatal(err)
	}
	one := Analyze(b)
	started := time.Now()
	r := Analyze(out)
	took := time.Since(started)
	t.Logf("%d evidence, %d findings in %s", len(out.Evidence), len(r.Findings), took.Round(time.Millisecond))
	if len(r.Findings) != copies*len(one.Findings) {
		t.Fatalf("%d findings, want %d per copy (%d)", len(r.Findings), len(one.Findings), copies*len(one.Findings))
	}
	// Generous for slow and -race runs; the quadratic version took over
	// a minute here.
	if took > 20*time.Second {
		t.Fatalf("analysis took %s", took)
	}
}
