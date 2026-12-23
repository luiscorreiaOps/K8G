package cli

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/learn"
	"github.com/luiscorreiaOps/K8G/internal/learnedpack"
	"github.com/luiscorreiaOps/K8G/internal/routine"
)

// A pack near a limit says so in 'learn show' and in the log of every
// write, so whoever runs K8G sees it before entries are dropped.
func TestLearnWarnsNearALimit(t *testing.T) {
	t.Setenv("K8G_NO_WELCOME", "1")
	root := filepath.Join(t.TempDir(), "pack")
	now := time.Now().UTC().Truncate(time.Hour)
	var pts []routine.Point
	for at := now.AddDate(0, 0, -28); at.Before(now); at = at.Add(time.Hour) {
		v := 0.0
		if at.Hour() == 8 {
			v = 5
		}
		pts = append(pts, routine.Point{At: at, Value: v})
	}
	s, err := routine.Learn("logins", pts, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	var prov learnedpack.Provenance
	for i := range 240 {
		prov.Notes = append(prov.Notes, learnedpack.Note{Entry: "routine:logins", Text: fmt.Sprintf("note %d", i), Provider: "m"})
	}
	dir, n, err := learn.NextDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := learnedpack.Write(dir, learnedpack.Contents{Generation: n, CreatedAt: now, K8GVersion: "t", Provenance: prov,
		Routines: &routine.File{SchemaVersion: routine.SchemaVersion, TimeZone: "UTC", LearnedAt: now, From: now.AddDate(0, 0, -28), To: now, Series: []routine.Series{s}}}); err != nil {
		t.Fatal(err)
	}
	code, out, _ := run(t, "learn", "show", "--dir", root)
	if code != 0 || !strings.Contains(out, "notes") || !strings.Contains(out, "near") {
		t.Fatalf("show %d: %s", code, out)
	}
	code, _, errOut := run(t, "learn", "pause", "--dir", root, "routine:logins")
	if code != 0 || !strings.Contains(errOut, "uses 240 of 256 notes") {
		t.Fatalf("pause %d: %s", code, errOut)
	}
}
