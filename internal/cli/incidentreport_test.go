package cli

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/incidentreport"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
)

func TestIncidentsReportCommand(t *testing.T) {
	db := filepath.Join(t.TempDir(), "i.db")
	code, out, errOut := run(t, "incidents", "--file", "../../testdata/replay.json", "--db", db, "-o", "json")
	if code != 0 {
		t.Fatal(errOut)
	}
	var report domain.Report
	if err := json.Unmarshal([]byte(out), &report); err != nil || len(report.Incidents) == 0 {
		t.Fatalf("no incidents: %v", err)
	}
	id := report.Incidents[0].ID

	code, md, errOut := run(t, "incidents", "report", "--db", db, "--id", id)
	if code != 0 || !strings.HasPrefix(md, "# Postmortem draft: incident "+id) || !strings.Contains(md, "## Root cause\n\nNo evidence recorded.") || !strings.Contains(md, "## Action items\n\nNo action items recorded.") {
		t.Fatalf("markdown: %d %s\n%s", code, errOut, md)
	}
	code, explicit, errOut := run(t, "incidents", "report", "--db", db, "--id", id, "-o", "markdown")
	if code != 0 || explicit != md {
		t.Fatalf("-o markdown must match the default markdown output: %d %s", code, errOut)
	}
	if code, _, _ := run(t, "replay", "--file", "../../testdata/replay.json", "-o", "markdown"); code != 2 {
		t.Fatalf("markdown must stay limited to incidents report, got exit %d", code)
	}
	code, js, errOut := run(t, "incidents", "report", "--db", db, "--id", id, "-o", "json")
	var r incidentreport.Report
	if code != 0 || json.Unmarshal([]byte(js), &r) != nil || r.SchemaVersion != incidentreport.SchemaVersion || len(r.Sections) != 8 || r.Basis != "stored-records-only" {
		t.Fatalf("json: %d %s\n%s", code, errOut, js)
	}
	for _, c := range []struct {
		args []string
		code int
	}{
		{[]string{"incidents", "report", "--db", db, "--id", "missing"}, 3},
		{[]string{"incidents", "report", "--db", db}, 2},
		{[]string{"incidents", "report", "--db", db, "--id", id, "-o", "yaml"}, 2},
	} {
		if code, _, errOut := run(t, c.args...); code != c.code {
			t.Errorf("%v: exit %d, want %d (%s)", c.args, code, c.code, errOut)
		}
	}
}

func TestIncidentsListSinceUntil(t *testing.T) {
	db := filepath.Join(t.TempDir(), "i.db")
	store, err := incidentstore.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	ctx := context.Background()
	ref := func(name string) domain.ResourceRef {
		return domain.ResourceRef{Kind: "Deployment", Namespace: "shop", Name: name}
	}
	// "old" was seen ten days ago, "recent" two hours ago; a later partial
	// run refreshes "recent" only.
	if err := store.Upsert(ctx, "c1", "shop", []domain.Incident{{ID: "old", Resource: ref("old")}}, now.Add(-240*time.Hour), false, ""); err != nil {
		t.Fatal(err)
	}
	if err := store.Upsert(ctx, "c1", "shop", []domain.Incident{{ID: "recent", Resource: ref("recent")}}, now.Add(-2*time.Hour), false, ""); err != nil {
		t.Fatal(err)
	}
	_ = store.Close()
	ids := func(args ...string) string {
		t.Helper()
		code, out, errOut := run(t, append([]string{"incidents", "list", "--db", db, "-o", "json"}, args...)...)
		if code != 0 {
			t.Fatalf("%v: %d %s", args, code, errOut)
		}
		var records []incidentstore.Record
		if err := json.Unmarshal([]byte(out), &records); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range records {
			got = append(got, r.ID)
		}
		return strings.Join(got, ",")
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, "recent,old"},
		{[]string{"--since", "24h"}, "recent"},
		{[]string{"--since", "30d"}, "recent,old"},
		{[]string{"--until", "5d"}, "old"},
		{[]string{"--since", now.Add(-11 * 24 * time.Hour).Format(time.RFC3339), "--until", now.Add(-9 * 24 * time.Hour).Format(time.RFC3339)}, "old"},
		{[]string{"--since", "1h"}, ""},
	} {
		if got := ids(c.args...); got != c.want {
			t.Errorf("%v: got %q, want %q", c.args, got, c.want)
		}
	}
	for _, bad := range [][]string{
		{"--since", "yesterday"},
		{"--since", "-5h"},
		{"--since", "4000d"},
		{"--since", "99999999h"},
		{"--since", strings.Repeat("1", 65) + "h"},
		{"--since", "1h", "--until", "2h"},
		{"--until", "2026-13-01T00:00:00Z"},
	} {
		if code, _, _ := run(t, append([]string{"incidents", "list", "--db", db}, bad...)...); code != 2 {
			t.Errorf("%v: exit %d, want 2", bad, code)
		}
	}
}

func TestParseTimeBound(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	for in, want := range map[string]time.Time{
		"":                          {},
		"36h":                       now.Add(-36 * time.Hour),
		"7d":                        now.Add(-7 * 24 * time.Hour),
		"0d":                        now,
		"2026-11-30T08:00:00+02:00": time.Date(2026, 11, 30, 6, 0, 0, 0, time.UTC),
	} {
		got, err := parseTimeBound("since", in, now)
		if err != nil || !got.Equal(want) {
			t.Errorf("%q: %v %v, want %v", in, got, err, want)
		}
	}
}
